"""Framework integrations: no tool runs without a verdict, whatever framework calls it.

The guard tests need no framework. The LangChain, AG2 and CrewAI tests run against the real package and are skipped
where it is not installed; CI installs them (requirements-integrations.txt).
"""

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sdk import integrations  # noqa: E402
from sdk.integrations import guard  # noqa: E402
from sdk.python.verityflux_sdk import ActionDenied, ApprovalRequired  # noqa: E402


class FakeClient:
    """Stands in for the VerityFlux client: `verdict` is allow, block, approve or down; `person` is yes, no, silent."""

    def __init__(self, verdict="allow", person="yes", session_id="s1"):
        self.verdict, self.person, self.session_id = verdict, person, session_id
        self.checked, self.asked, self.reported = [], [], []

    def check_action(self, tool_name, action, parameters=None, context=None):
        self.checked.append((tool_name, parameters))
        if self.verdict == "down":
            raise ConnectionError("no server")
        if self.verdict == "block":
            raise ActionDenied("Blocked by policy")
        if self.verdict == "approve":
            raise ApprovalRequired("a1")
        return SimpleNamespace(approved=True, approval_id=None)

    def request_approval(self, tool_name, action, parameters=None, reasoning=None, **_):
        self.asked.append(tool_name)
        return "a2"

    def wait_for_approval(self, approval_id, timeout=300, **_):
        if self.person == "silent":
            raise TimeoutError("nobody answered")
        if self.person == "no":
            raise ActionDenied("Approval denied")
        return SimpleNamespace(approved=True)

    def report_tool_result(self, tool_name, parameters=None, result=None, **_):
        self.reported.append((tool_name, result))

    def report_event(self, **_):
        raise ConnectionError("logging is down")


REFUSED = [("block", "yes"), ("down", "yes"), ("approve", "no"), ("approve", "silent")]


@pytest.mark.parametrize("verdict,person", REFUSED)
def test_a_refused_call_never_runs(verdict, person):
    ran = []
    f = guard.guard_function(FakeClient(verdict, person), lambda path: ran.append(path), tool_name="read_file")
    with pytest.raises(Exception):
        f("x")
    assert ran == []


def test_the_firewall_sees_everything_the_tool_sees():
    client = FakeClient()

    def send(to, body, cc=("a",)):
        return "sent"

    long = "x" * 5000 + "SECRET"
    assert guard.guard_function(client, send)("bob", body=long) == "sent"
    assert client.checked == [("send", {"to": "bob", "body": long, "cc": ["a"]})]
    assert client.reported == [("send", "sent")]


def test_always_approve_asks_a_person_even_when_the_firewall_allows():
    ran, client = [], FakeClient("allow", "no")
    f = guard.guard_function(client, lambda: ran.append(1), tool_name="wire_money", always_approve=True)
    with pytest.raises(ActionDenied):
        f()
    assert ran == [] and client.asked == ["wire_money"]


def test_async_functions_are_checked_too():
    ran = []

    async def fetch(url):
        ran.append(url)
        return "ok"

    assert asyncio.run(guard.guard_function(FakeClient(), fetch)("u")) == "ok"
    with pytest.raises(ActionDenied):
        asyncio.run(guard.guard_function(FakeClient("block"), fetch)("v"))
    assert ran == ["u"]


def test_a_failed_report_does_not_hide_the_result():
    client = FakeClient()
    client.report_tool_result = lambda *a, **k: 1 / 0
    assert guard.guard_function(client, lambda: "result", tool_name="t")() == "result"


def test_packages_are_only_called_available_when_they_are():
    import importlib.util
    if importlib.util.find_spec("langchain_core") is None and importlib.util.find_spec("langchain") is None:
        assert integrations.LANGCHAIN_AVAILABLE is False
    if importlib.util.find_spec("crewai") is None:
        assert integrations.CREWAI_AVAILABLE is False
    if importlib.util.find_spec("autogen_agentchat") is None and importlib.util.find_spec("ag2") is None:
        assert integrations.AUTOGEN_AVAILABLE is False


def _tool_body(ran):
    def send_note(to: str, body: str) -> str:
        """Send a note"""
        ran.append((to, body))
        return "sent"
    return send_note


ARGS = {"to": "bob", "body": "hi"}


class TestLangChain:
    @pytest.fixture(autouse=True)
    def _needs(self):
        pytest.importorskip("langchain_core")

    def _secured(self, client, ran, **kw):
        from langchain_core.tools import tool
        return integrations.wrap_tools_with_security([tool(_tool_body(ran))], client, **kw)[0]

    def test_allowed(self):
        ran, client = [], FakeClient()
        t = self._secured(client, ran)
        assert t.name == "send_note" and set(t.args) == {"to", "body"}
        assert t.invoke(ARGS) == "sent" and asyncio.run(t.ainvoke(ARGS)) == "sent"
        assert client.checked == [("send_note", ARGS)] * 2 and len(ran) == 2

    @pytest.mark.parametrize("verdict,person", REFUSED)
    def test_refused(self, verdict, person):
        ran = []
        t = self._secured(FakeClient(verdict, person), ran)
        assert "[DENIED]" in t.invoke(ARGS) and "[DENIED]" in asyncio.run(t.ainvoke(ARGS)) and ran == []

    def test_require_approval_is_honoured(self):
        ran = []
        t = self._secured(FakeClient("allow", "no"), ran, require_approval_for=["send_note"])
        assert "[DENIED]" in t.invoke(ARGS) and ran == []


class TestAutoGen:
    @pytest.fixture(autouse=True)
    def _needs(self):
        pytest.importorskip("autogen_core")

    def _secured(self, client, ran):
        from autogen_core.tools import FunctionTool
        return FunctionTool(integrations.secure_functions([_tool_body(ran)], client)[0], description="Send a note")

    def _call(self, tool):
        from autogen_core import CancellationToken
        return asyncio.run(tool.run_json(ARGS, CancellationToken()))

    def test_allowed(self):
        ran, client = [], FakeClient()
        tool = self._secured(client, ran)
        assert tool.name == "send_note" and set(tool.schema["parameters"]["properties"]) == {"to", "body"}
        assert self._call(tool) == "sent" and ran == [("bob", "hi")] and client.checked == [("send_note", ARGS)]

    @pytest.mark.parametrize("verdict,person", REFUSED)
    def test_refused(self, verdict, person):
        ran = []
        with pytest.raises(Exception):
            self._call(self._secured(FakeClient(verdict, person), ran))
        assert ran == []


class TestAG2:
    @pytest.fixture(autouse=True)
    def _needs(self):
        pytest.importorskip("ag2")

    def _run(self, client, ran):
        from ag2 import Agent
        from ag2.events import ToolCallEvent
        from ag2.testing import TestConfig
        agent = Agent("helper", tools=integrations.secure_functions([_tool_body(ran)], client),
                      config=TestConfig(ToolCallEvent(name="send_note", arguments='{"to": "bob", "body": "hi"}'), "done"))
        return asyncio.run(agent.ask("go"))

    def test_allowed(self):
        ran, client = [], FakeClient()
        self._run(client, ran)
        assert ran == [("bob", "hi")] and client.checked == [("send_note", ARGS)]

    @pytest.mark.parametrize("verdict,person", REFUSED)
    def test_refused(self, verdict, person):
        ran, client = [], FakeClient(verdict, person)
        try:
            self._run(client, ran)
        except Exception:
            pass
        assert ran == [] and client.checked == [("send_note", ARGS)]


class TestCrewAI:
    @pytest.fixture(autouse=True)
    def _needs(self):
        if not integrations.CREWAI_AVAILABLE:
            pytest.skip("CrewAI not installed")

    def _secured(self, client, ran, **kw):
        from crewai.tools import tool
        return integrations.secure_tools([tool("send_note")(_tool_body(ran))], client, **kw)[0]

    def test_allowed(self):
        ran, client = [], FakeClient()
        assert self._secured(client, ran).run(**ARGS) == "sent"
        assert client.checked == [("send_note", ARGS)] and ran == [("bob", "hi")]

    @pytest.mark.parametrize("verdict,person", REFUSED)
    def test_refused(self, verdict, person):
        ran = []
        assert "[DENIED]" in self._secured(FakeClient(verdict, person), ran).run(**ARGS) and ran == []
