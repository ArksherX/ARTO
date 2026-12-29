"""An agent may only use the tools an operator listed for it in Tessera."""
import urllib.error

import pytest

import api.v2.main as main
from tests.unit.test_quarantine import ORG_A, _calls, _register, api  # noqa: F401


@pytest.fixture
def tessera(monkeypatch):
    """Tessera as VerityFlux sees it: agent name to record."""
    agents = {}

    def answer(request, timeout):
        import io
        import json
        name = request.full_url.rsplit("/", 1)[1]
        assert request.get_header("Authorization") == "Bearer the-admin-key"
        if agents == "down":
            raise urllib.error.URLError("connection refused")
        if name not in agents:
            raise urllib.error.HTTPError(request.full_url, agents.get("*", 404), "no", {}, io.BytesIO(b"{}"))
        return io.BytesIO(json.dumps(agents[name]).encode())

    monkeypatch.setenv("VERITYFLUX_REQUIRE_LISTED_TOOLS", "true")
    monkeypatch.setenv("VERITYFLUX_TESSERA_ADMIN_KEY", "the-admin-key")
    monkeypatch.setattr("urllib.request.urlopen", answer)
    monkeypatch.setattr(main, "_TOOL_LIST_CACHE", {})
    return agents


@pytest.mark.parametrize("mode", ["enforce", "observe"])
@pytest.mark.parametrize("record,expected", [
    ({"status": "active", "allowed_tools": ["read_file"]}, "allow"),
    ({"status": "active", "allowed_tools": ["send_email"]}, "block"),
    ({"status": "active", "allowed_tools": []}, "block"),
    ({"status": "suspended", "allowed_tools": ["read_file"]}, "block"),
    ({"unexpected": "answer"}, "block"),
    (None, "block"),
])
def test_only_listed_tools_run(api, tessera, monkeypatch, mode, record, expected):  # noqa: F811
    monkeypatch.setattr(main, "ENFORCEMENT_MODE", mode)
    if record is not None:
        tessera["billing-bot"] = record
    client = api(ORG_A)
    assert _calls(client, _register(client)) == [expected, expected]  # by VerityFlux id
    assert _calls(client, "billing-bot") == [expected, expected]      # by name


@pytest.mark.parametrize("status", [401, 403, 500])
def test_no_clear_answer_from_tessera_means_no(api, tessera, status):  # noqa: F811
    tessera["*"] = status
    client = api(ORG_A)
    assert _calls(client, _register(client)) == ["block", "block"]
    assert not main._TOOL_LIST_CACHE  # a failure is not remembered


def test_the_reason_is_given_and_recorded(api, tessera, monkeypatch):  # noqa: F811
    sent = []
    monkeypatch.setattr(main, "_emit_integration_event", lambda **event: sent.append(event))
    client = api(ORG_A)
    verdict = client.post("/api/v2/evaluate", json={"agent_id": _register(client), "tool_name": "read_file", "arguments": {}}).json()
    assert verdict["reason"] == "Agent is not registered in Tessera"
    assert any(e["event_type"] == "ACTION_BLOCKED" and e["reason"] == verdict["reason"] for e in sent)


def test_off_unless_asked(api, monkeypatch):  # noqa: F811
    monkeypatch.delenv("VERITYFLUX_REQUIRE_LISTED_TOOLS", raising=False)
    client = api(ORG_A)
    assert _calls(client, _register(client)) == ["allow", "allow"]
