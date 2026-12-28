"""The Python SDK's check_action must use the firewall verdict and fail closed.

It previously posted to /api/v1/soc/events, a stub that never creates an alert, so every action was approved
without evaluation, including those of agents wrapped by the LangChain, CrewAI and AutoGen integrations.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))

from verityflux_sdk import (  # noqa: E402
    ActionDecision,
    ActionDenied,
    ApprovalRequired,
    VerityFluxClient,
    VerityFluxError,
)


class _Recorder:
    def __init__(self, verdict, approval=None, error=None):
        self.verdict, self.approval, self.error = verdict, approval, error
        self.calls = []

    def __call__(self, method, path, json_data=None, params=None):
        self.calls.append((method, path, json_data))
        if self.error:
            raise self.error
        if path == "/api/v2/evaluate":
            return self.verdict
        if path == "/api/v1/approvals":
            return self.approval
        raise AssertionError(f"unexpected request {method} {path}")


def _client(recorder):
    client = VerityFluxClient(base_url="http://vf.test", api_key="k", agent_id="agent-1", auto_register=False)
    client._request = recorder
    return client


def test_allow_verdict_approves_and_uses_the_evaluate_endpoint():
    rec = _Recorder({"action": "allow", "risk_score": 5.0, "modules_run": ["scorer"]})
    result = _client(rec).check_action("read_file", "execute", {"path": "/srv/a.txt"}, {"session_id": "s1"})
    assert result.approved and result.decision == ActionDecision.ALLOW
    method, path, body = rec.calls[0]
    assert (method, path) == ("POST", "/api/v2/evaluate")
    assert body == {"agent_id": "agent-1", "tool_name": "read_file", "arguments": {"path": "/srv/a.txt"},
                    "session_id": "s1"}


def test_block_verdict_denies():
    rec = _Recorder({"action": "block", "risk_score": 92.0, "modules_run": ["tool_registry"]})
    with pytest.raises(ActionDenied):
        _client(rec).check_action("run_shell", "execute", {"cmd": "rm -rf /"})


def test_escalate_verdict_requires_approval():
    rec = _Recorder({"action": "escalate", "risk_score": 80.0}, approval={"id": "ap-1", "status": "pending"})
    with pytest.raises(ApprovalRequired) as exc:
        _client(rec).check_action("send_email", "execute", {"to": "x@y.z"})
    assert exc.value.approval_id == "ap-1"
    assert [c[1] for c in rec.calls] == ["/api/v2/evaluate", "/api/v1/approvals"]


def test_escalate_with_auto_denied_approval_denies():
    rec = _Recorder({"action": "escalate", "risk_score": 80.0}, approval={"id": "ap-2", "status": "auto_denied"})
    with pytest.raises(ActionDenied):
        _client(rec).check_action("send_email", "execute", {})


@pytest.mark.parametrize("verdict", [{}, {"action": ""}, {"action": "maybe"}, None])
def test_missing_or_unknown_verdict_fails_closed(verdict):
    with pytest.raises(VerityFluxError):
        _client(_Recorder(verdict)).check_action("read_file", "execute", {})


def test_server_error_propagates_so_the_tool_does_not_run():
    with pytest.raises(ConnectionError):
        _client(_Recorder(None, error=ConnectionError("down"))).check_action("read_file", "execute", {})


def test_soc_events_stub_is_no_longer_the_decision_source():
    rec = _Recorder({"action": "allow", "risk_score": 0.0})
    _client(rec).check_action("read_file", "execute", {})
    assert all(path != "/api/v1/soc/events" for _, path, _ in rec.calls)


@pytest.mark.parametrize("decision,runs", [("approve", True), ("deny", False)])
def test_a_person_can_decide_a_call_the_sdk_sent_for_approval(monkeypatch, decision, runs):
    """The SDK against the real server routes: a mismatch in field names once made every approval request fail."""
    from fastapi.testclient import TestClient

    import api.v2.main as main
    monkeypatch.setattr(main, "APPROVAL_STORE", {})
    monkeypatch.setattr(main, "_save_approval_store", lambda: None)
    user = {"user_id": "agent", "organization_id": "org-a", "role": "admin"}
    main.app.dependency_overrides[main.get_current_user] = lambda: dict(user)
    try:
        http = TestClient(main.app, headers={"Authorization": "Bearer test-token"})

        def request(method, path, json_data=None, params=None):
            if path == "/api/v2/evaluate":
                return {"action": "escalate", "risk_score": 60.0, "modules_run": ["scorer"]}
            response = http.request(method, path, json=json_data, params=params)
            response.raise_for_status()
            return response.json()

        client = _client(request)
        with pytest.raises(ApprovalRequired) as asked:
            client.check_action("wire_money", "execute", {"amount": 900})
        user["user_id"] = "a-person"
        http.post(f"/api/v1/approvals/{asked.value.approval_id}/decide", json={"decision": decision, "justification": "t"})
        if runs:
            assert client.wait_for_approval(asked.value.approval_id, timeout=1).approved
        else:
            with pytest.raises(ActionDenied):
                client.wait_for_approval(asked.value.approval_id, timeout=1)
        assert client.get_approval_status(client.request_approval("wire_money", "execute")).status.value == "pending"
    finally:
        main.app.dependency_overrides.pop(main.get_current_user, None)
