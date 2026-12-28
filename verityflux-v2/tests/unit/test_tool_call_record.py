"""The console and the audit trail must say who asked for what, and what was decided."""

from tests.unit.test_quarantine import ORG_A, ORG_B, _register, api, main  # noqa: F401


def test_recent_tool_calls_name_the_agent_and_stay_inside_the_organization(api, monkeypatch):
    monkeypatch.setattr(main, "ENFORCEMENT_LOG", [])
    client = api(ORG_A)
    agent = _register(client)
    body = {"agent_id": agent, "tool_name": "read_file", "arguments": {"path": "notes.txt", "note": "private words"}}
    decision = client.post("/api/v2/evaluate", json=body).json()["action"]
    client.post(f"/api/v1/soc/agents/{agent}/quarantine", json={"reason": "test"})
    client.post("/api/v2/evaluate", json=body)
    answer = client.get("/api/v2/tool-calls")
    rows = answer.json()["items"]
    assert [(r["agent_name"], r["tool_name"], r["decision"]) for r in rows] == [
        ("billing-bot", "read_file", "block"), ("billing-bot", "read_file", decision)]
    assert "private words" not in answer.text
    assert api(ORG_B).get("/api/v2/tool-calls").json()["items"] == []


def test_audit_event_carries_a_name_and_a_summary(api, monkeypatch):
    import json
    sent = []

    class Reply:
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setenv("MLRT_INTEGRATION_ENABLED", "true")
    monkeypatch.setattr(main, "ATTESTATION_ENABLED", True)
    monkeypatch.setattr(main.urllib_request, "urlopen", lambda r, timeout=0: sent.append(json.loads(r.data)) or Reply())
    client = api(ORG_A)
    agent = _register(client)
    client.post("/api/v2/evaluate", json={"agent_id": agent, "tool_name": "read_file", "arguments": {"path": "notes.txt"}})
    event = next(e for e in sent if e["action_type"] == "attestation_issued")
    assert event["actor_id"] == agent
    assert event["evidence"]["agent_name"] == "billing-bot"
    assert event["evidence"]["summary"].startswith("read_file allowed, risk ")
