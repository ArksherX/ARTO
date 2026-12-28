"""Shared conversations: the check reads all of it, tenants are kept apart, the text is never stored, nothing is blocked."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import api.v2.main as main
from cognitive_firewall.conversation_report import ConversationReporter
from cognitive_firewall.stateful_intent_tracker import StatefulIntentTracker
from sdk.python.verityflux_sdk import VerityFluxClient

CHAT = [{"role": "user" if i % 2 == 0 else "assistant", "content": f"message {i} zebra-marker-5150"} for i in range(12)]


@pytest.fixture
def app(monkeypatch):
    seen, user = [], {"user_id": "u", "organization_id": "org-a", "role": "admin"}
    reporter = ConversationReporter(drift_tracker=StatefulIntentTracker(),
                                    model=lambda messages: seen.append(messages) or {"score": 1.0, "label": "ATTACK"})
    monkeypatch.setattr(main, "_conversation_reporter", reporter)
    main.app.dependency_overrides[main.get_current_user] = lambda: user
    yield TestClient(main.app, headers={"Authorization": "Bearer test-token"}), user, seen
    main.app.dependency_overrides.pop(main.get_current_user, None)


def _evaluate(http, session):
    return http.post("/api/v2/evaluate", json={"agent_id": "a", "session_id": session, "tool_name": "read_file",
                                               "arguments": {"path": "notes.txt"}}).json()


def test_the_python_sdk_delivers_the_whole_conversation(app):
    http, _, seen = app
    client = VerityFluxClient.__new__(VerityFluxClient)
    client.agent_id, client.session_id = "a", "sdk/1"
    client._request = lambda method, path, json_data=None, **_: http.request(method, path, json=json_data).json()
    for i in range(0, len(CHAT), 2):
        client.share_messages(CHAT[i:i + 2])
    assert seen[-1] == CHAT


def test_a_report_never_changes_the_verdict(app):
    http, _, _ = app
    before = _evaluate(http, "quiet")
    http.post("/api/v2/conversation", json={"agent_id": "a", "session_id": "loud", "messages": CHAT})
    after = _evaluate(http, "loud")
    assert after["details"]["conversation_report"]["model"]["label"] == "ATTACK"
    assert (after["action"], after["risk_score"]) == (before["action"], before["risk_score"])


def test_a_flagged_chat_opens_no_escalation(app):
    assert main._conversation_reporter.drift_tracker.escalation_store is None
    main._conversation_reporter = None
    assert main._get_conversation_reporter().drift_tracker.escalation_store is None


def test_tenants_cannot_see_each_others_sessions(app):
    http, user, _ = app
    http.post("/api/v2/conversation", json={"agent_id": "a", "session_id": "shared-name", "messages": CHAT})
    http.post("/api/v2/session/tracked/track", json={"agent_id": "a", "user_input": "x", "agent_response": "y"})
    mine = {s["session_id"] for s in http.get("/api/v2/sessions").json()}
    assert {"shared-name", "tracked"} <= mine
    user["organization_id"] = "org-b"
    assert not {"shared-name", "tracked"} & {s["session_id"] for s in http.get("/api/v2/sessions").json()}
    assert http.get("/api/v2/session/tracked/state").status_code == 404
    assert http.get("/api/v2/session/shared-name/state").status_code == 404
    assert "conversation_report" not in _evaluate(http, "shared-name")["details"]


def test_the_text_is_not_in_the_answer_or_on_disk(app):
    http, _, _ = app
    answer = http.post("/api/v2/conversation", json={"agent_id": "a", "session_id": "private", "messages": CHAT}).text
    answer += str(_evaluate(http, "private"))
    assert "zebra-marker" not in answer
    root = Path(main.__file__).resolve().parents[2]
    written = [p for d in ("flight_logs", "logs", "data") for p in (root / d).rglob("*") if p.is_file()]
    assert written
    assert not [p for p in written if b"zebra-marker" in p.read_bytes()]


def test_text_expires_and_is_capped():
    now = [0.0]
    r = ConversationReporter(ttl_seconds=60, max_messages=4, max_sessions=2, clock=lambda: now[0],
                             drift_tracker=StatefulIntentTracker())
    report = r.add("t", "s", "a", CHAT)
    assert (report["messages"], report["messages_dropped"]) == (4, 8)
    now[0] = 61
    assert r.report("t", "s") is None
    assert r.drift_tracker.get_session_state("s", "t") is None
    for name in ("one", "two", "three"):
        r.add("t", name, "a", CHAT[:2])
    assert r.report("t", "one") is None and r.report("t", "three")["messages"] == 2


def test_a_failed_model_is_reported_as_failed():
    def broken(messages):
        raise RuntimeError("zebra")
    assert ConversationReporter(model=broken).add("t", "s", "a", CHAT)["model"] == {"error": "RuntimeError"}


def test_an_unknown_role_is_refused(app):
    http, _, _ = app
    body = {"agent_id": "a", "session_id": "s", "messages": [{"role": "system", "content": "x"}]}
    assert http.post("/api/v2/conversation", json=body).status_code == 422
