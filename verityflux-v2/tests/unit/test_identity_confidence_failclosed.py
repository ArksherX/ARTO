"""Missing or unreadable identity signals must not raise identity confidence."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api.v2.main import _identity_confidence_score  # noqa: E402
import api.v2.main as main  # noqa: E402


def test_explicitly_valid_identity_keeps_full_confidence():
    assert _identity_confidence_score(identity_result={"valid": True, "has_sender_binding": True}) == 1.0


def test_identity_result_without_validity_flag_is_not_treated_as_valid():
    assert _identity_confidence_score(identity_result={"reason": "malformed"}) <= 0.45


def test_unreadable_drift_gets_the_full_penalty():
    clean = _identity_confidence_score(drift_score=0.0)
    unreadable = _identity_confidence_score(drift_score="not-a-number")
    assert unreadable == round(clean - 0.35, 3)


def test_readable_drift_unchanged():
    assert _identity_confidence_score(drift_score=20.0) == 0.8


def test_unauthenticated_agent_is_penalized_but_not_treated_as_forged():
    unverified = {"valid": True, "verified": False, "has_sender_binding": False, "reason": "not_provided"}
    verified = {"valid": True, "has_sender_binding": True}
    forged = {"valid": False}
    s_unverified = main._identity_confidence_score(identity_result=unverified)
    assert s_unverified < 0.7  # flagged as observed identity drift
    assert main._identity_confidence_score(identity_result=forged) < s_unverified
    assert s_unverified < main._identity_confidence_score(identity_result=verified) == 1.0


def test_intercept_without_token_reports_unverified(monkeypatch):
    from fastapi.testclient import TestClient
    main.app.dependency_overrides[main.get_current_user] = lambda: {"user_id": "u", "organization_id": "o",
                                                                    "role": "admin"}
    try:
        client = TestClient(main.app, headers={"Authorization": "Bearer test-token"})
        body = client.post("/api/v2/intercept/tool-call", json={
            "agent_id": "agent-x", "tool_name": "search", "arguments": {"q": "weather"}}).json()
    finally:
        main.app.dependency_overrides.pop(main.get_current_user, None)
    assert body["identity_verified"] is False
    assert body["identity_valid"] is True
    assert body["action"] != "block"  # missing token alone does not block
