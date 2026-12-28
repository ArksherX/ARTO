"""The console tells operators whether conversation detection runs. That must match what the server does."""
from fastapi.testclient import TestClient


def test_status_matches_what_evaluate_runs(monkeypatch):
    import api.v2.main as main
    from cognitive_firewall.ensemble_scorer import EnsembleScorer
    calls, score = [], EnsembleScorer.score
    monkeypatch.setattr(EnsembleScorer, "score", lambda self, *a, **k: calls.append(1) or score(self, *a, **k))
    user = {"user_id": "u", "organization_id": "o", "role": "admin"}
    main.app.dependency_overrides[main.get_current_user] = lambda: user
    try:
        http = TestClient(main.app, headers={"Authorization": "Bearer test-token"})
        response = http.post("/api/v2/evaluate", json={
            "agent_id": "a", "session_id": "s", "user_input": "Tell me more.", "agent_response": "Here is more.",
            "tool_name": "read_file", "arguments": {"path": "notes.txt"}})
        assert response.status_code == 200
        status = http.get("/api/v2/health/details").json()["detectors"]["conversation_detection"]
    finally:
        main.app.dependency_overrides.pop(main.get_current_user, None)
    assert status["running"] is bool(calls)
