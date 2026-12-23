"""Is the configured LLM judge model still served? (cognitive_firewall/judge_check.py)

The configured NVIDIA judge was retired on 2026-10-03 and nothing noticed for two months: /health said the scorer
was "live", which only means "not the mock".
"""

import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cognitive_firewall import judge_check  # noqa: E402

@pytest.fixture(autouse=True)
def _clean_cache():
    """The cache is module-level: never leak a fake "missing" judge into other tests' /health."""
    yield
    for _ in range(100):  # let any background re-check finish before clearing
        if not judge_check._refreshing.is_set():
            break
        time.sleep(0.02)
    with judge_check._lock:
        judge_check._cache.clear()


SERVED = ["nvidia/nemotron-3.5-super-vl-120b-a12b", "nvidia/nemotron-3-ultra-550b-a55b", "meta/llama-x"]


class _Models:
    def __init__(self, ids=None, error=None):
        self.ids, self.error = ids or [], error

    def list(self):
        if self.error:
            raise self.error
        return [SimpleNamespace(id=i) for i in self.ids]


def _llm(model, ids=None, error=None, provider="nvidia", is_mock=False):
    return SimpleNamespace(provider=provider, model=model, is_mock=is_mock,
                           client=SimpleNamespace(models=_Models(ids, error)))


def test_served_model_is_available():
    assert judge_check.check_judge(_llm(SERVED[0], SERVED))["status"] == "available"


def test_retired_model_is_missing_and_names_alternatives():
    r = judge_check.check_judge(_llm("nvidia/nemotron-3-super-120b-a12b", SERVED))
    assert r["status"] == "missing"
    assert "nemotron-3.5-super-vl-120b-a12b" in r["detail"].split("Closest served models:")[1].split(",")[0]


def test_unreachable_provider_is_unknown_not_missing():
    r = judge_check.check_judge(_llm(SERVED[0], error=ConnectionError("offline")))
    assert r["status"] == "unknown" and "offline" in r["detail"]


@pytest.mark.parametrize("kw", [{"is_mock": True}, {"provider": "ollama"}])
def test_mock_and_unlistable_providers_are_not_applicable(kw):
    assert judge_check.check_judge(_llm("x", SERVED, **kw))["status"] == "not_applicable"


def test_missing_judge_logs_an_error(caplog):
    scorer = SimpleNamespace(llm=_llm("nvidia/retired", SERVED), second_llm=_llm(SERVED[1], SERVED))
    with caplog.at_level("ERROR", logger="verityflux.judge_check"):
        results = judge_check.check_scorer(scorer)
    assert results["primary"]["status"] == "missing" and results["second"]["status"] == "available"
    assert "LLM JUDGE UNAVAILABLE (primary)" in caplog.text


def test_cache_rechecks_in_the_background_when_stale():
    scorer = SimpleNamespace(llm=_llm(SERVED[0], SERVED), second_llm=None)
    judge_check.check_scorer(scorer)
    scorer.llm = _llm(SERVED[0], ["something-else"])  # retired while running
    time.sleep(0.01)
    judge_check.cached(scorer, max_age=0.001)  # older than max_age: returns at once, re-checks in the background
    for _ in range(100):
        if judge_check.cached()["primary"]["status"] == "missing":
            break
        time.sleep(0.02)
    assert judge_check.cached()["primary"]["status"] == "missing"


def test_health_is_degraded_when_a_judge_is_missing(monkeypatch):
    from fastapi.testclient import TestClient
    import api.v2.main as main
    monkeypatch.setattr(judge_check, "cached", lambda *a, **k: {
        "primary": {"status": "missing", "model": "nvidia/retired", "detail": "gone"}})
    client = TestClient(main.app)
    public = client.get("/health").json()
    assert public["status"] == "degraded" and "nvidia/retired" not in str(public)
    main.app.dependency_overrides[main.get_current_user] = lambda: {"user_id": "op", "role": "admin"}
    try:
        body = client.get("/api/v2/health/details", headers={"Authorization": "Bearer test"}).json()
    finally:
        main.app.dependency_overrides.pop(main.get_current_user, None)
    assert body["status"] == "degraded" and body["judge_missing"] == ["nvidia/retired"]
    assert body["detectors"]["adversarial_scorer"]["judge_check"]["primary"]["status"] == "missing"
