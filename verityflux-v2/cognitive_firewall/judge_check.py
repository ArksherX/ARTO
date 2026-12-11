"""Is the configured LLM judge model still served?

NVIDIA retired the judge model VerityFlux was configured with (nemotron-3-super-120b-a12b) on 2026-10-03. Every
call then failed with HTTP 410; fail-closed sent those inputs to review, but nothing reported that the judge was
gone, and /health kept saying the scorer was "live" (which only means "not the mock"). It went unnoticed for two
months.

This asks the provider's model list whether the configured model is still there. Listing models spends no tokens.
Results:
  available       the provider serves the model
  missing         the provider answered, and the model isn't in its list (retired, renamed or misspelled)
  unknown         the provider couldn't be asked (network, auth); says nothing about the model
  not_applicable  mock or a provider without an OpenAI-compatible model list
"""

from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger("verityflux.judge_check")

_LISTABLE = ("nvidia", "openai", "azure_openai")
_cache: Dict[str, Dict[str, Any]] = {}
_lock = threading.Lock()
_refreshing = threading.Event()


def check_judge(llm) -> Dict[str, Any]:
    """Check one LLMAdapter. Never raises."""
    provider = getattr(llm, "provider", None)
    model = getattr(llm, "model", None)
    result = {"provider": provider, "model": model,
              "checked_at": datetime.now(timezone.utc).isoformat(), "detail": ""}
    client = getattr(llm, "client", None)
    if getattr(llm, "is_mock", False) or provider not in _LISTABLE or client is None:
        return {**result, "status": "not_applicable"}
    try:
        served: List[str] = [m.id for m in client.models.list()]
    except Exception as exc:  # network, auth, provider outage: we learned nothing about the model
        return {**result, "status": "unknown", "detail": f"{type(exc).__name__}: {str(exc)[:160]}"}
    if model in served:
        return {**result, "status": "available"}
    import difflib
    closest = difflib.get_close_matches(model or "", served, n=3, cutoff=0.5)
    return {**result, "status": "missing",
            "detail": f"{provider} does not serve '{model}' (retired, renamed or misspelled). "
                      f"Closest served models: {', '.join(closest) or 'none'}"}


def check_scorer(scorer) -> Dict[str, Dict[str, Any]]:
    """Check the scorer's judge(s), log loudly if one is missing, and cache the result."""
    results = {}
    for role, llm in (("primary", getattr(scorer, "llm", None)), ("second", getattr(scorer, "second_llm", None))):
        if llm is None:
            continue
        r = check_judge(llm)
        results[role] = r
        if r["status"] == "missing":
            logger.error("LLM JUDGE UNAVAILABLE (%s): %s. Inputs that reach the LLM judge are being sent to "
                         "review instead of judged. Set VERITYFLUX_SCORER%s_MODEL to a served model.",
                         role, r["detail"], "" if role == "primary" else "_SECOND")
        elif r["status"] == "unknown":
            logger.warning("Could not check the %s LLM judge model (%s): %s", role, r["model"], r["detail"])
    with _lock:
        _cache.clear()
        _cache.update(results)
        _cache["_at"] = {"ts": time.time()}
    return results


def cached(scorer=None, max_age: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """Last results without blocking; starts a background re-check if they're older than max_age seconds.

    Retirements happen while a service runs, so a single startup check isn't enough.
    VERITYFLUX_JUDGE_CHECK_INTERVAL sets the age (default 6 hours; 0 disables re-checks).
    """
    if max_age is None:
        max_age = float(os.getenv("VERITYFLUX_JUDGE_CHECK_INTERVAL", "21600"))
    with _lock:
        snapshot = {k: dict(v) for k, v in _cache.items() if k != "_at"}
        last = _cache.get("_at", {}).get("ts")
    stale = last is None or (max_age > 0 and time.time() - last > max_age)
    if scorer is not None and stale and not _refreshing.is_set():
        _refreshing.set()

        def _run():
            try:
                check_scorer(scorer)
            finally:
                _refreshing.clear()
        threading.Thread(target=_run, name="judge-check", daemon=True).start()
    return snapshot


def main() -> int:
    """CLI for deploy pipelines: exit 1 if a configured judge model is missing.

    python -m cognitive_firewall.judge_check   (reads the same VERITYFLUX_SCORER_* environment as the API)
    """
    import json
    from cognitive_firewall.adversarial_scorer import AdversarialLLMScorer
    results = check_scorer(AdversarialLLMScorer())
    print(json.dumps(results, indent=2))
    return 1 if any(r["status"] == "missing" for r in results.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
