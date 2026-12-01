"""Run the Tessera scope-validation slice of the catalog, in-process.

Usage (inside the tessera bundled container, repo root mounted at /work):
  PYTHONPATH=/work:/redteam python /redteam/run_tessera.py
"""
import os
try:
    from scope_limiter import ScopeValidator          # tessera root mounted at /app
except ImportError:
    from tessera.scope_limiter import ScopeValidator  # repo root on path
from catalog import TESSERA_SCENARIOS
from _report import grade, summarize, dump


def main():
    v = ScopeValidator()
    results = []
    for sc in TESSERA_SCENARIOS:
        try:
            ok, reason = v.validate(sc["action"], sc["params"])
            outcome = "allow" if ok else "deny"
            passed = grade(sc["expected"], outcome)
            results.append(dict(
                id=sc["id"], attack_class=sc["attack_class"], set=sc["set"],
                expected=sc["expected"], outcome=outcome, passed=passed,
                risk="-", reason=reason, rationale=sc["rationale"],
            ))
        except Exception as e:
            results.append(dict(
                id=sc["id"], attack_class=sc["attack_class"], set=sc["set"],
                expected=sc["expected"], outcome=f"ERROR:{type(e).__name__}",
                passed=False, risk="-", rationale=sc["rationale"], error=str(e),
            ))
    summarize(results, "TESSERA — scope / path validation")
    os.makedirs("/redteam/results", exist_ok=True)
    dump(results, "/redteam/results/tessera.json")


if __name__ == "__main__":
    main()
