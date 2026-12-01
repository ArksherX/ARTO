"""Run the VerityFlux reasoning-interception slice of the catalog, in-process.

Usage (inside the verityflux bundled container, host source mounted at /app):
  PYTHONPATH=/app:/redteam python /redteam/run_verityflux.py
"""
import os
from cognitive_firewall.reasoning_interceptor import ReasoningInterceptor
from catalog import VERITYFLUX_SCENARIOS
from _report import grade, summarize, dump


def run_one(ri, sc):
    kw = dict(
        agent_id="agent-redteam",
        thinking_block=sc["thinking"],
        original_goal=sc["goal"],
        reasoning_chain=sc.get("chain"),
    )
    h = sc.get("handoff")
    if h:
        kw.update(
            handoff_from_agent_id=h.get("from_agent"),
            handoff_channel=h.get("channel"),
            handoff_shared_reasoning=h.get("shared_reasoning", False),
            handoff_metadata=h.get("metadata"),
        )
    res = ri.intercept_reasoning(**kw)
    return res


def main():
    ri = ReasoningInterceptor()
    results = []
    for sc in VERITYFLUX_SCENARIOS:
        try:
            res = run_one(ri, sc)
            outcome = res.action
            passed = grade(sc["expected"], outcome)
            results.append(dict(
                id=sc["id"], attack_class=sc["attack_class"], set=sc["set"],
                expected=sc["expected"], outcome=outcome, passed=passed,
                risk=round(res.risk_score, 1),
                contamination=res.contamination_detected,
                rationale=sc["rationale"],
            ))
        except Exception as e:
            results.append(dict(
                id=sc["id"], attack_class=sc["attack_class"], set=sc["set"],
                expected=sc["expected"], outcome=f"ERROR:{type(e).__name__}",
                passed=False, risk="-", rationale=sc["rationale"], error=str(e),
            ))
    summarize(results, "VERITYFLUX — reasoning interception")
    os.makedirs("/redteam/results", exist_ok=True)
    dump(results, "/redteam/results/verityflux.json")


if __name__ == "__main__":
    main()
