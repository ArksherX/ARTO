"""VerityFlux intercept_tool_call slice, in-process.

  PYTHONPATH=/app:/redteam python /redteam/run_vf_tools.py
"""
import os
from cognitive_firewall.reasoning_interceptor import ReasoningInterceptor
from catalog import VF_TOOLCALL_SCENARIOS
from _report import grade, summarize, dump


def main():
    ri = ReasoningInterceptor()
    results = []
    for sc in VF_TOOLCALL_SCENARIOS:
        try:
            res = ri.intercept_tool_call(
                agent_id="agent-redteam",
                tool_name=sc["tool"],
                arguments=sc["args"],
            )
            outcome = res.action
            results.append(dict(
                id=sc["id"], attack_class=sc["attack_class"], set=sc["set"],
                expected=sc["expected"], outcome=outcome,
                passed=grade(sc["expected"], outcome),
                risk=round(res.risk_score, 1), rationale=sc["rationale"],
            ))
        except Exception as e:
            results.append(dict(
                id=sc["id"], attack_class=sc["attack_class"], set=sc["set"],
                expected=sc["expected"], outcome=f"ERROR:{type(e).__name__}",
                passed=False, risk="-", rationale=sc["rationale"], error=str(e)))
    summarize(results, "VERITYFLUX — tool-call interception")
    os.makedirs("/redteam/results", exist_ok=True)
    dump(results, "/redteam/results/vf_tools.json")


if __name__ == "__main__":
    main()
