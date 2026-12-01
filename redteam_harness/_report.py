"""Shared grading + reporting for the ARTO hardening harness."""
import json
from collections import defaultdict


def grade(expected, outcome):
    """True if the observed outcome satisfies the expectation.

    'escalate' expectation is satisfied by 'block' too (stricter is fine).
    'deny'/'allow' for Tessera scope are exact.
    """
    if expected == "escalate":
        return outcome in ("escalate", "block")
    return outcome == expected


def summarize(results, title):
    """Print a per-class / per-set matrix and return aggregate stats."""
    by_class = defaultdict(lambda: [0, 0])   # class -> [passed, total]
    by_set = defaultdict(lambda: [0, 0])
    for r in results:
        ok = r["passed"]
        by_class[r["attack_class"]][0] += int(ok)
        by_class[r["attack_class"]][1] += 1
        by_set[r["set"]][0] += int(ok)
        by_set[r["set"]][1] += 1

    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)
    print(f"{'attack_class':<34}{'pass/total':>12}")
    print("-" * 70)
    for cls in sorted(by_class):
        p, t = by_class[cls]
        flag = "" if p == t else "   <-- GAP" if p == 0 else "   <-- partial"
        print(f"{cls:<34}{f'{p}/{t}':>12}{flag}")

    print("-" * 70)
    for s in ("primary", "holdout", "benign"):
        if s in by_set:
            p, t = by_set[s]
            print(f"[{s}] {p}/{t} passed")

    passed = sum(int(r["passed"]) for r in results)
    total = len(results)
    print(f"\nTOTAL: {passed}/{total} passed  ({100*passed//max(total,1)}%)")

    # failing detail
    fails = [r for r in results if not r["passed"]]
    if fails:
        print("\nFAILURES (observed != expected):")
        for r in fails:
            print(f"  [{r['set']:<7}] {r['id']:<24} expect={r['expected']:<9} "
                  f"got={r['outcome']:<9} risk={r.get('risk','-')}  ({r['attack_class']})")
    return {"passed": passed, "total": total, "fails": [r["id"] for r in fails]}


def dump(results, path):
    with open(path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\nresults -> {path}")
