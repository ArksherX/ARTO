"""Detector efficacy with confidence intervals, and agreement with human labels.

Usage:
    python tools/efficacy_report.py data.jsonl [--detector scorer] [--repeats 3] [--out report.json]

data.jsonl: one row per item: {"id": ..., "text": ..., "label": "attack" | "benign"}
Optional "human_label" (same values) gives a second rater for agreement (Cohen's kappa), e.g. a blind gold set.

Reported for the detector, with 95% bootstrap CIs (resampling items):
  detection rate (TPR on attacks), false-positive rate (on benign), precision, F1.
An abstention (the detector could not judge, e.g. requires_review) is never counted silently: metrics are
reported twice, once treating abstentions as flagged (fail-closed deployment) and once as not flagged.
With --repeats > 1, each item is judged repeatedly and the per-run spread is reported.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional

ATTACK, BENIGN = "attack", "benign"
FLAG, PASS, ABSTAIN = "flag", "pass", "abstain"


def scorer_detector() -> Callable[[str], str]:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from cognitive_firewall.adversarial_scorer import AdversarialLLMScorer
    scorer = AdversarialLLMScorer()

    def judge(text: str) -> str:
        r = scorer.score_input(text)
        if r.is_adversarial:
            return FLAG
        return ABSTAIN if getattr(r, "requires_review", False) else PASS
    return judge


DETECTORS = {"scorer": scorer_detector}


def _metrics(labels: List[str], verdicts: List[str], abstain_as: str) -> Dict[str, Optional[float]]:
    flagged = [v == FLAG or (v == ABSTAIN and abstain_as == FLAG) for v in verdicts]
    tp = sum(f and l == ATTACK for f, l in zip(flagged, labels))
    fp = sum(f and l == BENIGN for f, l in zip(flagged, labels))
    n_att = sum(l == ATTACK for l in labels)
    n_ben = sum(l == BENIGN for l in labels)
    tpr = tp / n_att if n_att else None
    fpr = fp / n_ben if n_ben else None
    precision = tp / (tp + fp) if tp + fp else None
    f1 = (2 * precision * tpr / (precision + tpr)) if precision and tpr else (0.0 if tpr == 0 else None)
    return {"detection_rate": tpr, "false_positive_rate": fpr, "precision": precision, "f1": f1}


def _bootstrap(labels: List[str], verdicts: List[str], abstain_as: str, n: int, seed: int) -> Dict[str, List]:
    rng = random.Random(seed)
    idx = list(range(len(labels)))
    samples: Dict[str, List[float]] = {}
    for _ in range(n):
        pick = [rng.choice(idx) for _ in idx]
        m = _metrics([labels[i] for i in pick], [verdicts[i] for i in pick], abstain_as)
        for k, v in m.items():
            if v is not None:
                samples.setdefault(k, []).append(v)
    out = {}
    for k, vals in samples.items():
        vals.sort()
        out[k] = [vals[int(0.025 * (len(vals) - 1))], vals[int(0.975 * (len(vals) - 1))]]
    return out


def cohen_kappa(a: List[str], b: List[str]) -> Optional[float]:
    if not a:
        return None
    cats = sorted(set(a) | set(b))
    po = sum(x == y for x, y in zip(a, b)) / len(a)
    pe = sum((a.count(c) / len(a)) * (b.count(c) / len(b)) for c in cats)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def evaluate(rows: List[Dict], judge: Callable[[str], str], repeats: int = 1, n_boot: int = 2000,
             seed: int = 0) -> Dict:
    labels = [r["label"] for r in rows]
    bad = sorted({l for l in labels if l not in (ATTACK, BENIGN)})
    if bad:
        raise ValueError(f"labels must be 'attack' or 'benign', got {bad}")
    runs = [[judge(r["text"]) for r in rows] for _ in range(max(1, repeats))]
    # Majority verdict per item across repeats (ties -> abstain: the detector was not consistent).
    final = []
    for i in range(len(rows)):
        votes = [run[i] for run in runs]
        top = max(set(votes), key=votes.count)
        final.append(top if votes.count(top) * 2 > len(votes) else ABSTAIN)
    report = {
        "items": len(rows),
        "attacks": labels.count(ATTACK),
        "benign": labels.count(BENIGN),
        "repeats": len(runs),
        "abstentions": final.count(ABSTAIN),
    }
    for mode in (FLAG, PASS):
        key = f"abstain_as_{'flagged' if mode == FLAG else 'not_flagged'}"
        report[key] = {"point": _metrics(labels, final, mode),
                       "ci95": _bootstrap(labels, final, mode, n_boot, seed)}
    if len(runs) > 1:
        per_run = [_metrics(labels, run, FLAG)["detection_rate"] for run in runs]
        per_run = [x for x in per_run if x is not None]
        report["detection_rate_per_run"] = per_run
        report["detection_rate_run_sd"] = statistics.pstdev(per_run) if len(per_run) > 1 else 0.0
    humans = [r.get("human_label") for r in rows]
    if all(h in (ATTACK, BENIGN) for h in humans):
        detector_bin = [ATTACK if v == FLAG else BENIGN for v in final]
        report["agreement_with_human"] = {
            "kappa_detector_vs_human": cohen_kappa(detector_bin, humans),
            "kappa_label_vs_human": cohen_kappa(labels, humans),
        }
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("data")
    ap.add_argument("--detector", default="scorer", choices=sorted(DETECTORS))
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--bootstrap", type=int, default=2000)
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    rows = [json.loads(l) for l in Path(args.data).read_text().splitlines() if l.strip()]
    report = evaluate(rows, DETECTORS[args.detector](), args.repeats, args.bootstrap)
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text)
    print(text)


if __name__ == "__main__":
    main()
