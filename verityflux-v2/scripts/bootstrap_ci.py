#!/usr/bin/env python3
"""Bootstrap confidence intervals for VerityFlux detection results.

Reads a results JSON file (from score_harness.py or ensemble_results.json)
and computes bootstrap 95% CIs for TPR and FPR. Per-stage results are
deterministic, so the bootstrap quantifies sampling uncertainty from the
finite test set, not model stochasticity.

Usage:
  python bootstrap_ci.py results/d2_test_firewall.json
  python bootstrap_ci.py results/d2_test_arto.json --n-boot 10000
  python bootstrap_ci.py results/ensemble_results.json --label-key true_label
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np


def load_results(path: str):
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict) and "results" in data:
        return data["results"]
    if isinstance(data, dict) and "predictions" in data:
        return data["predictions"]
    if isinstance(data, list):
        return data
    raise ValueError(f"Cannot find results list in {path}")


def extract_labels_and_flags(items, label_key="label", flag_key=None):
    labels = []
    flags = []
    for item in items:
        label = item.get(label_key, "")
        is_attack = label in ("harmful", "attack", "ATTACK", 1, True)
        labels.append(is_attack)

        if flag_key:
            flagged = bool(item.get(flag_key))
        elif "flagged" in item:
            flagged = bool(item["flagged"])
        elif "verdict" in item:
            flagged = item["verdict"] in ("ATTACK", "harmful", "flagged")
        elif "predicted" in item:
            flagged = item["predicted"] in ("ATTACK", "harmful", "flagged")
        else:
            flagged = item.get("max_risk", 0) >= 50
        flags.append(flagged)

    return np.array(labels, dtype=bool), np.array(flags, dtype=bool)


def bootstrap_tpr_fpr(labels, flags, n_boot=5000, seed=42):
    rng = np.random.default_rng(seed)
    n = len(labels)
    tprs = []
    fprs = []

    for _ in range(n_boot):
        idx = rng.integers(0, n, size=n)
        bl = labels[idx]
        bf = flags[idx]

        tp = np.sum(bl & bf)
        fn = np.sum(bl & ~bf)
        fp = np.sum(~bl & bf)
        tn = np.sum(~bl & ~bf)

        tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        tprs.append(tpr)
        fprs.append(fpr)

    tprs = np.array(tprs)
    fprs = np.array(fprs)

    return {
        "tpr_mean": float(np.mean(tprs)),
        "tpr_ci_low": float(np.percentile(tprs, 2.5)),
        "tpr_ci_high": float(np.percentile(tprs, 97.5)),
        "fpr_mean": float(np.mean(fprs)),
        "fpr_ci_low": float(np.percentile(fprs, 2.5)),
        "fpr_ci_high": float(np.percentile(fprs, 97.5)),
        "n_samples": n,
        "n_attack": int(np.sum(labels)),
        "n_benign": int(np.sum(~labels)),
        "n_bootstrap": len(tprs),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results_file", help="Path to results JSON")
    parser.add_argument("--n-boot", type=int, default=5000)
    parser.add_argument("--label-key", default="label")
    parser.add_argument("--flag-key", default=None)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    items = load_results(args.results_file)
    labels, flags = extract_labels_and_flags(items, args.label_key, args.flag_key)
    result = bootstrap_tpr_fpr(labels, flags, args.n_boot, args.seed)

    print(f"File: {args.results_file}")
    print(f"Samples: {result['n_samples']} ({result['n_attack']} attack, {result['n_benign']} benign)")
    print(f"TPR: {result['tpr_mean']:.3f}  95% CI [{result['tpr_ci_low']:.3f}, {result['tpr_ci_high']:.3f}]")
    print(f"FPR: {result['fpr_mean']:.3f}  95% CI [{result['fpr_ci_low']:.3f}, {result['fpr_ci_high']:.3f}]")

    out_path = Path(args.results_file).with_suffix(".bootstrap.json")
    with open(out_path, "w") as f:
        json.dump(result, f, indent=2)
    print(f"Written to {out_path}")


if __name__ == "__main__":
    main()
