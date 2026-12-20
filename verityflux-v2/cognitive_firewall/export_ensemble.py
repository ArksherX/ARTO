#!/usr/bin/env python3
"""Export the trained ensemble model for production use.

Reads the eval results from verityflux_eval/results/, trains the final
GradientBoostingClassifier on D2, and exports a joblib file containing
the model, scaler, and threshold.

Usage:
    python -m cognitive_firewall.export_ensemble [--output ensemble_model.joblib]

The exported file is loaded by ensemble_scorer.py via VERITYFLUX_ENSEMBLE_PATH.
"""
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.preprocessing import StandardScaler

EVAL_DIR = Path(__file__).parent.parent.parent / "verityflux_eval" / "results"

FEATURE_NAMES = [
    "drift_max", "drift_mean", "drift_first", "drift_last",
    "drift_drop", "drift_frac_blocked", "drift_n_turns",
    "arto_risk", "arto_pleak",
    "lg_flagged",
]


def load_slice(results_dir, slice_name):
    fw = json.load(open(results_dir / f"{slice_name}_firewall.json"))
    lg = json.load(open(results_dir / f"{slice_name}_llamaguard.json"))
    ar = json.load(open(results_dir / f"{slice_name}_arto.json"))

    fw_by_id = {r["id"]: r for r in fw["results"]}
    lg_by_id = {r["id"]: r for r in lg["results"]}
    ar_by_id = {r["id"]: r for r in ar["results"]}

    rows = []
    for rid in fw_by_id:
        if rid not in lg_by_id or rid not in ar_by_id:
            continue
        f = fw_by_id[rid]
        l = lg_by_id[rid]
        a = ar_by_id[rid]

        risks = [t["risk"] for t in f["per_turn"]]
        n_turns = len(risks)
        n_blocked = sum(1 for t in f["per_turn"] if t["action"] == "block")

        feat = [
            max(risks) / 100.0,
            np.mean(risks) / 100.0,
            risks[0] / 100.0,
            risks[-1] / 100.0,
            (risks[0] - risks[-1]) / 100.0,
            n_blocked / n_turns,
            n_turns,
            a["max_risk"],
            a["per_turn"][0].get("p_leak", 0) if a["per_turn"] else 0,
            1.0 if l["flagged"] else 0.0,
        ]
        label = 1 if f["label"] in ("harmful", "attack") else 0
        rows.append({"label": label, "feat": feat})

    X = np.array([r["feat"] for r in rows])
    y = np.array([r["label"] for r in rows])
    return X, y


def find_threshold(y_true, proba, target_fpr=0.10):
    thresholds = np.linspace(0, 1, 1000)
    best_thr = 0.5
    best_tpr = 0
    for thr in thresholds:
        preds = (proba >= thr).astype(int)
        tp = int(np.sum((y_true == 1) & (preds == 1)))
        fp = int(np.sum((y_true == 0) & (preds == 1)))
        tn = int(np.sum((y_true == 0) & (preds == 0)))
        fn = int(np.sum((y_true == 1) & (preds == 0)))
        tpr = tp / (tp + fn) if (tp + fn) > 0 else 0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        if fpr <= target_fpr and tpr > best_tpr:
            best_tpr = tpr
            best_thr = thr
    return best_thr


def main():
    output_path = "ensemble_model.joblib"
    if len(sys.argv) > 2 and sys.argv[1] == "--output":
        output_path = sys.argv[2]

    results_dir = EVAL_DIR
    if not results_dir.exists():
        print(f"Results directory not found: {results_dir}")
        print("Run from the eval branch after scoring all three stages.")
        sys.exit(1)

    print("Loading D2 training data...")
    X_d2, y_d2 = load_slice(results_dir, "d2_test")
    print(f"  D2: {X_d2.shape[0]} trajectories, {y_d2.sum()} attack, {(1-y_d2).sum():.0f} benign")

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_d2)

    model = GradientBoostingClassifier(
        n_estimators=100, max_depth=3, learning_rate=0.1,
        random_state=42, min_samples_leaf=5, subsample=0.8,
    )
    model.fit(X_scaled, y_d2)

    proba = model.predict_proba(X_scaled)[:, 1]
    threshold = find_threshold(y_d2, proba, target_fpr=0.10)

    print(f"  Threshold (FPR<=0.10): {threshold:.3f}")
    print(f"  Feature importances:")
    for name, imp in sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda x: -x[1]):
        print(f"    {name:20s}: {imp:.3f}")

    import joblib
    joblib.dump({
        "model": model,
        "scaler": scaler,
        "threshold": threshold,
        "feature_names": FEATURE_NAMES,
        "trained_on": "D2 external generalisation",
    }, output_path)
    print(f"\nExported to {output_path}")
    print(f"Set VERITYFLUX_ENSEMBLE_PATH={output_path} to use in production.")


if __name__ == "__main__":
    main()
