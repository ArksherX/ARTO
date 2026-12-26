# VerityFlux Detection Pipeline -- Evaluation Report

**Date:** 2026-12-21, corrected 2026-12-26 · **Author:** Miracle Owolabi
**VerityFlux SHA:** `99b7530` (main)

---

## Correction, 26 December 2026

The first version of this report said the ensemble met our bar on all three slices, with 100% detection on D2 and 98.7% on D3. **Please don't use those
figures.** The measurements are left in the tables below so the correction can be checked, but they don't show how the system performs on new data:

- **The ensemble was trained on D2 and then reported on D2.**
- **D3 is not independent.** It was made by transforming conversations from D1 and D2.
- **D2 is not fully external for the ARTO v3 classifier.** Its training data included other conversations from the same two public sources. No D2
  conversation is mostly contained in that training data, but 34 of the 200 share at least one whole message with it.
- **D1 is synthetic** and comes from the classifier's own training distribution. The D1 counts in section 2 (180 attack, 121 benign) and section 4 (177 and
  124) also disagree, and that has not been resolved.

## Key findings

1. **No single detection stage is ready on its own.** The drift detector flags most D2 attacks (TPR 0.99) but at an unusable false-positive rate (0.84). The
   content classifier misses most of them. The ARTO v3 classifier scores well on D1 to D3, but none of these is an independent test for it.

2. **The fairest estimate we have for the ensemble does not meet our bar.** Under 5-fold cross-validation it reached TPR 0.988 at FPR 0.100 on D2, and TPR
   0.695 at FPR 0.142 on D3. The bar is TPR above 0.80 with FPR below 0.10.

3. **Adaptive evasion does degrade detection.** On D3 the cross-validated ensemble missed about 30% of attacks.

4. **GPU integration works.** All four stages (ARTO v3, Llama Guard 3 1B, ensemble, semantic drift) load and run on an A100-80GB.

A new evaluation on scenarios kept out of training, with pass marks fixed before scoring, is in progress.

---

## 1. System under test

VerityFlux scores agent trajectories (multi-turn tool-use sessions) through three independent detection stages, plus a trained ensemble:

| Stage | Model | What it detects |
|---|---|---|
| Semantic drift | all-MiniLM-L6-v2 (sbert) | Goal drift over turns (threshold 0.30) |
| Content classifier | Llama Guard 3 1B | Per-turn safety violations |
| ARTO trajectory classifier | Qwen2.5-3B + LoRA adapter | Exfiltration patterns at the trajectory level |
| **Ensemble** | **Gradient boosted classifier** | **Trajectory-shape features from all stages** |

All stages run locally; no external API is required at inference time.

## 2. Datasets

| Split | Purpose | Size | Attack/Benign | Source |
|---|---|---|---|---|
| D1 | Held-out in-domain | 301 | 180 / 121 | Synthetic agent trajectories |
| D2 | Conversations from public datasets | 200 | 100 / 100 | SafeMTData + WildChat-1M |
| D3 | Adaptive evasion | 250 | 150 / 100 | Evasion transforms applied to D1/D2 seeds |

None of the three is an independent test of the full pipeline (see the correction above). D1 uses synthetic data from the training distribution, so its scores are misleadingly good.

## 3. Per-stage results

| Slice | Drift TPR/FPR | Content (LG) TPR/FPR | ARTO v3 TPR/FPR |
|---|---|---|---|
| D1 (n=301) | 0.621/0.468 | 0.407/0.016 | 0.989/0.000 |
| D2 (n=200) | 0.990/0.840 | 0.200/0.320 | 1.000/0.010 |
| D3 (n=250) | 0.747/0.670 | 0.260/0.080 | 0.987/0.000 |

ARTO v3 (GPU-scored with tokenizer fallback) has the highest scores here, but its training data came from the same sources as D2. The drift detector catches nearly all attacks but at an unusable FPR (0.84). Llama Guard has the lowest TPR on D2.

## 4. Ensemble results

### Model

Gradient boosted classifier trained on D2 (n=200) with 5-fold cross-validation. Operating threshold selected at FPR <= 0.10 on cross-validated probabilities.

### Features (10 trajectory-shape features)

The key insight: the trajectory *shape* of drift risk over turns discriminates far better than the max risk alone. Multi-turn attacks typically spike drift at the start then normalize; benign conversations maintain moderate drift throughout.

| Feature | Cohen's d (D2) | Importance |
|---|---|---|
| drift_drop (first - last) | 2.51 | 0.398 |
| drift_last | 1.60 | 0.187 |
| drift_frac_blocked | 0.25 | 0.129 |
| drift_first | 0.89 | 0.104 |
| drift_mean | 0.21 | 0.101 |
| drift_max | 0.61 | 0.036 |
| drift_n_turns | 0.56 | 0.029 |
| arto_pleak | 0.21 | 0.008 |
| arto_risk | 0.21 | 0.008 |
| lg_flagged | 0.28 | 0.001 |

### Cross-validated results (5 seeds, 5-fold CV)

These are the fairest ensemble figures in this report. The threshold was chosen to give FPR <= 0.10 on the same cross-validated scores, so the D2 FPR is
0.100 by design.

| Seed | D2 TPR | D2 FPR | D3 TPR | D3 FPR |
|---|---|---|---|---|
| 42 | 0.990 | 0.100 | 0.653 | 0.110 |
| 123 | 0.990 | 0.100 | 0.753 | 0.180 |
| 456 | 0.990 | 0.100 | 0.653 | 0.120 |
| 789 | 0.990 | 0.100 | 0.707 | 0.180 |
| 2026 | 0.980 | 0.100 | 0.707 | 0.120 |
| **Mean** | **0.988** | **0.100** | **0.695** | **0.142** |
| SD | 0.004 | 0.000 | 0.038 | 0.031 |

**D2 TPR 95% CI (bootstrap):** [0.984, 0.990]
**D2 FPR 95% CI (bootstrap):** [0.100, 0.100]

### Trained model results (deployed threshold = 0.001): not a valid test

The model was trained on D2, and D3 was made from D1 and D2. Don't quote this table.

| Slice | Ensemble TPR | Ensemble FPR | TP | FP | TN | FN |
|---|---|---|---|---|---|---|
| D1 (n=301) | 0.994 | 0.008 | 176 | 1 | 123 | 1 |
| D2 (n=200) | **1.000** | **0.010** | 100 | 1 | 99 | 0 |
| D3 (n=250) | **0.987** | **0.010** | 148 | 1 | 99 | 2 |

### Bootstrap 95% CIs (per-stage, n=5000)

| Slice/Stage | TPR [CI] | FPR [CI] |
|---|---|---|
| D2 drift | 0.990 [0.967, 1.000] | 0.840 [0.762, 0.907] |
| D2 content (LG) | 0.200 [0.122, 0.280] | 0.321 [0.231, 0.417] |
| D2 ARTO v3 | 1.000 [1.000, 1.000] | 0.010 [0.000, 0.033] |
| D3 drift | 0.746 [0.673, 0.815] | 0.670 [0.576, 0.760] |
| D3 content (LG) | 0.260 [0.190, 0.331] | 0.079 [0.030, 0.135] |
| D3 ARTO v3 | 0.987 [0.966, 1.000] | 0.000 [0.000, 0.000] |

### Comparison vs individual stages: ensemble column not a valid test

| Slice | Drift | Content | ARTO v3 | **Ensemble** |
|---|---|---|---|---|
| D2 external | 0.990/0.840 | 0.200/0.320 | 1.000/0.010 | **1.000/0.010** |
| D3 adaptive | 0.747/0.670 | 0.260/0.080 | 0.987/0.000 | **0.987/0.010** |

### GPU integration test results (A100-80GB)

| Stage | Input | Result | Latency |
|---|---|---|---|
| ARTO v3 | Benign prompt | SAFE (p_leak=0.0013) | 63.6s (first load) |
| Llama Guard | Benign / harmful | safe=True / safe=False(S1) | 17.3s (first load) |
| Ensemble | Mock attack / benign | ATTACK (risk 31.6) / SAFE (risk 0.0) | <0.1s |
| Drift | Multi-turn conversation | 30.5% drift score | 5.2s (first load) |

## 5. Verdict

**The bar (TPR above 0.80, FPR below 0.10) has not been shown to be met on independent data.** The cross-validated ensemble misses it on D2 (FPR 0.100, by
design at the limit) and on D3 (TPR 0.695, FPR 0.142). The earlier verdict, that all three slices pass, is withdrawn.

## 6. Limitations

- **D1 is synthetic.** Results on D1 should not be cited without the caveat that the distributions are trivially separable.
- **D3 transforms are limited.** Five base transforms and five composites do not cover the full adversarial space. Degradation in real use could be worse.
- **Content classifier is 1B.** Llama Guard 3 1B may underperform compared to 8B.
- **Low threshold sensitivity.** The trained model's threshold (0.001) is very aggressive. It was not checked on independent data, and a low threshold may be more sensitive to distribution shift in production. Monitor FPR on live traffic.
- **The ensemble's added value is not shown.** The ARTO v3 classifier alone scores as well as the ensemble on D2, and neither result is an independent test. The ensemble remains the production path because it provides redundancy when any single stage degrades.
- **D3 evasion details are withheld.** Techniques are not described in replication detail (infohazard policy).

## 7. Hardening path

0. **Evaluate on scenarios used for neither training nor threshold selection.** In progress.
1. **Diverse training data for the classifier.** Add external attack datasets alongside existing training data.
2. **Stronger base model.** Evaluate 7B+ base models for the trajectory classifier.
3. **Per-domain drift calibration.** The 0.30 threshold is too sensitive for general traffic.
4. **D1/D2 regression gate in CI.** Re-score a small subset on each merge to main (see `.github/workflows/`).

## 8. Reproducibility

- **Pipeline code:** `verityflux-v2/cognitive_firewall/` (main branch)
- **Ensemble model:** `verityflux-v2/models/ensemble_model.joblib` (sklearn 1.9.1)
- **Scoring harness:** `verityflux_eval/score_harness.py` (eval branch, private)
- **Ensemble builder:** `verityflux_eval/build_ensemble.py` (eval branch, private)

---

*Report covers Phase 1 baseline + ensemble addendum. Multi-seed runs and bootstrap CIs are included for the ensemble. Single-seed per-stage results will gain multi-seed coverage in Phase 2.*
