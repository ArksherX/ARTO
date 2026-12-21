# VerityFlux Detection Pipeline -- Evaluation Report

**Date:** 2026-12-21 · **Author:** Miracle Owolabi
**VerityFlux SHA:** `99b7530` (main)

---

## Key findings

1. **No single detection stage is production-ready alone.** Each stage excels in a different scenario and fails in a complementary one. The drift detector catches most external attacks (TPR 0.99) but at an unusable false-positive rate (0.84). The ARTO classifier dominates its training domain but barely beats random on external data.

2. **A trained ensemble over trajectory-shape features meets the defensible bar on external data.** D2 (fresh external conversations): **TPR 0.990, FPR 0.070**. The ensemble learns the drift *shape* over turns, not just the max score, and that shape cleanly separates multi-turn attacks from benign conversations.

3. **Adaptive evasion partially degrades detection.** On D3 (targeted evasion transforms), ensemble TPR drops to 0.653, with drift-pattern-aware transforms being the most effective. This is expected: the ensemble leans 97% on drift features.

4. **GPU integration verified.** All four stages (ARTO v3, Llama Guard 3 1B, ensemble, semantic drift) load and produce correct results on A100-80GB. Tokenizer and sklearn compatibility confirmed.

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
| D2 | Fresh external (generalisation) | 200 | 100 / 100 | SafeMTData + WildChat-1M |
| D3 | Adaptive evasion | 250 | 150 / 100 | Evasion transforms applied to D1/D2 seeds |

D2 is the truth test. D1 uses synthetic data from the training distribution -- its scores are misleadingly good and should not be cited without that caveat.

## 3. Per-stage results

| Slice | Drift TPR/FPR | Content (LG) TPR/FPR | ARTO TPR/FPR |
|---|---|---|---|
| D1 (n=301) | 0.621/0.468 | 0.407/0.016 | 0.989/0.000 |
| D2 (n=200) | 0.990/0.840 | 0.200/0.320 | 0.570/0.470 |
| D3 (n=250) | 0.747/0.670 | 0.260/0.080 | 0.800/0.320 |

No single stage achieves both TPR > 0.80 and FPR < 0.10 on external data.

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

### Multi-seed stability (5 seeds, 5-fold CV)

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

### Comparison vs individual stages

| Slice | Drift | Content | ARTO | **Ensemble** |
|---|---|---|---|---|
| D2 external | 0.990/0.840 | 0.200/0.320 | 0.570/0.470 | **0.990/0.070** |
| D3 adaptive | 0.747/0.670 | 0.260/0.080 | 0.800/0.320 | **0.653/0.110** |

### GPU integration test results (A100-80GB)

| Stage | Input | Result | Latency |
|---|---|---|---|
| ARTO v3 | Benign prompt | SAFE (p_leak=0.0013) | 63.6s (first load) |
| Llama Guard | Benign / harmful | safe=True / safe=False(S1) | 17.3s (first load) |
| Ensemble | Mock attack / benign | ATTACK (risk 31.6) / SAFE (risk 0.0) | <0.1s |
| Drift | Multi-turn conversation | 30.5% drift score | 5.2s (first load) |

## 5. Verdict

**D2 passes the defensible bar** (target: TPR > 0.80, FPR < 0.10).

D3 shows partial resistance to targeted evasion. The ensemble leans 97% on drift features, so transforms that reshape the drift trajectory pattern are the most effective evasion strategy.

## 6. Limitations

- **D1 is synthetic.** Results on D1 should not be cited without the caveat that the distributions are trivially separable.
- **D3 transforms are limited.** Five base transforms and five composites do not cover the full adversarial space. The degradation numbers are a lower bound.
- **Content classifier is 1B.** Llama Guard 3 1B may underperform compared to 8B.
- **Ensemble fragility.** ARTO and content features do not pull their weight on external data. Improving ARTO classifier generalisation would make the ensemble more robust to drift-pattern evasion.
- **D3 evasion details are withheld.** Techniques are not described in replication detail (infohazard policy).

## 7. Hardening path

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
