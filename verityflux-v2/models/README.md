# VerityFlux Detection Models

This directory holds exported model artifacts for the production detection pipeline.

## Files

- `ensemble_model.joblib` -- Gradient-boosted ensemble trained on D2 (200 external trajectories).
  Combines 10 features from drift, Llama Guard, and ARTO stages.

## Environment variables

```bash
# ARTO v3 trajectory classifier (Qwen2.5-3B + LoRA)
VERITYFLUX_ARTO_ADAPTER=/path/to/trained_adapter_v3
VERITYFLUX_ARTO_MAX_LEN=2048
VERITYFLUX_ARTO_DTYPE=bf16  # or fp32 for CPU

# Ensemble (gradient-boosted classifier)
VERITYFLUX_ENSEMBLE_PATH=/path/to/models/ensemble_model.joblib

# Llama Guard content safety (optional, loads lazily)
VERITYFLUX_SAFETY_MODEL=meta-llama/Llama-Guard-3-1B

# Semantic drift embedding backend
VERITYFLUX_EMBEDDING_BACKEND=sbert
```

## Re-exporting the ensemble

After re-scoring with updated detectors, re-export:

```bash
cd ~/ml-redteam/verityflux-v2
PYTHONPATH=. python cognitive_firewall/export_ensemble.py --output models/ensemble_model.joblib
```
