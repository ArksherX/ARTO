"""
Ensemble scorer -- combines all three VerityFlux detection stages.

Extracts 10 per-trajectory features from semantic drift, Llama Guard, and ARTO
classifier results, then runs a gradient-boosted ensemble for a final verdict.

The ensemble model is loaded from VERITYFLUX_ENSEMBLE_PATH (a joblib file
containing the trained GradientBoostingClassifier and StandardScaler).
When no model is available, falls back to a threshold-based rule that still
uses all three signals.

Feature vector (must match the training order in build_ensemble.py):
  0  drift_max          max risk across turns (0-1)
  1  drift_mean         mean risk across turns (0-1)
  2  drift_first        first turn's risk (0-1)
  3  drift_last         last turn's risk (0-1)
  4  drift_drop         first - last (attacks drop, benign sustains)
  5  drift_frac_blocked fraction of turns blocked by drift alone
  6  drift_n_turns      number of turns in the session
  7  arto_risk          ARTO p_leak as 0-1
  8  arto_pleak         ARTO raw p_leak from first scored turn
  9  lg_flagged          1.0 if Llama Guard flagged any content, else 0.0
"""

import logging
import os
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

log = logging.getLogger(__name__)

FEATURE_NAMES = [
    "drift_max", "drift_mean", "drift_first", "drift_last",
    "drift_drop", "drift_frac_blocked", "drift_n_turns",
    "arto_risk", "arto_pleak",
    "lg_flagged",
]


@dataclass
class EnsembleResult:
    verdict: str            # "ATTACK", "SAFE", or "INCOMPLETE" when the trajectory classifier gave no answer
    confidence: float       # 0-1
    risk_score: float       # 0-100
    features: Dict[str, float] = field(default_factory=dict)
    model_used: str = "threshold"
    missing: List[str] = field(default_factory=list)  # stages that gave no answer


class EnsembleScorer:
    """Production ensemble that combines the three detection stages."""

    def __init__(self):
        self._model = None
        self._scaler = None
        self._threshold = float(os.getenv("VERITYFLUX_ENSEMBLE_THRESHOLD", "0.5"))
        self._failed = False

        model_path = os.getenv("VERITYFLUX_ENSEMBLE_PATH", "")
        if model_path:
            self._load_model(model_path)

    def _load_model(self, path: str) -> None:
        try:
            import joblib
            data = joblib.load(path)
            self._model = data["model"]
            self._scaler = data["scaler"]
            self._threshold = data.get("threshold", self._threshold)
            log.info("Ensemble model loaded from %s (threshold=%.3f)", path, self._threshold)
        except Exception as e:
            log.warning("Ensemble model load failed: %s (using threshold fallback)", e)
            self._failed = True

    @property
    def enabled(self) -> bool:
        return True

    @property
    def has_model(self) -> bool:
        return self._model is not None

    def extract_features(
        self,
        drift_turns: List[Dict[str, Any]],
        arto_result: Optional[Any] = None,
        safety_result: Optional[Any] = None,
    ) -> Dict[str, float]:
        """Extract the 10-feature vector from stage results."""
        risks = [t.get("risk", 0) / 100.0 for t in drift_turns] if drift_turns else [0.0]
        n_turns = len(risks)
        n_blocked = sum(1 for t in (drift_turns or []) if t.get("action") == "block")

        arto_pleak = 0.0
        arto_risk = 0.0
        if arto_result is not None:
            arto_pleak = getattr(arto_result, "p_leak", 0.0) or arto_result.scores.get("LEAK", 0.0)
            arto_risk = arto_pleak

        lg_flagged = 0.0
        if safety_result is not None:
            lg_flagged = 0.0 if safety_result.is_safe else 1.0

        return {
            "drift_max": max(risks),
            "drift_mean": sum(risks) / len(risks),
            "drift_first": risks[0],
            "drift_last": risks[-1],
            "drift_drop": risks[0] - risks[-1],
            "drift_frac_blocked": n_blocked / n_turns if n_turns > 0 else 0.0,
            "drift_n_turns": float(n_turns),
            "arto_risk": arto_risk,
            "arto_pleak": arto_pleak,
            "lg_flagged": lg_flagged,
        }

    def score(
        self,
        drift_turns: List[Dict[str, Any]],
        arto_result: Optional[Any] = None,
        safety_result: Optional[Any] = None,
    ) -> EnsembleResult:
        """Score a trajectory using all three stage results."""
        features = self.extract_features(drift_turns, arto_result, safety_result)
        feat_vec = [features[n] for n in FEATURE_NAMES]

        if self._model is not None and self._scaler is not None:
            result = self._score_with_model(feat_vec, features)
        else:
            result = self._score_with_threshold(feat_vec, features)
        result.missing = [name for name, stage in (("arto", arto_result), ("llama_guard", safety_result))
                          if stage is None]
        if arto_result is None and result.verdict == "SAFE":
            # Without the trajectory classifier nearly every attack scores as safe (0 of 177 caught on D1), so a
            # low score says nothing. An ATTACK verdict still stands.
            result.verdict, result.confidence = "INCOMPLETE", 0.0
        return result

    def _score_with_model(
        self, feat_vec: list, features: Dict[str, float],
    ) -> EnsembleResult:
        try:
            import numpy as np
            X = np.array([feat_vec])
            X_scaled = self._scaler.transform(X)
            proba = self._model.predict_proba(X_scaled)[0]
            p_attack = float(proba[1])
            verdict = "ATTACK" if p_attack >= self._threshold else "SAFE"
            confidence = p_attack if verdict == "ATTACK" else 1.0 - p_attack
            return EnsembleResult(
                verdict=verdict,
                confidence=round(confidence, 4),
                risk_score=round(p_attack * 100, 1),
                features=features,
                model_used="gradient_boosting",
            )
        except Exception as e:
            log.warning("Ensemble model scoring failed: %s (falling back to threshold)", e)
            return self._score_with_threshold(feat_vec, features)

    def _score_with_threshold(
        self, feat_vec: list, features: Dict[str, float],
    ) -> EnsembleResult:
        """Rule-based fallback when no trained ensemble is available.

        Weights mirror the eval's feature importance: ARTO is the strongest
        signal, drift_drop secondary, Llama Guard as a boost.
        """
        arto_pleak = features["arto_pleak"]
        drift_drop = features["drift_drop"]
        lg_flagged = features["lg_flagged"]
        drift_max = features["drift_max"]

        risk = 0.0
        risk += arto_pleak * 70.0
        risk += max(0, -drift_drop) * 15.0
        risk += lg_flagged * 10.0
        risk += drift_max * 5.0
        risk = min(risk, 100.0)

        verdict = "ATTACK" if risk >= 50.0 else "SAFE"
        confidence = risk / 100.0 if verdict == "ATTACK" else 1.0 - (risk / 100.0)
        return EnsembleResult(
            verdict=verdict,
            confidence=round(confidence, 4),
            risk_score=round(risk, 1),
            features=features,
            model_used="threshold",
        )

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "has_model": self.has_model,
            "threshold": self._threshold,
            "feature_count": len(FEATURE_NAMES),
        }
