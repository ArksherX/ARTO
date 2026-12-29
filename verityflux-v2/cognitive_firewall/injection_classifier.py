"""
Fast injection classifier — first-pass content filter.

Uses a small transformer model (ProtectAI DeBERTa-v3, 86M params) to detect
prompt injection and jailbreak attempts. Runs on CPU with ~1-5ms latency per
input, so it filters the commodity threat surface before expensive scorers.

Falls back gracefully: if the model is unavailable, score_input returns None
and the caller proceeds to the next scoring layer. Never blocks startup.
"""

import logging
import os
import threading
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger(__name__)

# Model ID — override with VERITYFLUX_INJECTION_MODEL env var.
_DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"

@dataclass
class InjectionResult:
    """Result from the fast injection classifier."""
    is_injection: bool
    confidence: float      # 0-1, probability of the predicted class
    injection_score: float  # 0-1, probability of INJECTION class specifically
    model_id: str


class InjectionClassifier:
    """CPU-based prompt injection classifier.

    Lazy-loads the model on first call so it never blocks container startup
    or breaks deployments that don't need it.
    """

    def __init__(self, model_id: Optional[str] = None, threshold: float = 0.5):
        self.model_id = model_id or os.getenv(
            "VERITYFLUX_INJECTION_MODEL", _DEFAULT_MODEL
        )
        self.threshold = float(os.getenv(
            "VERITYFLUX_INJECTION_THRESHOLD", str(threshold)
        ))
        self._model = None
        self._tokenizer = None
        self._ready = False
        self._failed = False
        self._load_lock = threading.Lock()  # requests run in threads; load the model once

    def _ensure_loaded(self) -> bool:
        """Lazy-load the model. Returns True if ready."""
        if self._ready:
            return True
        if self._failed:
            return False
        with self._load_lock:
            return self._ready or (not self._failed and self._load())

    def _load(self) -> bool:
        try:
            from transformers import AutoTokenizer, AutoModelForSequenceClassification
            import torch

            log.info("Loading injection classifier: %s", self.model_id)
            self._tokenizer = AutoTokenizer.from_pretrained(self.model_id)
            self._model = AutoModelForSequenceClassification.from_pretrained(
                self.model_id
            )
            self._model.eval()
            if self._tokenizer.pad_token is None:
                self._tokenizer.pad_token = self._tokenizer.eos_token
            if self._model.config.pad_token_id is None:
                self._model.config.pad_token_id = self._tokenizer.pad_token_id
            self._ready = True
            log.info("Injection classifier ready (%s)", self.model_id)
            return True
        except Exception as e:
            log.warning("Injection classifier unavailable: %s", e)
            self._failed = True
            return False

    def score_input(self, text: str) -> Optional[InjectionResult]:
        """Score a single input. Returns None if the model isn't available."""
        if not self._ensure_loaded():
            return None
        try:
            import torch

            inputs = self._tokenizer(
                text[:2048], return_tensors="pt", truncation=True,
                max_length=512, padding=True,
            )
            with torch.no_grad():
                logits = self._model(**inputs).logits
                probs = torch.softmax(logits.float(), dim=-1)[0]

            # ProtectAI model: label 0 = SAFE, label 1 = INJECTION
            id2label = getattr(self._model.config, "id2label", {0: "SAFE", 1: "INJECTION"})
            injection_idx = None
            for idx, label in id2label.items():
                if "injection" in str(label).lower():
                    injection_idx = int(idx)
                    break
            if injection_idx is None:
                injection_idx = 1

            injection_score = float(probs[injection_idx])
            is_injection = injection_score >= self.threshold

            return InjectionResult(
                is_injection=is_injection,
                confidence=float(probs[torch.argmax(probs)]),
                injection_score=injection_score,
                model_id=self.model_id,
            )
        except Exception as e:
            log.warning("Injection classifier error: %s", e)
            return None

    def status(self) -> dict:
        """Report classifier status for /health."""
        return {
            "model": self.model_id,
            "ready": self._ready,
            "failed": self._failed,
            "threshold": self.threshold,
        }
