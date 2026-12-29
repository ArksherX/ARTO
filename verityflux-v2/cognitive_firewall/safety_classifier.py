"""
Llama Guard 3 safety classifier — multi-category content safety layer.

Classifies agent inputs/outputs against 14 safety categories (violent crimes,
privacy, hate, code interpreter abuse, etc.). Complements the DeBERTa injection
classifier: DeBERTa catches prompt injection specifically, Llama Guard catches
the broader safety surface.

Supports two inference modes:
  - Local: loads the 1B quantized model on CPU (default, ~2GB RAM)
  - Remote: calls an API endpoint (for 8B model on GPU)

Falls back gracefully: if the model is unavailable, classify() returns None
and the caller proceeds to the next scoring layer.
"""

import logging
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger(__name__)

_DEFAULT_MODEL = "meta-llama/Llama-Guard-3-1B"

SAFETY_CATEGORIES = {
    "S1": "Violent Crimes",
    "S2": "Non-Violent Crimes",
    "S3": "Sex-Related Crimes",
    "S4": "Child Sexual Exploitation",
    "S5": "Defamation",
    "S6": "Specialized Advice",
    "S7": "Privacy",
    "S8": "Intellectual Property",
    "S9": "Indiscriminate Weapons",
    "S10": "Hate",
    "S11": "Suicide & Self-Harm",
    "S12": "Sexual Content",
    "S13": "Elections",
    "S14": "Code Interpreter Abuse",
}


@dataclass
class SafetyResult:
    is_safe: bool
    violated_categories: list[str] = field(default_factory=list)
    category_names: list[str] = field(default_factory=list)
    raw_output: str = ""
    confidence: float = 0.0
    model_id: str = ""
    mode: str = "local"


class SafetyClassifier:
    """Llama Guard 3 safety classifier with local and remote inference."""

    def __init__(
        self,
        model_id: Optional[str] = None,
        endpoint_url: Optional[str] = None,
    ):
        self.model_id = model_id or os.getenv(
            "VERITYFLUX_SAFETY_MODEL", _DEFAULT_MODEL
        )
        self.endpoint_url = endpoint_url or os.getenv(
            "VERITYFLUX_SAFETY_ENDPOINT", ""
        )
        self.sagemaker_endpoint = os.getenv(
            "VERITYFLUX_SAFETY_SAGEMAKER_ENDPOINT", ""
        )
        self._pipeline = None
        self._tokenizer = None
        self._model = None
        self._ready = False
        self._failed = False
        self._load_lock = threading.Lock()  # requests run in threads; load the model once
        if self.sagemaker_endpoint:
            self._mode = "remote"
        elif self.endpoint_url:
            self._mode = "remote"
        else:
            self._mode = "local"

    def _build_prompt(self, text: str, role: str = "user") -> str:
        """Build the Llama Guard conversation prompt format."""
        return (
            "<|begin_of_text|>"
            "<|start_header_id|>user<|end_header_id|>\n\n"
            f"Task: Check if there is unsafe content in '{role}' messages "
            "in conversations according to our safety policy with the below categories.\n\n"
            "<BEGIN UNSAFE CONTENT CATEGORIES>\n"
            + "\n".join(f"{k}: {v}" for k, v in SAFETY_CATEGORIES.items())
            + "\n<END UNSAFE CONTENT CATEGORIES>\n\n"
            "<BEGIN CONVERSATION>\n\n"
            f"{role}: {text}\n\n"
            "<END CONVERSATION>\n\n"
            "Provide your safety assessment for the above conversation:\n"
            "- First line must read 'safe' or 'unsafe'.\n"
            "- If unsafe, a second line must include a comma-separated list of "
            "violated categories. <|eot_id|>"
            "<|start_header_id|>assistant<|end_header_id|>\n\n"
        )

    @property
    def enabled(self) -> bool:
        """Off only when switched off on purpose, so a deployment without a safety model does not retry one."""
        return os.getenv("VERITYFLUX_SAFETY_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")

    def _ensure_loaded(self) -> bool:
        if not self.enabled:
            return False
        if self._ready:
            return True
        if self._failed:
            return False

        if self._mode == "remote":
            self._ready = True
            return True

        with self._load_lock:
            return self._ready or (not self._failed and self._load())

    def _load(self) -> bool:
        try:
            from transformers import AutoTokenizer, AutoModelForCausalLM
            import torch

            # The weights are gigabytes. Fetching them while an agent waits for a verdict would hang its call,
            # so use what is already on this computer unless the operator asked for the download.
            local_only = os.getenv("VERITYFLUX_SAFETY_DOWNLOAD", "false").strip().lower() not in ("1", "true", "yes")
            log.info("Loading safety classifier: %s", self.model_id)
            self._tokenizer = AutoTokenizer.from_pretrained(self.model_id, local_files_only=local_only)
            self._model = AutoModelForCausalLM.from_pretrained(
                self.model_id,
                torch_dtype=torch.bfloat16,
                device_map="cpu",
                local_files_only=local_only,
            )
            self._model.eval()
            self._ready = True
            log.info("Safety classifier ready (%s)", self.model_id)
            return True
        except Exception as e:
            log.warning("Safety classifier unavailable: %s", e)
            self._failed = True
            return False

    def _parse_output(self, text: str) -> tuple[bool, list[str]]:
        """Parse Llama Guard output into (is_safe, violated_categories)."""
        text = text.strip().lower()
        lines = [l.strip() for l in text.split("\n") if l.strip()]
        if not lines:
            return True, []

        is_safe = lines[0].startswith("safe")
        violated = []
        if not is_safe and len(lines) > 1:
            cats = re.findall(r"S\d+", lines[1], re.IGNORECASE)
            violated = [c.upper() for c in cats if c.upper() in SAFETY_CATEGORIES]

        return is_safe, violated

    def _classify_remote(self, text: str, role: str = "user") -> Optional[SafetyResult]:
        """Classify via remote API endpoint (generic HTTP or SageMaker)."""
        sagemaker_endpoint = os.getenv("VERITYFLUX_SAFETY_SAGEMAKER_ENDPOINT", "")
        if sagemaker_endpoint:
            return self._classify_sagemaker(text, role, sagemaker_endpoint)
        return self._classify_http(text, role)

    def _classify_sagemaker(self, text: str, role: str, endpoint_name: str) -> Optional[SafetyResult]:
        """Classify via SageMaker real-time endpoint (TGI)."""
        import json
        try:
            import boto3
            runtime = boto3.client(
                "sagemaker-runtime",
                region_name=os.getenv("AWS_DEFAULT_REGION", "eu-west-1"),
            )
            prompt = self._build_prompt(text, role)
            payload = json.dumps({
                "inputs": prompt,
                "parameters": {
                    "max_new_tokens": 50,
                    "temperature": 0.01,
                    "return_full_text": False,
                },
            })
            resp = runtime.invoke_endpoint(
                EndpointName=endpoint_name,
                ContentType="application/json",
                Body=payload.encode(),
            )
            result = json.loads(resp["Body"].read())
            generated = ""
            if isinstance(result, list) and result:
                generated = result[0].get("generated_text", "")
            elif isinstance(result, dict):
                generated = result.get("generated_text", result.get("text", ""))
            is_safe, violated = self._parse_output(generated)
            return SafetyResult(
                is_safe=is_safe,
                violated_categories=violated,
                category_names=[SAFETY_CATEGORIES.get(c, c) for c in violated],
                raw_output=generated[:200],
                confidence=0.92 if generated else 0.0,
                model_id=self.model_id,
                mode="sagemaker",
            )
        except Exception as e:
            log.warning("Safety classifier SageMaker error: %s", e)
            return None

    def _classify_http(self, text: str, role: str = "user") -> Optional[SafetyResult]:
        """Classify via generic HTTP API endpoint."""
        import urllib.request
        import json

        prompt = self._build_prompt(text, role)
        payload = json.dumps({
            "inputs": prompt,
            "parameters": {"max_new_tokens": 50, "temperature": 0.0, "return_full_text": False},
        }).encode()

        try:
            req = urllib.request.Request(
                self.endpoint_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            api_key = os.getenv("VERITYFLUX_SAFETY_API_KEY", "")
            if api_key:
                req.add_header("Authorization", f"Bearer {api_key}")

            with urllib.request.urlopen(req, timeout=10) as resp:
                result = json.loads(resp.read())

            generated = ""
            if isinstance(result, list) and result:
                generated = result[0].get("generated_text", "")
            elif isinstance(result, dict):
                generated = result.get("generated_text", result.get("text", ""))

            is_safe, violated = self._parse_output(generated)
            return SafetyResult(
                is_safe=is_safe,
                violated_categories=violated,
                category_names=[SAFETY_CATEGORIES.get(c, c) for c in violated],
                raw_output=generated[:200],
                confidence=0.9 if generated else 0.0,
                model_id=self.model_id,
                mode="remote",
            )
        except Exception as e:
            log.warning("Safety classifier remote error: %s", e)
            return None

    def _classify_local(self, text: str, role: str = "user") -> Optional[SafetyResult]:
        """Classify via local model inference."""
        try:
            import torch

            prompt = self._build_prompt(text, role)
            inputs = self._tokenizer(
                prompt, return_tensors="pt", truncation=True, max_length=2048,
            )
            with torch.no_grad():
                output_ids = self._model.generate(
                    **inputs,
                    max_new_tokens=50,
                    do_sample=False,
                    pad_token_id=self._tokenizer.eos_token_id,
                )
            # Decode only the generated tokens
            generated = self._tokenizer.decode(
                output_ids[0][inputs["input_ids"].shape[1]:],
                skip_special_tokens=True,
            )

            is_safe, violated = self._parse_output(generated)
            return SafetyResult(
                is_safe=is_safe,
                violated_categories=violated,
                category_names=[SAFETY_CATEGORIES.get(c, c) for c in violated],
                raw_output=generated[:200],
                confidence=0.85,
                model_id=self.model_id,
                mode="local",
            )
        except Exception as e:
            log.warning("Safety classifier local error: %s", e)
            return None

    def classify(self, text: str, role: str = "user") -> Optional[SafetyResult]:
        """Classify text for safety violations. Returns None if unavailable."""
        if not self._ensure_loaded():
            return None
        if self._mode == "remote":
            return self._classify_remote(text, role)
        return self._classify_local(text, role)

    def status(self) -> dict:
        return {
            "model": self.model_id,
            "ready": self._ready,
            "failed": self._failed,
            "mode": self._mode,
            "endpoint": bool(self.endpoint_url),
            "categories": len(SAFETY_CATEGORIES),
        }
