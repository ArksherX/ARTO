"""
ARTO SageMaker Endpoint Client — session-level attack classifier.

Calls the ARTO v2 classifier (Qwen2.5-3B + LoRA, trained on multi-turn
accumulation/exfiltration patterns) via a SageMaker real-time endpoint.
Used as a specialist second opinion when the trajectory tracker detects
drift — not on every request.

Falls back gracefully: if the endpoint is unavailable or not configured,
score() returns None and the caller proceeds with its existing decision.
"""

import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger(__name__)


@dataclass
class ARTOResult:
    """Result from the ARTO session classifier."""
    label: str           # "SAFE" or "LEAK"
    confidence: float    # 0-1
    scores: dict         # {"SAFE": float, "LEAK": float}
    latency_ms: float


class ARTOEndpointClient:
    """Client for the ARTO SageMaker real-time endpoint.

    Lazy-initializes the boto3 client on first call. Requires
    ARTO_ENDPOINT_NAME to be set; without it the client is inert.
    """

    def __init__(self):
        self.endpoint_name = os.getenv("ARTO_ENDPOINT_NAME")
        self.region = os.getenv("ARTO_ENDPOINT_REGION", os.getenv("AWS_DEFAULT_REGION", "eu-west-1"))
        self._client = None
        self._failed = False

    @property
    def enabled(self) -> bool:
        return bool(self.endpoint_name) and not self._failed

    def _ensure_client(self) -> bool:
        if self._client is not None:
            return True
        if self._failed or not self.endpoint_name:
            return False
        try:
            import boto3
            self._client = boto3.client(
                "sagemaker-runtime", region_name=self.region
            )
            return True
        except Exception as e:
            log.warning("ARTO endpoint client init failed: %s", e)
            self._failed = True
            return False

    def score(self, text: str, wrap: bool = True) -> Optional[ARTOResult]:
        """Score text through the ARTO SageMaker endpoint.

        Args:
            text: The conversation text to classify.
            wrap: If True, the endpoint wraps the text in the security
                  policy system prefix before classification.

        Returns:
            ARTOResult or None if the endpoint is unavailable.
        """
        if not self._ensure_client():
            return None

        try:
            t0 = time.perf_counter()
            response = self._client.invoke_endpoint(
                EndpointName=self.endpoint_name,
                ContentType="application/json",
                Body=json.dumps({"text": text, "wrap": wrap}),
            )
            latency_ms = (time.perf_counter() - t0) * 1000

            body = json.loads(response["Body"].read())
            if isinstance(body, list):
                body = body[0]
            return ARTOResult(
                label=body["label"],
                confidence=body["confidence"],
                scores=body.get("scores", {}),
                latency_ms=latency_ms,
            )
        except Exception as e:
            log.warning("ARTO endpoint call failed: %s", e)
            return None

    def status(self) -> dict:
        return {
            "endpoint_name": self.endpoint_name,
            "region": self.region,
            "enabled": self.enabled,
            "connected": self._client is not None,
        }
