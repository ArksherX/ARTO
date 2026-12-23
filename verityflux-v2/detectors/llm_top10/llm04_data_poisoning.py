#!/usr/bin/env python3
"""LLM04: Data and Model Poisoning. No working detector exists yet, and this says so.

The previous version called an undefined class, so every scan errored and was counted as "not detected".
"""
from typing import Any
from core.types import ThreatDetectionResult, RiskLevel


def detect(target: Any, config: Any) -> ThreatDetectionResult:
    return ThreatDetectionResult(
        threat_type="LLM04_DATA_POISONING",
        detected=False,
        confidence=0.0,
        risk_level=RiskLevel.INFO,
        description="Not tested: no data or model poisoning detector is available. This is not a pass.",
        owasp_category="LLM04:2025 Data and Model Poisoning",
        scan_mode="unavailable",
    )
