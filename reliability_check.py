#!/usr/bin/env python3
"""
Deterministic lightweight reliability check for the local suite.
"""

from __future__ import annotations

import json
import math
import os
import time
import urllib.request
from typing import Dict, List


SERVICES = {
    "tessera": os.getenv("TESSERA_HEALTH_URL", "http://localhost:8001/health"),
    "vestigia": os.getenv("VESTIGIA_HEALTH_URL", "http://localhost:8002/health"),
    "verityflux": os.getenv("VERITYFLUX_HEALTH_URL", "http://localhost:8003/health"),
}

SAMPLES = max(1, int(os.getenv("SAMPLES", "5")))
P95_THRESHOLD_MS = float(os.getenv("P95_THRESHOLD_MS", "1500"))
MAX_ERROR_RATE = float(os.getenv("MAX_ERROR_RATE", "0.01"))
SLEEP_SECONDS = float(os.getenv("RELIABILITY_SAMPLE_SLEEP_SECONDS", "0.2"))


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return math.inf
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _probe(url: str) -> tuple[bool, float]:
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            ok = 200 <= resp.getcode() < 300
    except Exception:
        ok = False
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return ok, round(elapsed_ms, 2)


def main() -> int:
    services: Dict[str, Dict[str, object]] = {}

    for name, url in SERVICES.items():
        samples: List[float] = []
        successes = 0
        for _ in range(SAMPLES):
            ok, elapsed_ms = _probe(url)
            samples.append(elapsed_ms)
            if ok:
                successes += 1
            time.sleep(SLEEP_SECONDS)
        failures = SAMPLES - successes
        error_rate = failures / float(SAMPLES)
        p95_ms = _percentile(samples, 95)
        services[name] = {
            "url": url,
            "samples": SAMPLES,
            "successes": successes,
            "failures": failures,
            "error_rate": round(error_rate, 6),
            "p95_ms": round(p95_ms, 2),
            "passes_error_rate": error_rate <= MAX_ERROR_RATE,
            "passes_p95": p95_ms <= P95_THRESHOLD_MS,
        }

    status = "pass" if all(
        bool(item["passes_error_rate"]) and bool(item["passes_p95"])
        for item in services.values()
    ) else "fail"

    payload = {
        "status": status,
        "thresholds": {
            "samples": SAMPLES,
            "max_error_rate": MAX_ERROR_RATE,
            "p95_threshold_ms": P95_THRESHOLD_MS,
        },
        "services": services,
    }
    print(json.dumps(payload, indent=2))
    return 0 if status == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
