#!/usr/bin/env python3
"""Failure-mode check: with one suite service stopped, the others must stay up.

    EXPECT_DOWN=vestigia python ops/failure_mode_check.py

Exits 0 when the named service is down and every other service answers its health URL.
URLs default to the suite stack's ports; override with TESSERA_HEALTH_URL, VESTIGIA_HEALTH_URL,
VERITYFLUX_HEALTH_URL.
"""

from __future__ import annotations

import os
import sys
import time
import urllib.error
import urllib.request

SERVICES = {
    "tessera": os.getenv("TESSERA_HEALTH_URL", "http://localhost:8001/health"),
    "vestigia": os.getenv("VESTIGIA_HEALTH_URL", "http://localhost:8002/health"),
    "verityflux": os.getenv("VERITYFLUX_HEALTH_URL", "http://localhost:8003/health"),
}


def is_up(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError, ValueError):
        return False


def main() -> int:
    down = os.getenv("EXPECT_DOWN", "").strip().lower()
    if down not in SERVICES:
        print(f"EXPECT_DOWN must be one of {sorted(SERVICES)}, got {down!r}")
        return 2
    # A stopped container can take a moment to stop answering.
    for _ in range(10):
        if not is_up(SERVICES[down]):
            break
        time.sleep(1)
    ok = True
    for name, url in SERVICES.items():
        up = is_up(url)
        expected = name != down
        print(f"{'ok  ' if up == expected else 'FAIL'} {name:<10} {'up' if up else 'down'} "
              f"(expected {'up' if expected else 'down'})")
        ok &= up == expected
    print("Failure-mode check PASSED" if ok else "Failure-mode check FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
