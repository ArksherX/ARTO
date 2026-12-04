#!/usr/bin/env python3
"""
Lightweight suite preflight checks.

This script is intentionally dependency-light so it can run before the full
stack starts in local launches and CI.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
STRICT = os.getenv("SUITE_STRICT_MODE", "false").lower() in ("1", "true", "yes")
DEFAULT_TESSERA_ADMIN_KEY = "tessera-demo-key-change-in-production"
DEFAULT_VERITYFLUX_API_KEY = "vf_admin_demo_key"
DEFAULT_MCP_SECRET = "verityflux-mcp-dev-secret-change-in-production"
DEFAULT_MANIFEST_KEY = "default-manifest-signing-key"
DEFAULT_VESTIGIA_PLATFORM_ADMIN_KEY = "change-me"


def _env_enabled(name: str) -> bool:
    return os.getenv(name, "false").lower() in ("1", "true", "yes")


def _check_secret() -> tuple[bool, str]:
    secret = os.getenv("TESSERA_SECRET_KEY", "")
    if not secret:
        return (not STRICT, "TESSERA_SECRET_KEY missing")
    if len(secret.encode("utf-8")) < 64:
        return False, "TESSERA_SECRET_KEY must be at least 64 bytes"
    return True, "TESSERA_SECRET_KEY present"


def _check_non_default(name: str, default_value: str) -> tuple[bool, str]:
    value = os.getenv(name, "")
    if not value:
        return (not STRICT, f"{name} missing")
    if STRICT and value == default_value:
        return False, f"{name} is still using a demo/default value"
    return True, f"{name} present"


def _path_exists(path_str: str) -> tuple[bool, str]:
    path = ROOT / path_str
    return path.exists(), path_str


def _check_non_wildcard_origins(name: str) -> tuple[bool, str]:
    value = os.getenv(name, "").strip()
    if not value:
        return (not STRICT, f"{name} missing")
    origins = [item.strip() for item in value.split(",") if item.strip()]
    if STRICT and ("*" in origins or not origins):
        return False, f"{name} must not contain wildcard origins in strict mode"
    return True, f"{name} present"


def main() -> int:
    checks: list[dict[str, object]] = []

    ok, message = _check_secret()
    checks.append({"name": "tessera_secret", "ok": ok, "detail": message})
    for env_name, default_value in (
        ("TESSERA_ADMIN_KEY", DEFAULT_TESSERA_ADMIN_KEY),
        ("VERITYFLUX_API_KEY", DEFAULT_VERITYFLUX_API_KEY),
        ("VERITYFLUX_MCP_TOOL_SECRET", DEFAULT_MCP_SECRET),
        ("VERITYFLUX_MANIFEST_KEY", DEFAULT_MANIFEST_KEY),
    ):
        ok, message = _check_non_default(env_name, default_value)
        checks.append({"name": env_name, "ok": ok, "detail": message})

    ok, message = _check_non_wildcard_origins("VERITYFLUX_ALLOWED_ORIGINS")
    checks.append({"name": "VERITYFLUX_ALLOWED_ORIGINS", "ok": ok, "detail": message})
    if _env_enabled("VERITYFLUX_ENABLE_JWT"):
        ok, message = _check_non_default("VERITYFLUX_JWT_SECRET", "")
        checks.append({"name": "VERITYFLUX_JWT_SECRET", "ok": ok, "detail": message})

    vestigia_salt = os.getenv("VESTIGIA_SECRET_SALT", "")
    checks.append({
        "name": "VESTIGIA_SECRET_SALT",
        "ok": bool(vestigia_salt) or not STRICT,
        "detail": "VESTIGIA_SECRET_SALT present" if vestigia_salt else "VESTIGIA_SECRET_SALT missing",
    })
    if os.getenv("VESTIGIA_MULTI_TENANT", "false").lower() in ("1", "true", "yes"):
        ok, message = _check_non_default("VESTIGIA_PLATFORM_ADMIN_KEY", DEFAULT_VESTIGIA_PLATFORM_ADMIN_KEY)
        checks.append({"name": "VESTIGIA_PLATFORM_ADMIN_KEY", "ok": ok, "detail": message})

    for required in (
        "launch_suite.sh",
        "tessera/api_server.py",
        "vestigia/api_server.py",
        "verityflux-v2/api/v2/main.py",
        "ops/failure_mode_e2e.py",
        "ops/soak_slo_report.py",
    ):
        exists, detail = _path_exists(required)
        checks.append({"name": required, "ok": exists, "detail": detail})

    status = "pass" if all(bool(item["ok"]) for item in checks) else "fail"
    payload = {
        "status": status,
        "strict": STRICT,
        "checks": checks,
    }
    print(json.dumps(payload, indent=2))
    return 0 if status == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
