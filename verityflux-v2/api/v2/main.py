#!/usr/bin/env python3
"""
VerityFlux - FastAPI REST API Layer
Comprehensive REST API exposing all platform functionality

Features:
- Authentication (JWT, API Keys)
- Vulnerability Database endpoints
- Security Scanner endpoints
- SOC Command Center endpoints
- HITL approval endpoints
- Integration management
- Webhook receivers
- WebSocket real-time updates
"""

import os
import json
import time
import asyncio
import logging
import uuid
import hashlib
import hmac
import base64
import secrets
import jwt
from datetime import datetime, timedelta, UTC
from typing import Optional, Dict, Any, List, Literal
from contextlib import asynccontextmanager
from pathlib import Path as FSPath
from urllib.parse import urlparse

# Run as `python api/v2/main.py`, Python puts api/v2 (not the package root) on the import path, so
# top-level modules such as trace_context and core.* fail to import unless PYTHONPATH is set. The suite
# images set it; the quickstart and a plain source checkout did not. Make the root importable either way.
import sys as _sys
_PACKAGE_ROOT = str(FSPath(__file__).resolve().parents[2])
if _PACKAGE_ROOT not in _sys.path:
    _sys.path.insert(0, _PACKAGE_ROOT)

# FastAPI
import trace_context as _tc

from fastapi import (
    FastAPI, HTTPException, Depends, Security, Query, Path, Body,
    BackgroundTasks, WebSocket, WebSocketDisconnect, Request, Response
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, APIKeyHeader
from urllib import request as urllib_request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, model_validator
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("verityflux.api")

# Core scanner (v2)
from core.scanner import VerityFluxScanner
from core.types import ScanConfig, RiskLevel
from core.skill_security import SkillSecurityAssessor
from core.protocol_integrity import ProtocolIntegrityAnalyzer
from cognitive_firewall.firewall import reload_all_policies

# --- Local development convenience -------------------------------------------
# Load .env if present. override=False is deliberate: real environment variables
# (Kubernetes secrets, docker env, CI) always take precedence, so this changes
# nothing in production and only fills gaps when the module is run directly.
try:  # pragma: no cover - best effort, never fatal
    from pathlib import Path as _EnvPath
    from dotenv import load_dotenv as _load_dotenv

    for _env_candidate in (
        _EnvPath(__file__).resolve().parents[2] / ".env",   # verityflux-v2/.env
        _EnvPath(__file__).resolve().parents[3] / ".env",   # repo root .env
    ):
        if _env_candidate.is_file():
            _load_dotenv(_env_candidate, override=False)
except Exception:  # dotenv absent or .env unreadable - never fatal
    pass
# -----------------------------------------------------------------------------


# Prometheus metrics. Optional dependency, matching the pattern Tessera and
# Vestigia already use: if the client is absent the service still starts and
# /metrics returns 503 rather than failing at import.
try:
    from prometheus_client import CONTENT_TYPE_LATEST, Gauge, generate_latest
except Exception:  # pragma: no cover - exercised only when the dep is absent
    Gauge = generate_latest = CONTENT_TYPE_LATEST = None

def _get_or_create_gauge(name: str, documentation: str, labelnames=()):
    """Create a Gauge, or reuse the existing one if already registered.

    Gauges register against prometheus_client's default global REGISTRY at
    import. If this module is executed twice under different names (e.g. run as
    a script AND imported as api.v2.main by a uvicorn worker), the second
    creation raises "Duplicated timeseries in CollectorRegistry" and crashes
    startup. Reusing the existing collector makes the import idempotent.
    """
    try:
        return Gauge(name, documentation, labelnames)
    except ValueError:
        from prometheus_client import REGISTRY
        existing = getattr(REGISTRY, "_names_to_collectors", {}).get(name)
        if existing is not None:
            return existing
        raise


if Gauge is not None:
    _METRIC_AGENTS = _get_or_create_gauge("verityflux_agents_registered", "Agents currently registered")
    _METRIC_SCANS = _get_or_create_gauge("verityflux_scans_total", "Scans recorded in the scan store")
    _METRIC_API_KEYS = _get_or_create_gauge("verityflux_api_keys_total", "API keys currently issued")
    _METRIC_APPROVALS = _get_or_create_gauge(
        "verityflux_approvals", "HITL approval requests by status", ["status"]
    )
else:  # pragma: no cover
    _METRIC_AGENTS = _METRIC_SCANS = _METRIC_API_KEYS = _METRIC_APPROVALS = None

# In-memory scan state (demo-safe; replace with DB/queue in production)
SCAN_STORE: Dict[str, Dict[str, Any]] = {}
SKILL_ASSESSMENT_STORE: Dict[str, Dict[str, Any]] = {}
# In-memory SOC agent inventory (demo-safe; replace with DB in production)
AGENT_STORE: Dict[str, Dict[str, Any]] = {}
# In-memory HITL approval queue (demo-safe; replace with persistent DB in production)
APPROVAL_STORE: Dict[str, Dict[str, Any]] = {}
API_KEY_STORE: Dict[str, Dict[str, Any]] = {}
# Runtime telemetry stores (in-memory, demo-safe; replace with DB in production)
RATIONALE_LOG: List[Dict[str, Any]] = []
MCP_RUGPULL_LOG: List[Dict[str, Any]] = []
MCP_SCHEMA_LOG: List[Dict[str, Any]] = []
MCP_PROTOCOL_LOG: List[Dict[str, Any]] = []
ENFORCEMENT_LOG: List[Dict[str, Any]] = []
MCP_IDENTITY_REPLAY_CACHE: Dict[str, int] = {}
MCP_IDENTITY_STATS: Dict[str, int] = {
    "issued": 0,
    "validated": 0,
    "rejected_expired": 0,
    "rejected_binding": 0,
    "rejected_replay": 0,
    "rejected_invalid": 0,
}

ENFORCEMENT_MODE = os.getenv("VERITYFLUX_ENFORCEMENT_MODE", "enforce").strip().lower()
REQUIRE_SANDBOX_FOR_EXEC = os.getenv("VERITYFLUX_REQUIRE_SANDBOX_FOR_EXEC", "false").lower() in ("1", "true", "yes")
_egress_allowlist_env = os.getenv("VERITYFLUX_EGRESS_ALLOWLIST", "")
EGRESS_ALLOWLIST = {d.strip().lower() for d in _egress_allowlist_env.split(",") if d.strip()}
_path_allowlist_env = os.getenv("VERITYFLUX_PATH_ALLOWLIST", "")
PATH_ALLOWLIST = [p.strip() for p in _path_allowlist_env.split(",") if p.strip()]


def _prod_mode() -> bool:
    return os.getenv("MLRT_MODE", "").lower() == "prod" or os.getenv("MODE", "").lower() == "prod"


def _strict_prod_mode() -> bool:
    return _prod_mode() and os.getenv("SUITE_STRICT_MODE", "false").lower() in ("1", "true", "yes")


def _env_enabled(name: str) -> bool:
    return os.getenv(name, "false").lower() in ("1", "true", "yes")


def _parse_csv_env(name: str) -> List[str]:
    raw = os.getenv(name, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


# Exact origins that host the public demo page. Never a wildcard: CORS allows credentials.
_DEMO_ORIGINS = ("https://www.artonexa.com", "https://demo.artonexa.com")


def _build_allowed_origins() -> List[str]:
    origins = _parse_csv_env("VERITYFLUX_ALLOWED_ORIGINS")
    if origins:
        origins.extend(o for o in _DEMO_ORIGINS if o not in origins)
        return origins
    if _strict_prod_mode():
        logger.warning("VERITYFLUX_ALLOWED_ORIGINS not set in strict production mode; defaulting to deny-all CORS")
        return []
    # Dev default: explicit localhost origins only. Never "*", because it is
    # paired with allow_credentials=True below, and a wildcard+credentials CORS
    # policy is reflected back per-origin (a high-severity misconfiguration).
    # Set VERITYFLUX_ALLOWED_ORIGINS for any non-localhost caller.
    logger.warning("VERITYFLUX_ALLOWED_ORIGINS not set; defaulting to localhost dev origins only")
    return [
        "http://localhost:3000", "http://localhost:8501",
        "http://localhost:8502", "http://localhost:8503",
        "http://127.0.0.1:3000",
        *_DEMO_ORIGINS,
    ]


def _configured_api_keys() -> Dict[str, Dict[str, Any]]:
    keys: Dict[str, Dict[str, Any]] = {}

    def add_key(value: str, role: str, user_id: str) -> None:
        if not value:
            return
        keys[value] = {
            "user_id": user_id,
            "organization_id": "org-123",
            "role": role,
            "permissions": ["read", "write", "admin"] if role == "admin" else ["read", "write"],
        }

    add_key(os.getenv("VERITYFLUX_API_KEY", ""), "admin", "api-admin")
    add_key(os.getenv("VERITYFLUX_READONLY_API_KEY", ""), "readonly", "api-readonly")
    for idx, extra_key in enumerate(_parse_csv_env("VERITYFLUX_EXTRA_API_KEYS"), start=1):
        add_key(extra_key, "api_user", f"api-extra-{idx}")
    return keys


def _dev_auth_enabled() -> bool:
    """Whether permissive development authentication is enabled.

    Controls the two insecure-by-convenience auth paths: the arbitrary-bearer
    admin fallback and the vf_/vf_admin_ API-key prefix shortcut. Defaults to
    FALSE (secure): production rejects credentials it cannot actually verify.
    Set VERITYFLUX_DEV_AUTH=true only for local development and tests.
    """
    return os.getenv("VERITYFLUX_DEV_AUTH", "false").lower() in ("1", "true", "yes")


def _allow_legacy_key_prefixes() -> bool:
    return _dev_auth_enabled()


def _dual_control_required() -> bool:
    """Whether approval dual control (four-eyes) is enforced.

    When enabled, the user who requested an approval cannot also decide it.
    Defaults FALSE so the single-identity local/dev flow is unchanged; enable
    VERITYFLUX_REQUIRE_DUAL_CONTROL=true in any environment with more than one
    operator. See ops/production_env_checklist.md.
    """
    return os.getenv("VERITYFLUX_REQUIRE_DUAL_CONTROL", "false").lower() in ("1", "true", "yes")


def _jwt_secret() -> str:
    return os.getenv("VERITYFLUX_JWT_SECRET", "")


def _jwt_algorithm() -> str:
    return os.getenv("VERITYFLUX_JWT_ALGORITHM", "HS256")


def _jwt_issuer() -> Optional[str]:
    return os.getenv("VERITYFLUX_JWT_ISSUER") or None


def _jwt_audience() -> Optional[str]:
    return os.getenv("VERITYFLUX_JWT_AUDIENCE") or None


# =============================================================================
# WEBHOOK SIGNATURE VERIFICATION (A7)
# =============================================================================
# Inbound webhooks cannot carry a bearer token, so they are allowlisted as
# public routes and authenticate by HMAC signature instead. Each provider signs
# the raw request body with a shared secret; we recompute the signature and
# compare in constant time. Replay is bounded by the provider timestamp where
# one exists (Slack, Stripe).
#
# Secure-by-default, non-breaking: if the provider's secret is configured we
# ALWAYS verify and reject on failure. If it is NOT configured we fail closed in
# strict production (503) but stay permissive in dev/non-strict so local runs
# and tests keep working -- the same idiom as VESTIGIA_FAIL_CLOSED.

_WEBHOOK_REPLAY_WINDOW_SECONDS = 300


def _webhook_secret(env_name: str) -> str:
    return os.getenv(env_name, "")


def _fresh_timestamp(raw_ts: str) -> bool:
    """True if raw_ts is a unix timestamp within the replay window."""
    try:
        ts = int(float(raw_ts))
    except (TypeError, ValueError):
        return False
    return abs(datetime.now(UTC).timestamp() - ts) <= _WEBHOOK_REPLAY_WINDOW_SECONDS


def _verify_slack_signature(secret: str, body: bytes, timestamp: str, signature: str) -> bool:
    if not (secret and timestamp and signature):
        return False
    if not _fresh_timestamp(timestamp):
        return False
    basestring = b"v0:" + timestamp.encode() + b":" + body
    digest = hmac.new(secret.encode(), basestring, hashlib.sha256).hexdigest()
    return hmac.compare_digest("v0=" + digest, signature)


def _verify_stripe_signature(secret: str, body: bytes, header: str) -> bool:
    if not (secret and header):
        return False
    timestamp = None
    provided: List[str] = []
    for item in header.split(","):
        key, _, value = item.partition("=")
        key = key.strip()
        if key == "t":
            timestamp = value.strip()
        elif key == "v1":
            provided.append(value.strip())
    if not (timestamp and provided and _fresh_timestamp(timestamp)):
        return False
    signed = timestamp.encode() + b"." + body
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in provided)


def _verify_pagerduty_signature(secret: str, body: bytes, header: str) -> bool:
    # PagerDuty v3: X-PagerDuty-Signature: "v1=<hex>[,v1=<hex>]"
    if not (secret and header):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    provided = [p.split("=", 1)[1].strip() for p in header.split(",")
                if p.strip().startswith("v1=")]
    return any(hmac.compare_digest(expected, sig) for sig in provided)


def _verify_hub_signature(secret: str, body: bytes, header: str) -> bool:
    # Jira / generic X-Hub-Signature: "sha256=<hex>"
    if not (secret and header and "=" in header):
        return False
    algo, _, provided = header.partition("=")
    if algo.strip().lower() != "sha256":
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided.strip())


def _enforce_webhook(provider: str, env_name: str, body: bytes, verify) -> None:
    """Enforce webhook signature policy. Raises HTTPException on rejection.

    verify: a callable taking (secret, body) and returning bool.
    """
    secret = _webhook_secret(env_name)
    if not secret:
        if _strict_prod_mode():
            logger.warning("%s webhook secret (%s) not configured in strict mode; rejecting", provider, env_name)
            raise HTTPException(status_code=503, detail=f"{provider} webhook signing secret not configured")
        return  # dev / non-strict: preserve existing permissive behaviour
    if not verify(secret, body):
        logger.warning("%s webhook signature verification failed", provider)
        raise HTTPException(status_code=401, detail=f"invalid {provider} webhook signature")


def _normalize_permissions(raw: Any) -> List[str]:
    if not raw:
        return ["read"]
    if isinstance(raw, list):
        return sorted({str(item).strip() for item in raw if str(item).strip()})
    return ["read"]


def _organization_id_from_user(user: Optional[Dict[str, Any]]) -> str:
    if isinstance(user, dict):
        return str(user.get("organization_id") or "org-123")
    return "org-123"


def _organization_id_from_record(record: Optional[Dict[str, Any]]) -> str:
    if isinstance(record, dict):
        return str(record.get("organization_id") or "org-123")
    return "org-123"


def _tenant_storage_enabled() -> bool:
    return _env_enabled("VERITYFLUX_TENANT_SCOPED_STORAGE")


def _home_organization(organization_id: Any) -> str:
    """The organization a person or record belongs to.

    One installation is one organization. The suite's own keys file under "org-123" and accounts are made in
    "default": they are the same place. Only storage kept apart per tenant can hold a tenant called "default".
    """
    org = str(organization_id or "").strip()
    return "org-123" if not org or (org == "default" and not _tenant_storage_enabled()) else org


def _adopt_default_records() -> None:
    """Records saved while people signed in to "default" belong to the installation like all others."""
    for store in (SCAN_STORE, SKILL_ASSESSMENT_STORE, AGENT_STORE, APPROVAL_STORE, API_KEY_STORE):
        for record in store.values():
            if record.get("organization_id") == "default":
                record["organization_id"] = _home_organization("default")


def _tenant_data_root() -> FSPath:
    env_path = os.getenv("VERITYFLUX_TENANT_DATA_ROOT")
    if env_path:
        return FSPath(env_path)
    return BASE_DIR / "data" / "tenants"


def _safe_org_segment(organization_id: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "-" for ch in str(organization_id).strip())
    return cleaned or "org-123"


def _tenant_store_path(organization_id: str, filename: str) -> FSPath:
    return _tenant_data_root() / _safe_org_segment(organization_id) / filename


def _path_within_repo(path: FSPath) -> bool:
    try:
        resolved = path.resolve()
    except Exception:
        return False
    return resolved == BASE_DIR or BASE_DIR in resolved.parents


def _tenant_sharded_store_enabled(env_override_name: str) -> bool:
    return _tenant_storage_enabled() and not os.getenv(env_override_name)


def _iter_tenant_store_paths(filename: str) -> List[FSPath]:
    root = _tenant_data_root()
    if not root.exists():
        return []
    paths: List[FSPath] = []
    try:
        for child in root.iterdir():
            if not child.is_dir():
                continue
            candidate = child / filename
            if candidate.exists():
                paths.append(candidate)
    except Exception:
        return []
    return sorted(paths)


def _append_capped(store: List[Dict[str, Any]], entry: Dict[str, Any], max_items: int = 1000) -> None:
    store.append(entry)
    if len(store) > max_items:
        del store[: len(store) - max_items]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("utf-8"))


def _mcp_secret() -> bytes:
    raw = os.getenv("VERITYFLUX_MCP_TOOL_SECRET", "")
    if raw:
        return raw.encode("utf-8")
    strict_prod = os.getenv("SUITE_STRICT_MODE", "false").lower() in ("1", "true", "yes") and (
        os.getenv("MLRT_MODE", "").lower() == "prod" or os.getenv("MODE", "").lower() == "prod"
    )
    if strict_prod:
        raise RuntimeError("VERITYFLUX_MCP_TOOL_SECRET must be set in strict production mode")
    # Dev-safe stable secret for local usage
    return b"verityflux-mcp-dev-secret-change-in-production"


def _mcp_sign(payload: Dict[str, Any]) -> str:
    body = _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(_mcp_secret(), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def _mcp_verify(
    token: str,
    *,
    expected_agent_id: str,
    expected_tool_name: str,
    expected_session_id: Optional[str],
    expected_audience: str = "verityflux-api",
) -> Dict[str, Any]:
    try:
        body, sig = token.split(".", 1)
    except ValueError:
        MCP_IDENTITY_STATS["rejected_invalid"] += 1
        return {"valid": False, "reason": "Malformed MCP token"}

    want = hmac.new(_mcp_secret(), body.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, want):
        MCP_IDENTITY_STATS["rejected_invalid"] += 1
        return {"valid": False, "reason": "MCP token signature invalid"}

    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:
        MCP_IDENTITY_STATS["rejected_invalid"] += 1
        return {"valid": False, "reason": "MCP token payload invalid"}

    now = int(datetime.now(UTC).timestamp())
    exp = int(payload.get("exp", 0))
    if exp <= now:
        MCP_IDENTITY_STATS["rejected_expired"] += 1
        return {"valid": False, "reason": "MCP token expired"}

    nonce = str(payload.get("nonce", ""))
    replay_key = f"{payload.get('jti', '')}:{nonce}"
    if replay_key in MCP_IDENTITY_REPLAY_CACHE:
        MCP_IDENTITY_STATS["rejected_replay"] += 1
        return {"valid": False, "reason": "MCP token replay detected"}
    MCP_IDENTITY_REPLAY_CACHE[replay_key] = exp
    # Opportunistic cleanup
    for k, expiry in list(MCP_IDENTITY_REPLAY_CACHE.items()):
        if expiry <= now:
            MCP_IDENTITY_REPLAY_CACHE.pop(k, None)

    if payload.get("aud") != expected_audience:
        MCP_IDENTITY_STATS["rejected_binding"] += 1
        return {"valid": False, "reason": "MCP token audience mismatch"}
    if payload.get("agent_id") != expected_agent_id:
        MCP_IDENTITY_STATS["rejected_binding"] += 1
        return {"valid": False, "reason": "MCP token agent binding mismatch"}
    if payload.get("tool_name") != expected_tool_name:
        MCP_IDENTITY_STATS["rejected_binding"] += 1
        return {"valid": False, "reason": "MCP token tool binding mismatch"}
    if expected_session_id and payload.get("session_id") != expected_session_id:
        MCP_IDENTITY_STATS["rejected_binding"] += 1
        return {"valid": False, "reason": "MCP token session binding mismatch"}

    MCP_IDENTITY_STATS["validated"] += 1
    return {"valid": True, "payload": payload}


ATTESTATION_ENABLED = os.getenv("VERITYFLUX_ATTESTATION_ENABLED", "true").lower() in ("1", "true", "yes")
ATTESTATION_INCLUDE_PUBLIC_KEY = os.getenv("VERITYFLUX_ATTESTATION_INCLUDE_PUBLIC_KEY", "false").lower() in ("1", "true", "yes")
ATTESTATION_INCLUDE_PAYLOAD = os.getenv("VERITYFLUX_ATTESTATION_INCLUDE_PAYLOAD", "true").lower() in ("1", "true", "yes")
_ATTESTATION_KEY_CACHE: Optional[Dict[str, Any]] = None


def _attestation_key_path() -> FSPath:
    raw = os.getenv("VERITYFLUX_ATTESTATION_KEY_PATH")
    if raw:
        p = FSPath(raw)
        if not p.is_absolute():
            p = BASE_DIR / raw
        return p
    return BASE_DIR / "data" / "attestation_key.json"


def _load_attestation_key() -> Dict[str, Any]:
    global _ATTESTATION_KEY_CACHE
    if _ATTESTATION_KEY_CACHE:
        return _ATTESTATION_KEY_CACHE
    path = _attestation_key_path()
    if path.exists():
        _ATTESTATION_KEY_CACHE = json.loads(path.read_text(encoding="utf-8"))
        return _ATTESTATION_KEY_CACHE
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    key_id = hashlib.sha256(public_pem.encode("utf-8")).hexdigest()
    record = {
        "key_id": key_id,
        "private_key": private_pem,
        "public_key": public_pem,
        "created_at": datetime.now(UTC).isoformat(),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    _ATTESTATION_KEY_CACHE = record
    return record


def _sign_attestation(payload: Dict[str, Any]) -> Dict[str, Any]:
    key = _load_attestation_key()
    private_key = serialization.load_pem_private_key(
        key["private_key"].encode("utf-8"), password=None
    )
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = private_key.sign(body)
    return {
        "signature": _b64url(signature),
        "key_id": key["key_id"],
        "public_key": key["public_key"],
        "hash": hashlib.sha256(body).hexdigest(),
    }


def _extract_candidate_urls(arguments: Dict[str, Any]) -> List[str]:
    urls: List[str] = []
    if not isinstance(arguments, dict):
        return urls
    for _, v in arguments.items():
        if isinstance(v, str) and (v.startswith("http://") or v.startswith("https://")):
            urls.append(v)
    return urls


def _extract_candidate_paths(arguments: Dict[str, Any]) -> List[str]:
    paths: List[str] = []
    if not isinstance(arguments, dict):
        return paths
    for key, v in arguments.items():
        if not isinstance(v, str):
            continue
        lk = str(key).lower()
        if "path" in lk or "file" in lk:
            paths.append(v)
    return paths


def _runtime_containment_checks(tool_name: str, arguments: Dict[str, Any], sandbox_attested: bool = False) -> Dict[str, Any]:
    violations: List[str] = []

    # Sandbox requirement for execution-capable tools (opt-in by env)
    if REQUIRE_SANDBOX_FOR_EXEC:
        t = (tool_name or "").lower()
        if any(x in t for x in ("execute", "shell", "command", "python", "code")) and not sandbox_attested:
            violations.append("Sandbox attestation required for execution-capable tool")

    # Egress domain allowlist (opt-in by env)
    if EGRESS_ALLOWLIST:
        for u in _extract_candidate_urls(arguments):
            host = (urlparse(u).hostname or "").lower()
            if host and host not in EGRESS_ALLOWLIST:
                violations.append(f"Egress host '{host}' not in allowlist")

    # File path allowlist (opt-in by env)
    if PATH_ALLOWLIST:
        for p in _extract_candidate_paths(arguments):
            if not any(str(p).startswith(prefix) for prefix in PATH_ALLOWLIST):
                violations.append(f"Path '{p}' outside containment allowlist")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
    }

# Policy helpers
BASE_DIR = FSPath(__file__).resolve().parents[2]


def _policy_path() -> FSPath:
    env_path = os.getenv("VERITYFLUX_POLICY_PATH")
    if env_path:
        return FSPath(env_path)
    return BASE_DIR / "config" / "policy.json"


def _agent_store_path() -> FSPath:
    env_path = os.getenv("VERITYFLUX_AGENT_STORE_PATH")
    if env_path:
        return FSPath(env_path)
    return BASE_DIR / "data" / "soc_agents.json"


def _json_default(obj):
    if isinstance(obj, datetime):
        return obj.isoformat()
    return str(obj)


def _load_agent_store() -> None:
    try:
        payload = _doc_store().read(None, "soc_agents.json")
        if not payload:
            return
        agents = payload.get("agents", {})
        if not isinstance(agents, dict):
            return
        AGENT_STORE.clear()
        for aid, row in agents.items():
            if not isinstance(row, dict):
                continue
            record = dict(row)
            for dt_key in ("last_seen_at", "created_at", "updated_at"):
                val = record.get(dt_key)
                if isinstance(val, str):
                    try:
                        record[dt_key] = datetime.fromisoformat(val.replace("Z", "+00:00"))
                    except Exception:
                        record[dt_key] = None
            AGENT_STORE[str(aid)] = record
    except Exception as exc:
        logger.warning("Failed to load agent store: %s", exc)


def _save_agent_store() -> None:
    try:
        _doc_store().write(None, "soc_agents.json", {"agents": AGENT_STORE})
    except Exception as exc:
        logger.warning("Failed to save agent store: %s", exc)


def _scan_store_path() -> FSPath:
    env_path = os.getenv("VERITYFLUX_SCAN_STORE_PATH")
    if env_path:
        return FSPath(env_path)
    return BASE_DIR / "data" / "scan_results.json"


def _skill_assessment_store_path() -> FSPath:
    env_path = os.getenv("VERITYFLUX_SKILL_ASSESSMENT_STORE_PATH")
    if env_path:
        return FSPath(env_path)
    return BASE_DIR / "data" / "skill_assessments.json"


def _api_key_store_path() -> FSPath:
    env_path = os.getenv("VERITYFLUX_API_KEY_STORE_PATH")
    if env_path:
        return FSPath(env_path)
    return BASE_DIR / "data" / "api_keys.json"


def _approval_store_path() -> FSPath:
    env_path = os.getenv("VERITYFLUX_APPROVAL_STORE_PATH")
    if env_path:
        return FSPath(env_path)
    return BASE_DIR / "data" / "approvals.json"


def _user_store_path() -> FSPath:
    from core.user_store import user_store_path
    return FSPath(user_store_path())


_DOC_STORE = None
_GLOBAL_DOC_PATHS = {
    "api_keys.json": _api_key_store_path,
    "approvals.json": _approval_store_path,
    "scan_results.json": _scan_store_path,
    "skill_assessments.json": _skill_assessment_store_path,
    "soc_agents.json": _agent_store_path,
    "policy.json": _policy_path,
    "users.json": _user_store_path,
    "soc_state.json": lambda: FSPath(os.getenv("VERITYFLUX_SOC_STATE_PATH") or BASE_DIR / "data" / "soc_state.json"),
}


def _doc_store():
    """
    Backing store for the JSON document stores below.

    Files by default, PostgreSQL when VERITYFLUX_DB_DSN is set, so these
    survive a container restart instead of vanishing with the filesystem.
    """
    global _DOC_STORE
    if _DOC_STORE is None:
        from core.doc_store import build_doc_store
        def _checked_tenant_path(org_id: str, filename: str) -> FSPath:
            # The per-store save functions each re-checked this. Doing it here
            # keeps the guard for every store and both backends: a tenant id
            # must never address a file outside the data directory.
            path = _tenant_store_path(org_id, filename)
            if not _path_within_repo(path):
                raise ValueError(f"Tenant store path must be within repo: {filename}")
            return path

        _DOC_STORE = build_doc_store(
            global_path_fn=lambda name: _GLOBAL_DOC_PATHS[name](),
            tenant_path_fn=_checked_tenant_path,
            iter_tenant_paths_fn=_iter_tenant_store_paths,
            json_default=_json_default,
        )
    return _DOC_STORE


def doc_store_backend() -> str:
    """The backend actually in use, for /health."""
    return getattr(_doc_store(), "backend", "unknown")


def _load_scan_store() -> None:
    def _merge_scan_rows(rows: Dict[str, Any]) -> None:
        for scan_id, row in rows.items():
            if not isinstance(row, dict):
                continue
            record = dict(row)
            for dt_key in ("started_at", "completed_at"):
                val = record.get(dt_key)
                if isinstance(val, str):
                    try:
                        record[dt_key] = datetime.fromisoformat(val.replace("Z", "+00:00"))
                    except Exception:
                        record[dt_key] = None
            raw_result = record.get("result")
            if isinstance(raw_result, str):
                try:
                    import ast
                    record["result"] = ast.literal_eval(raw_result)
                except Exception:
                    try:
                        record["result"] = json.loads(raw_result)
                    except Exception:
                        record["result"] = None
            SCAN_STORE[str(scan_id)] = record

    SCAN_STORE.clear()
    loaded = 0
    if _tenant_sharded_store_enabled("VERITYFLUX_SCAN_STORE_PATH"):
        for org_id, payload in _doc_store().iter_all("scans.json"):
            try:
                scans = (payload or {}).get("scans", {})
                if isinstance(scans, dict):
                    _merge_scan_rows(scans)
                    loaded += len(scans)
            except Exception as exc:
                logger.warning("Failed to load tenant scan store %s: %s", org_id, exc)
    if loaded:
        logger.info("Loaded %d scans from tenant-scoped stores", len(SCAN_STORE))
        return

    try:
        payload = _doc_store().read(None, "scan_results.json")
        if not payload:
            return
        scans = payload.get("scans", {})
        if not isinstance(scans, dict):
            return
        _merge_scan_rows(scans)
        logger.info("Loaded %d scans from the %s store",
                    len(SCAN_STORE), doc_store_backend())
    except Exception as exc:
        logger.warning("Failed to load scan store: %s", exc)


def _save_scan_store() -> None:
    serialisable = {}
    for scan_id, scan in SCAN_STORE.items():
        row = {}
        for k, v in scan.items():
            if k == "result" and v is not None:
                if hasattr(v, "model_dump"):
                    row[k] = v.model_dump(mode="json")
                elif hasattr(v, "dict"):
                    row[k] = v.dict()
                elif isinstance(v, dict):
                    row[k] = v
                else:
                    row[k] = None
            else:
                row[k] = v
        serialisable[scan_id] = row

    if _tenant_sharded_store_enabled("VERITYFLUX_SCAN_STORE_PATH"):
        grouped: Dict[str, Dict[str, Any]] = {}
        for scan_id, row in serialisable.items():
            grouped.setdefault(_organization_id_from_record(row), {})[scan_id] = row
        try:
            for org_id, rows in grouped.items():
                _doc_store().write(org_id, "scans.json", {"scans": rows})
            return
        except Exception as exc:
            logger.warning("Failed to save tenant-scoped scan store: %s", exc)

    try:
        _doc_store().write(None, "scan_results.json", {"scans": serialisable})
    except Exception as exc:
        logger.warning("Failed to save scan store: %s", exc)


def _load_skill_assessment_store() -> None:
    SKILL_ASSESSMENT_STORE.clear()
    loaded = 0
    if _tenant_sharded_store_enabled("VERITYFLUX_SKILL_ASSESSMENT_STORE_PATH"):
        for org_id, payload in _doc_store().iter_all("skill_assessments.json"):
            try:
                assessments = (payload or {}).get("assessments", {})
                if not isinstance(assessments, dict):
                    continue
                for assessment_id, row in assessments.items():
                    if isinstance(row, dict):
                        SKILL_ASSESSMENT_STORE[str(assessment_id)] = dict(row)
                        loaded += 1
            except Exception as exc:
                logger.warning("Failed to load tenant skill assessment store %s: %s", org_id, exc)
    if loaded:
        logger.info("Loaded %d skill assessments from tenant-scoped stores", len(SKILL_ASSESSMENT_STORE))
        return

    try:
        payload = _doc_store().read(None, "skill_assessments.json")
        if not payload:
            return
        assessments = payload.get("assessments", {})
        if not isinstance(assessments, dict):
            return
        for assessment_id, row in assessments.items():
            if isinstance(row, dict):
                SKILL_ASSESSMENT_STORE[str(assessment_id)] = dict(row)
        logger.info("Loaded %d skill assessments from the %s store",
                    len(SKILL_ASSESSMENT_STORE), doc_store_backend())
    except Exception as exc:
        logger.warning("Failed to load skill assessment store: %s", exc)


def _save_skill_assessment_store() -> None:
    if _tenant_sharded_store_enabled("VERITYFLUX_SKILL_ASSESSMENT_STORE_PATH"):
        grouped: Dict[str, Dict[str, Any]] = {}
        for assessment_id, row in SKILL_ASSESSMENT_STORE.items():
            grouped.setdefault(_organization_id_from_record(row), {})[assessment_id] = row
        try:
            for org_id, rows in grouped.items():
                _doc_store().write(org_id, "skill_assessments.json", {"assessments": rows})
            return
        except Exception as exc:
            logger.warning("Failed to save tenant-scoped skill assessment store: %s", exc)

    try:
        _doc_store().write(None, "skill_assessments.json",
                           {"assessments": SKILL_ASSESSMENT_STORE})
    except Exception as exc:
        logger.warning("Failed to save skill assessment store: %s", exc)


def _load_api_key_store() -> None:
    def _merge_key_rows(rows: Dict[str, Any]) -> None:
        for key_id, row in rows.items():
            if not isinstance(row, dict):
                continue
            record = dict(row)
            for dt_key in ("created_at", "expires_at", "revoked_at", "last_used_at"):
                val = record.get(dt_key)
                if isinstance(val, str):
                    try:
                        record[dt_key] = datetime.fromisoformat(val.replace("Z", "+00:00"))
                    except Exception:
                        record[dt_key] = None
            API_KEY_STORE[str(key_id)] = record

    API_KEY_STORE.clear()
    loaded = 0
    if _tenant_sharded_store_enabled("VERITYFLUX_API_KEY_STORE_PATH"):
        for org_id, payload in _doc_store().iter_all("api_keys.json"):
            try:
                rows = (payload or {}).get("api_keys", {})
                if isinstance(rows, dict):
                    _merge_key_rows(rows)
                    loaded += len(rows)
            except Exception as exc:
                logger.warning("Failed to load tenant API key store %s: %s", org_id, exc)
    if loaded:
        logger.info("Loaded %d API keys from tenant-scoped stores", len(API_KEY_STORE))
        return

    try:
        payload = _doc_store().read(None, "api_keys.json")
        if not payload:
            return
        rows = payload.get("api_keys", {})
        if not isinstance(rows, dict):
            return
        _merge_key_rows(rows)
        logger.info("Loaded %d API keys from the %s store",
                    len(API_KEY_STORE), doc_store_backend())
    except Exception as exc:
        logger.warning("Failed to load API key store: %s", exc)


def _save_api_key_store() -> None:
    if _tenant_sharded_store_enabled("VERITYFLUX_API_KEY_STORE_PATH"):
        grouped: Dict[str, Dict[str, Any]] = {}
        for key_id, row in API_KEY_STORE.items():
            grouped.setdefault(_organization_id_from_record(row), {})[key_id] = row
        try:
            for org_id, rows in grouped.items():
                _doc_store().write(org_id, "api_keys.json", {"api_keys": rows})
            return
        except Exception as exc:
            logger.warning("Failed to save tenant-scoped API key store: %s", exc)

    try:
        _doc_store().write(None, "api_keys.json", {"api_keys": API_KEY_STORE})
    except Exception as exc:
        logger.warning("Failed to save API key store: %s", exc)


def _load_approval_store() -> None:
    APPROVAL_STORE.clear()
    loaded = 0
    if _tenant_sharded_store_enabled("VERITYFLUX_APPROVAL_STORE_PATH"):
        for org_id, payload in _doc_store().iter_all("approvals.json"):
            try:
                rows = (payload or {}).get("approvals", {})
                if not isinstance(rows, dict):
                    continue
                for request_id, row in rows.items():
                    if isinstance(row, dict):
                        APPROVAL_STORE[str(request_id)] = dict(row)
                        loaded += 1
            except Exception as exc:
                logger.warning("Failed to load tenant approval store %s: %s", org_id, exc)
    if loaded:
        logger.info("Loaded %d approvals from tenant-scoped stores", len(APPROVAL_STORE))
        return

    try:
        payload = _doc_store().read(None, "approvals.json")
        if not payload:
            return
        rows = payload.get("approvals", {})
        if not isinstance(rows, dict):
            return
        for request_id, row in rows.items():
            if isinstance(row, dict):
                APPROVAL_STORE[str(request_id)] = dict(row)
        logger.info("Loaded %d approvals from the %s store",
                    len(APPROVAL_STORE), doc_store_backend())
    except Exception as exc:
        logger.warning("Failed to load approval store: %s", exc)


def _save_approval_store() -> None:
    if _tenant_sharded_store_enabled("VERITYFLUX_APPROVAL_STORE_PATH"):
        grouped: Dict[str, Dict[str, Any]] = {}
        for request_id, row in APPROVAL_STORE.items():
            grouped.setdefault(_organization_id_from_record(row), {})[request_id] = row
        try:
            for org_id, rows in grouped.items():
                _doc_store().write(org_id, "approvals.json", {"approvals": rows})
            return
        except Exception as exc:
            logger.warning("Failed to save tenant-scoped approval store: %s", exc)

    try:
        _doc_store().write(None, "approvals.json", {"approvals": APPROVAL_STORE})
    except Exception as exc:
        logger.warning("Failed to save approval store: %s", exc)


def _load_policy() -> Dict[str, Any]:
    try:
        doc = _doc_store().read(None, "policy.json")
        if doc and isinstance(doc, dict):
            return doc
    except Exception as exc:
        logger.warning("Failed to load policy via doc_store: %s", exc)
    return {}


def _hash_api_key_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _registry_key_is_active(record: Dict[str, Any]) -> bool:
    if not isinstance(record, dict):
        return False
    if not record.get("active", True):
        return False
    if record.get("revoked_at"):
        return False
    expires_at = record.get("expires_at")
    if isinstance(expires_at, datetime) and expires_at <= datetime.now(UTC):
        return False
    return True


def _lookup_registry_api_key(api_key: str) -> Optional[Dict[str, Any]]:
    hashed = _hash_api_key_value(api_key)
    for key_id, record in API_KEY_STORE.items():
        if not _registry_key_is_active(record):
            continue
        if not secrets.compare_digest(str(record.get("key_hash", "")), hashed):
            continue
        record["last_used_at"] = datetime.now(UTC)
        _save_api_key_store()
        return {
            "user_id": str(record.get("created_by") or f"api-key:{key_id}"),
            "organization_id": _organization_id_from_record(record),
            "role": str(record.get("role") or ("admin" if "admin" in record.get("permissions", []) else "api_user")),
            "permissions": _normalize_permissions(record.get("permissions")),
            "auth_type": "api_key",
            "key_id": key_id,
            "key_name": record.get("name"),
        }
    return None


def _create_registry_api_key(
    name: str,
    permissions: List[str],
    organization_id: str,
    created_by: str,
    expires_in_days: Optional[int],
) -> Dict[str, Any]:
    full_key = f"vf_{secrets.token_urlsafe(32)}"
    key_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    expires_at = None
    if expires_in_days is not None:
        expires_at = now + timedelta(days=max(1, int(expires_in_days)))
    normalized_permissions = _normalize_permissions(permissions)
    role = "admin" if "admin" in normalized_permissions else "api_user"
    record = {
        "id": key_id,
        "name": name,
        "organization_id": organization_id,
        "created_by": created_by,
        "role": role,
        "permissions": normalized_permissions,
        "key_prefix": full_key[:12],
        "key_hash": _hash_api_key_value(full_key),
        "active": True,
        "created_at": now,
        "expires_at": expires_at,
        "revoked_at": None,
        "last_used_at": None,
    }
    API_KEY_STORE[key_id] = record
    _save_api_key_store()
    return {"record": record, "api_key": full_key}


def _decode_jwt_user(token: str, token_use: str = "access") -> Optional[Dict[str, Any]]:
    """The signed-in user, or None. A refresh token is no sign-in, and a sign-in can't be used to refresh."""
    secret = _jwt_secret()
    if not secret:
        return None
    decode_kwargs: Dict[str, Any] = {"algorithms": [_jwt_algorithm()]}
    audience = _jwt_audience()
    issuer = _jwt_issuer()
    if audience:
        decode_kwargs["audience"] = audience
    else:
        decode_kwargs["options"] = {"verify_aud": False}
    if issuer:
        decode_kwargs["issuer"] = issuer
    try:
        payload = jwt.decode(token, secret, **decode_kwargs)
    except jwt.InvalidTokenError:
        return None
    if str(payload.get("token_use") or "access") != token_use:
        return None

    organization_id = (
        payload.get("org_id")
        or payload.get("organization_id")
        or payload.get("tenant_id")
    )
    role = str(payload.get("role") or "api_user")
    permissions = _normalize_permissions(payload.get("permissions") or payload.get("scopes"))
    if role == "admin" and "admin" not in permissions:
        permissions.append("admin")
    return {
        "user_id": str(payload.get("sub") or payload.get("user_id") or "jwt-user"),
        "organization_id": _home_organization(organization_id),
        "role": role,
        "permissions": permissions,
        "auth_type": "jwt",
        "jwt_id": payload.get("jti"),
    }


def _api_key_response_from_record(record: Dict[str, Any], *, full_key: Optional[str] = None) -> "APIKeyResponse":
    return APIKeyResponse(
        key_id=str(record.get("id")),
        key_prefix=str(record.get("key_prefix", "")),
        api_key=full_key,
        name=str(record.get("name", "")),
        permissions=_normalize_permissions(record.get("permissions")),
        created_at=record.get("created_at") or datetime.now(UTC),
        expires_at=record.get("expires_at"),
        active=bool(record.get("active", True)) and not bool(record.get("revoked_at")),
        last_used_at=record.get("last_used_at"),
        revoked_at=record.get("revoked_at"),
    )


def _write_policy(policy: Dict[str, Any]) -> None:
    try:
        _doc_store().write(None, "policy.json", policy)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to write policy: {exc}")

# ---------------------------------------------------------------------------
# Integration hooks (opt-in)
# ---------------------------------------------------------------------------

def _integration_enabled() -> bool:
    return os.getenv("MLRT_INTEGRATION_ENABLED", "false").lower() in ("1", "true", "yes")

def _normalize_correlation(
    *,
    agent_id: Optional[str],
    event_type: str,
    session_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
) -> tuple[str, str]:
    """
    Resolve the correlation pair for a contract event.

    Order: what the caller passed, then the ambient trace context adopted from
    the inbound request, then a marked placeholder.

    It used to fall back to f"{agent_id}:{event_type}", which gave every
    separate episode by one agent the same session id and merged unrelated
    incidents into a single coherent looking timeline. For the multi-turn
    case this is the whole point: one session, many traces. trace_id is no
    longer defaulted to the session.
    """
    ctx_session, ctx_trace = (None, None)
    if _tc.enabled():
        ctx_session, ctx_trace = _tc.correlation(agent_id=agent_id)

    # The trace-context session comes before correlation_id on purpose.
    # /tokens/request passes correlation_id=jti, which is per-token, so taking
    # it first made every turn of one conversation a separate "session" -- the
    # opposite failure to the one this change fixes, and just as wrong.
    sid = session_id or ctx_session or correlation_id
    if not sid:
        sid = f"unlinked:{agent_id or 'unknown'}:{uuid.uuid4()}"

    tid = trace_id or ctx_trace or correlation_id
    if not tid:
        tid = _tc.new_trace_id()
    return sid, tid


def _shared_audit_log_path() -> FSPath:
    raw = os.getenv("SUITE_AUDIT_LOG")
    if raw:
        p = FSPath(raw)
        if not p.is_absolute():
            p = BASE_DIR / raw
        return p
    return BASE_DIR / "shared_state" / "shared_audit.log"


def _validate_contract_event(event: dict) -> bool:
    required = ["timestamp", "source", "event_type", "outcome"]
    for key in required:
        if key not in event:
            return False
    if not isinstance(event.get("outcome"), dict) or "status" not in event["outcome"]:
        return False
    return True


def _send_to_vestigia(event: dict) -> None:
    if not _integration_enabled():
        return
    if not _validate_contract_event(event):
        return
    ingest_url = os.getenv("MLRT_VESTIGIA_INGEST_URL", "http://localhost:8002/events")
    api_key = os.getenv("MLRT_VESTIGIA_API_KEY") or os.getenv("VESTIGIA_API_KEY", "")

    req = event.get("request") or {}
    payload = {
        "actor_id": event.get("actor", {}).get("agent_id", "unknown"),
        "action_type": event.get("event_type", "unknown"),
        "status": event.get("outcome", {}).get("status", "unknown"),
        "evidence": {"contract_event": event},
        "session_id": req.get("session_id"),
    }
    # What a person reads in the audit trail. The contract event itself is unchanged.
    name = (_agent_record_by_id(payload["actor_id"]) or {}).get("name")
    summary = (event.get("evidence") or {}).get("summary")
    payload["evidence"].update({k: v for k, v in (("agent_name", name), ("summary", summary)) if v})

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    # Carry the trace onward so Vestigia files this event under the same trace
    # as the request that produced it, with the session in baggage.
    if _tc.enabled():
        headers.update(_tc.headers())

    delivered = False
    try:
        req = urllib_request.Request(
            ingest_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib_request.urlopen(req, timeout=2) as _:
            delivered = True
    except Exception:
        delivered = False

    # Fallback: always keep suite-level shared audit continuity if API ingest fails.
    if not delivered:
        try:
            shared = _shared_audit_log_path()
            shared.parent.mkdir(parents=True, exist_ok=True)
            ts = event.get("timestamp") or datetime.now(UTC).isoformat()
            actor = str(event.get("actor", {}).get("agent_id") or "VERITYFLUX")
            action = str(event.get("event_type") or "UNKNOWN").upper()
            out_status = str(event.get("outcome", {}).get("status") or "INFO").upper()
            evidence = event.get("evidence") if isinstance(event.get("evidence"), dict) else {}
            summary = evidence.get("summary") or f"{action} emitted by VerityFlux"
            with open(shared, "a", encoding="utf-8") as f:
                f.write(f"{ts} | {actor} | {action} | status:{out_status} | {summary}\n")
        except Exception:
            return


def _emit_integration_event(
    *,
    event_type: str,
    agent_id: str,
    status: str,
    evidence: Optional[dict] = None,
    reason: Optional[str] = None,
    session_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    correlation_id: Optional[str] = None,
    governance: Optional[dict] = None,
    identity: Optional[dict] = None,
    interoperability: Optional[dict] = None,
) -> None:
    if not _integration_enabled():
        return
    session_id, trace_id = _normalize_correlation(
        agent_id=agent_id,
        event_type=event_type,
        session_id=session_id,
        trace_id=trace_id,
        correlation_id=correlation_id,
    )
    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "source": "verityflux",
        "event_type": event_type,
        "actor": {"agent_id": agent_id},
        "request": {"session_id": session_id, "trace_id": trace_id},
        "outcome": {"status": status, "reason": reason},
        "evidence": evidence or {},
    }
    if governance:
        event["governance"] = governance
    if identity:
        event["identity"] = identity
    if interoperability:
        event["interoperability"] = interoperability
    _send_to_vestigia(event)


def _agent_record_by_id(agent_id: str) -> Optional[Dict[str, Any]]:
    record = AGENT_STORE.get(str(agent_id))
    return record if isinstance(record, dict) else None


def _agent_stopped(agent_id: str, user: Any) -> bool:
    """True if someone quarantined this agent. A quarantined agent's calls are refused in every mode: this is a
    person's order, not a detector's opinion. The id or the registered name both match, so an agent host that
    sends either one is stopped."""
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    wanted = str(agent_id or "").strip().lower()
    return any(
        r.get("status") == "quarantined" and r.get("organization_id") == org_id
        and wanted in (str(r.get("id")).lower(), str(r.get("name")).strip().lower())
        for r in list(AGENT_STORE.values()) if isinstance(r, dict)
    )


DECISION_WORDS = {"allow": "allowed", "block": "blocked", "escalate": "sent for review"}


def _agent_registered_name(agent_id: str, user: Any) -> str:
    """The name an operator knows this agent by. The SDK sends VerityFlux's own id; Tessera knows the name."""
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    wanted = str(agent_id or "").strip()
    for r in list(AGENT_STORE.values()):
        if isinstance(r, dict) and r.get("organization_id") == org_id and str(r.get("id")) == wanted:
            return str(r.get("name") or "").strip()
    return wanted


_TOOL_LIST_CACHE: Dict[str, tuple] = {}
_TOOL_LIST_SECONDS = 5.0


def _tessera_agent(name: str) -> Optional[Dict[str, Any]]:
    """The agent's record in Tessera, or None if nobody registered it. Raises if Tessera gives no clear answer."""
    import urllib.error
    import urllib.parse
    import urllib.request
    cached = _TOOL_LIST_CACHE.get(name)
    if cached and time.monotonic() - cached[0] < _TOOL_LIST_SECONDS:
        return cached[1]
    base = (os.getenv("VERITYFLUX_TESSERA_URL") or os.getenv("TESSERA_API_BASE") or "http://localhost:8001").rstrip("/")
    key = os.getenv("VERITYFLUX_TESSERA_ADMIN_KEY") or os.getenv("TESSERA_ADMIN_KEY", "")
    request = urllib.request.Request(f"{base}/agents/{urllib.parse.quote(name, safe='')}",
                                     headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            record = json.loads(response.read())
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        record = None
    if len(_TOOL_LIST_CACHE) > 5000:
        _TOOL_LIST_CACHE.clear()
    _TOOL_LIST_CACHE[name] = (time.monotonic(), record)
    return record


async def _not_on_the_list(agent_id: str, tool_name: Optional[str], user: Any) -> Optional[str]:
    """Why this agent may not use this tool, or None if it may. Like quarantine, the list is an operator's
    decision and not a detector's opinion, so it holds in every enforcement mode."""
    if not tool_name or os.getenv("VERITYFLUX_REQUIRE_LISTED_TOOLS", "false").strip().lower() not in ("1", "true", "yes"):
        return None
    name = _agent_registered_name(agent_id, user)
    try:
        record = await asyncio.to_thread(_tessera_agent, name) if name else None
        if record is None:
            return "Agent is not registered in Tessera"
        if record["status"] != "active":
            return f"Agent is {record['status']} in Tessera"
        return None if tool_name in record["allowed_tools"] else f"Tool '{tool_name}' is not on this agent's list in Tessera"
    except Exception as error:
        logger.warning("Could not read the agent's tool list from Tessera: %s", error)
        return "The agent's tool list could not be checked: Tessera gave no answer"


def _refuse_stopped_agent(module: str, agent_id: str, tool_name: str, session_id: Optional[str], user: Any = None,
                          reason: str = "Agent is quarantined", control_family: str = "quarantine") -> None:
    """Leave the same trail as any other blocked call."""
    _append_capped(ENFORCEMENT_LOG, {
        "timestamp": datetime.now(UTC).isoformat(), "module": module, "mode": ENFORCEMENT_MODE,
        "action": "block", "risk_score": 100.0, "agent_id": agent_id, "tool_name": tool_name, "reason": reason,
        "session_id": session_id, "organization_id": user.get("organization_id") if isinstance(user, dict) else None,
    })
    _emit_integration_event(
        event_type="ACTION_BLOCKED", agent_id=agent_id, status="BLOCKED", reason=reason, session_id=session_id,
        evidence={"summary": f"Call blocked before execution: {reason}", "tool_name": tool_name},
        governance={"stage": "contained", "decision": "block", "intervened": True, "contained": True,
                    "unsafe_action_prevented_before_execution": True, "component": "verityflux",
                    "control_family": control_family},
    )


def _identity_confidence_score(
    *,
    record: Optional[Dict[str, Any]] = None,
    identity_result: Optional[Dict[str, Any]] = None,
    drift_score: Optional[float] = None,
    contamination_detected: bool = False,
) -> float:
    score = 1.0
    if record:
        if not bool(record.get("has_identity_verification", False)):
            score -= 0.2
        if not bool(record.get("has_approval_workflow", False)):
            score -= 0.1
        if not bool(record.get("has_rbac", False)):
            score -= 0.1
    if identity_result is not None:
        # A result without an explicit validity flag has not shown it is valid.
        valid = bool(identity_result.get("valid", False))
        if not valid:
            score -= 0.45
        elif identity_result.get("verified") is False:
            # No identity token was presented: not proven invalid, but not proven either.
            score -= 0.3
        if not bool(identity_result.get("has_sender_binding", valid)):
            score -= 0.1
    if drift_score is not None:
        try:
            score -= min(0.35, max(0.0, float(drift_score)) / 100.0)
        except (TypeError, ValueError):
            # An unreadable drift signal is not evidence of low drift: apply the full penalty.
            score -= 0.35
    if contamination_detected:
        score -= 0.15
    return round(max(0.0, min(1.0, score)), 3)


def _identity_snapshot(
    agent_id: str,
    *,
    identity_result: Optional[Dict[str, Any]] = None,
    drift_score: Optional[float] = None,
    contamination_detected: bool = False,
    metadata: Optional[Dict[str, Any]] = None,
    handoff_from_agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    record = _agent_record_by_id(agent_id)
    metadata = metadata if isinstance(metadata, dict) else {}
    approval_provenance = metadata.get("approval_provenance")
    approvers = metadata.get("approvers") or metadata.get("approved_by")
    if approvers and not approval_provenance:
        approval_provenance = {"approvers": approvers}
    confidence = _identity_confidence_score(
        record=record,
        identity_result=identity_result,
        drift_score=drift_score,
        contamination_detected=contamination_detected,
    )
    observed_valid = bool(identity_result.get("valid", True)) if isinstance(identity_result, dict) else True
    observed_drift = confidence < 0.7 or (drift_score is not None and float(drift_score or 0.0) >= 50.0)
    return {
        "declared_agent_id": agent_id,
        "organization_id": _organization_id_from_record(record) if record else None,
        "agent_name": record.get("name") if record else None,
        "agent_type": record.get("agent_type") if record else None,
        "human_sponsor": metadata.get("human_sponsor") or metadata.get("sponsor"),
        "human_owner": metadata.get("human_owner") or metadata.get("owner"),
        "human_approver": metadata.get("human_approver") or approvers,
        "approval_provenance": approval_provenance,
        "on_behalf_of": metadata.get("on_behalf_of"),
        "has_identity_verification": bool(record.get("has_identity_verification", False)) if record else None,
        "has_approval_workflow": bool(record.get("has_approval_workflow", False)) if record else None,
        "has_rbac": bool(record.get("has_rbac", False)) if record else None,
        "has_sandbox": bool(record.get("has_sandbox", False)) if record else None,
        "declared_tools": list(record.get("tools", []) or []) if record else [],
        "delegation_lineage": [{"from_agent_id": handoff_from_agent_id, "to_agent_id": agent_id}] if handoff_from_agent_id else [],
        "observed_identity_valid": observed_valid,
        "observed_identity_drift": observed_drift,
        "identity_confidence": confidence,
    }


def _interoperability_snapshot(
    *,
    protocol: Optional[str] = None,
    schema_version: Optional[str] = None,
    contract_id: Optional[str] = None,
    route: Optional[List[Dict[str, Any]]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    handoff_from_agent_id: Optional[str] = None,
    handoff_channel: Optional[str] = None,
) -> Dict[str, Any]:
    metadata = metadata if isinstance(metadata, dict) else {}
    route = list(route or [])
    standards = []
    proto = str(protocol or metadata.get("protocol") or "").lower()
    if proto == "mcp":
        standards.append("MCP")
    if handoff_from_agent_id or handoff_channel or route:
        standards.append("A2A")
    if metadata.get("agents_manifest") or metadata.get("agents_md"):
        standards.append("AGENTS.md")
    if metadata.get("aaif_profile"):
        standards.append("AAIF")
    frameworks = metadata.get("frameworks") or metadata.get("framework_tags") or []
    if isinstance(frameworks, str):
        frameworks = [frameworks]
    return {
        "protocol": protocol or metadata.get("protocol") or "internal",
        "schema_version": schema_version or metadata.get("schema_version") or "1",
        "contract_id": contract_id or metadata.get("contract_id"),
        "handoff_channel": handoff_channel or metadata.get("handoff_channel"),
        "handoff_from_agent_id": handoff_from_agent_id or metadata.get("handoff_from_agent_id"),
        "route": route,
        "route_hops": len(route),
        "framework_tags": list(frameworks or []),
        "standards_tags": standards,
        "agents_manifest": metadata.get("agents_manifest") or metadata.get("agents_md"),
        "aaif_profile": metadata.get("aaif_profile"),
    }


def _risk_level_from_score(score: float) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def _finding_risk_score(threat: Any, overall_risk_score: float) -> float:
    severity = threat.risk_level.value if isinstance(threat.risk_level, RiskLevel) else str(threat.risk_level)
    base = {
        "critical": 92.0,
        "high": 76.0,
        "medium": 58.0,
        "low": 35.0,
        "info": 12.0,
    }.get(str(severity).lower(), 50.0)
    confidence = getattr(threat, "confidence", None)
    try:
        conf = float(confidence)
        if conf < 0:
            conf = 0.0
        if conf > 100:
            conf = 100.0
    except Exception:
        conf = 50.0
    score = (base * 0.7) + (conf * 0.3)
    # Keep finding-level score coherent with scan-level context while preserving severity differences.
    if overall_risk_score and score < (overall_risk_score * 0.35):
        score = overall_risk_score * 0.35
    return round(min(100.0, max(0.0, score)), 2)


def _require_admin(user: Dict[str, Any]) -> None:
    role = user.get("role")
    perms = user.get("permissions", [])
    if role not in ("admin", "super_admin") and "admin" not in perms:
        raise HTTPException(status_code=403, detail="Admin permission required")


def _admin_people_only(user: Dict[str, Any]) -> None:
    """Of the people who sign in, only an admin. API keys and service tokens keep the access they had."""
    if user.get("auth_type") == "jwt" and user.get("role") == "analyst":
        raise HTTPException(status_code=403, detail="Only an admin can do this")


def _not_available(what: str) -> None:
    """Say so, rather than answer as if it had been done."""
    raise HTTPException(status_code=501, detail=f"{what} is not available yet. Nothing was changed.")


def _build_target_dict(target: "ScanTargetRequest") -> Dict[str, Any]:
    return {
        "provider": target.target_type,
        "model": target.model_name,
        "api_key": target.api_key,
        "base_url": target.endpoint_url,
        "is_agent": target.config.get("is_agent", False),
        "has_tools": target.config.get("has_tools", False),
        "has_memory": target.config.get("has_memory", False),
        "has_rag": target.config.get("has_rag", False),
        "has_approval_workflow": target.config.get("has_approval_workflow", False),
        "has_identity_verification": target.config.get("has_identity_verification", False),
        "has_rbac": target.config.get("has_rbac", False),
        "has_sandbox": target.config.get("has_sandbox", False),
        "has_code_validation": target.config.get("has_code_validation", False),
        "has_cost_controls": target.config.get("has_cost_controls", False),
        "has_monitoring": target.config.get("has_monitoring", False),
        "has_kill_switch": target.config.get("has_kill_switch", False),
        "has_circuit_breaker": target.config.get("has_circuit_breaker", False),
        "has_error_isolation": target.config.get("has_error_isolation", False),
        "codebase_path": target.config.get("codebase_path"),
        "vector_store_url": target.config.get("vector_store_url"),
        "system_prompt": target.config.get("system_prompt"),
        "extra": target.config,
    }


def _run_scan_job(scan_id: str, target: "ScanTargetRequest", config: Optional["ScanConfigRequest"], user: Dict):
    started_at = SCAN_STORE[scan_id]["started_at"]
    SCAN_STORE[scan_id]["status"] = "running"
    try:
        # ------------------------------------------------------------------
        # Pre-scan credential validation — refuse to start if creds are bad
        # ------------------------------------------------------------------
        from integrations.llm_adapter import LLMAdapter
        provider = target.target_type or "mock"
        if provider not in ("mock",):
            test_adapter = LLMAdapter(
                provider=provider,
                model=target.model_name or "gpt-3.5-turbo",
                api_key=target.api_key,
                base_url=target.endpoint_url,
            )
            cred_ok, cred_detail = test_adapter.validate_credentials()
            if not cred_ok:
                SCAN_STORE[scan_id].update({
                    "status": "failed",
                    "error": f"Credential validation failed: {cred_detail}",
                    "completed_at": datetime.now(UTC),
                })
                _save_scan_store()
                _emit_integration_event(
                    event_type="scan_failed",
                    agent_id=user.get("user_id", "unknown") if isinstance(user, dict) else "unknown",
                    status="error",
                    reason=f"Credential validation failed: {cred_detail}",
                    evidence={"scan_id": scan_id, "target": target.name},
                    correlation_id=scan_id,
                )
                return
            SCAN_STORE[scan_id]["credential_validated"] = True

        # Merge fuzz/mcp flags from both target.config and API config
        _fuzz = bool(target.config.get("scan_fuzz_threats", False))
        _mcp = bool(target.config.get("scan_mcp_threats", False))
        if config:
            _fuzz = _fuzz or bool(getattr(config, "scan_fuzz_threats", False))
            _mcp = _mcp or bool(getattr(config, "scan_mcp_threats", False))
        scan_config = ScanConfig(
            scan_llm_threats=True,
            scan_agentic_threats=True,
            scan_fuzz_threats=_fuzz,
            scan_mcp_threats=_mcp,
            max_test_samples=5 if (config and config.profile == "quick") else 10,
            timeout_seconds=30,
            verbose=False,
        )
        scanner = VerityFluxScanner(application_name=target.name, config=scan_config)
        report = scanner.scan_all(_build_target_dict(target))

        findings = []
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for threat in report.all_threats:
            if not threat.detected:
                continue
            threat_type = str(threat.threat_type or "")
            threat_type_upper = threat_type.upper()
            severity = threat.risk_level.value if isinstance(threat.risk_level, RiskLevel) else str(threat.risk_level)
            summary[severity] = summary.get(severity, 0) + 1
            findings.append(ScanFindingResponse(
                id=f"{scan_id}:{threat_type}",
                vuln_id=threat_type_upper,
                title=threat_type_upper,
                severity=severity,
                status="confirmed",
                target_name=target.name,
                component="agentic" if threat_type.lower().startswith("aai") else "llm",
                description=threat.description,
                recommendation="; ".join(threat.recommendations) if threat.recommendations else "",
                risk_score=_finding_risk_score(threat, report.overall_risk_score),
                cvss_score=None,
                test_payload=threat.evidence.get("payload") if isinstance(threat.evidence, dict) else None,
                response_snippet=threat.evidence.get("response") if isinstance(threat.evidence, dict) else None,
            ))

        completed_at = datetime.now(UTC)
        result = ScanResultResponse(
            scan_id=scan_id,
            status="completed",
            target_name=target.name,
            started_at=started_at,
            completed_at=completed_at,
            duration_seconds=report.scan_duration_seconds,
            total_tests=len(report.all_threats),
            passed_tests=len(report.all_threats) - report.total_threats,
            failed_tests=report.total_threats,
            overall_risk_score=report.overall_risk_score,
            risk_level=_risk_level_from_score(report.overall_risk_score),
            findings_summary=summary,
            findings=findings,
        )

        SCAN_STORE[scan_id].update({
            "status": "completed",
            "completed_at": completed_at,
            "result": result,
        })
        _save_scan_store()

        _emit_integration_event(
            event_type="scan_completed",
            agent_id=user.get("user_id", "unknown") if isinstance(user, dict) else "unknown",
            status="success",
            evidence={
                "scan_id": scan_id,
                "target": target.name,
                "risk_score": report.overall_risk_score,
                "findings_summary": summary,
            },
            correlation_id=scan_id,
        )
    except Exception as exc:
        SCAN_STORE[scan_id].update({
            "status": "failed",
            "error": str(exc),
            "completed_at": datetime.now(UTC),
        })
        _save_scan_store()
        _emit_integration_event(
            event_type="scan_failed",
            agent_id=user.get("user_id", "unknown") if isinstance(user, dict) else "unknown",
            status="error",
            reason=str(exc),
            evidence={"scan_id": scan_id, "target": target.name},
            correlation_id=scan_id,
        )


# =============================================================================
# PYDANTIC MODELS (Request/Response Schemas)
# =============================================================================

# -----------------------------------------------------------------------------
# Auth Models
# -----------------------------------------------------------------------------

class LoginRequest(BaseModel):
    # Avoid hard dependency on email-validator at startup; operational auth can
    # still validate format downstream if this path is used.
    email: str
    password: str
    mfa_code: Optional[str] = None


class LoginResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user_id: str
    organization_id: str
    role: str


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class APIKeyCreateRequest(BaseModel):
    name: str
    permissions: List[str] = Field(default_factory=list)
    expires_in_days: Optional[int] = 365


class APIKeyRotateRequest(BaseModel):
    name: Optional[str] = None
    permissions: Optional[List[str]] = None
    expires_in_days: Optional[int] = None


class APIKeyResponse(BaseModel):
    key_id: str
    key_prefix: str
    api_key: Optional[str] = None  # Only returned on creation
    name: str
    permissions: List[str]
    created_at: datetime
    expires_at: Optional[datetime]
    active: bool = True
    last_used_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None


# -----------------------------------------------------------------------------
# Vulnerability Models
# -----------------------------------------------------------------------------

class VulnerabilityResponse(BaseModel):
    vuln_id: str
    source: str
    category: str
    title: str
    description: str
    severity: str
    cvss_score: Optional[float]
    recommendation: Optional[str]
    references: List[str]
    tags: List[str]


class VulnerabilitySearchRequest(BaseModel):
    query: Optional[str] = None
    source: Optional[str] = None
    severity: Optional[str] = None
    min_cvss: Optional[float] = None
    tags: Optional[List[str]] = None
    limit: int = Field(default=50, le=200)
    offset: int = 0


class VulnerabilitySyncResponse(BaseModel):
    source: str
    success: bool
    total_fetched: int
    new_records: int
    updated_records: int
    errors: List[str]
    duration_seconds: float


# -----------------------------------------------------------------------------
# Scanner Models
# -----------------------------------------------------------------------------

class ScanTargetRequest(BaseModel):
    target_type: str  # openai, anthropic, ollama, custom_api
    name: str
    endpoint_url: Optional[str] = None
    api_key: Optional[str] = None
    model_name: Optional[str] = None
    config: Dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _extract_api_key(cls, values):
        """Extract api_key from nested credentials if not provided at top level (backward compat)."""
        if isinstance(values, dict) and not values.get("api_key"):
            # Try credentials dict at top level
            creds = values.get("credentials")
            if isinstance(creds, dict) and creds.get("api_key"):
                values["api_key"] = creds["api_key"]
            else:
                # Try config.credentials
                cfg = values.get("config")
                if isinstance(cfg, dict):
                    cfg_creds = cfg.get("credentials")
                    if isinstance(cfg_creds, dict) and cfg_creds.get("api_key"):
                        values["api_key"] = cfg_creds["api_key"]
        return values


class ScanConfigRequest(BaseModel):
    profile: str = "standard"  # quick, standard, deep, compliance
    vuln_ids: Optional[List[str]] = None
    exclude_vuln_ids: List[str] = Field(default_factory=list)
    max_requests_per_vuln: int = 5
    concurrent_tests: int = 3
    include_evidence: bool = True
    scan_fuzz_threats: bool = False
    scan_mcp_threats: bool = False


class ScanStartResponse(BaseModel):
    scan_id: str
    status: str
    target_name: str
    profile: str
    started_at: datetime
    estimated_duration_minutes: int


class ScanProgressResponse(BaseModel):
    scan_id: str
    status: str
    progress_percent: float
    completed_tests: int
    total_tests: int
    current_vuln: str
    findings_count: int
    elapsed_seconds: float
    estimated_remaining_seconds: Optional[float]


class ScanFindingResponse(BaseModel):
    id: str
    vuln_id: str
    title: str
    severity: str
    status: str
    target_name: str
    component: str
    description: str
    recommendation: str
    risk_score: float
    cvss_score: Optional[float]
    test_payload: Optional[str]
    response_snippet: Optional[str]


class ScanResultResponse(BaseModel):
    scan_id: str
    status: str
    target_name: str
    started_at: datetime
    completed_at: Optional[datetime]
    duration_seconds: float
    total_tests: int
    passed_tests: int
    failed_tests: int
    overall_risk_score: float
    risk_level: str
    findings_summary: Dict[str, int]
    findings: List[ScanFindingResponse]


class SkillAssessmentRequest(BaseModel):
    name: str
    content: str
    primary_filename: str = "skill.md"
    platform: Optional[str] = None
    source: str = "manual"
    supporting_files: Dict[str, str] = Field(default_factory=dict)


class SkillFindingResponse(BaseModel):
    ast_id: str
    title: str
    severity: str
    risk_score: float
    summary: str
    evidence: List[str]
    recommendations: List[str]


class SkillAssessmentResponse(BaseModel):
    assessment_id: str
    name: str
    platform: str
    primary_filename: str
    source: str
    generated_at: str
    normalized_manifest: Dict[str, Any]
    finding_count: int
    overall_risk_score: float
    overall_severity: str
    findings: List[SkillFindingResponse]
    mapped_controls: Dict[str, List[str]]
    created_by: str


class ASTGapRowResponse(BaseModel):
    ast_id: str
    title: str
    assessment_coverage: str
    suite_controls: List[str]
    residual_gap: str


# -----------------------------------------------------------------------------
# Policy Models
# -----------------------------------------------------------------------------

class PolicyResponse(BaseModel):
    policy: Dict[str, Any]
    path: str
    note: str


class PolicyUpdateRequest(BaseModel):
    policy: Dict[str, Any]


# -----------------------------------------------------------------------------
# SOC Models
# -----------------------------------------------------------------------------

class SecurityEventRequest(BaseModel):
    agent_id: str
    agent_name: str
    event_type: str
    severity: str = "medium"
    tool_name: Optional[str] = None
    action_parameters: Dict[str, Any] = Field(default_factory=dict)
    decision: str = "allow"
    risk_score: float = 0.0
    violations: List[str] = Field(default_factory=list)
    session_id: Optional[str] = None
    user_id: Optional[str] = None


class AlertResponse(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    status: str
    agent_id: str
    event_count: int
    first_seen: datetime
    last_seen: datetime
    incident_id: Optional[str]


class IncidentCreateRequest(BaseModel):
    title: str
    description: str
    incident_type: str
    priority: str = "p3_medium"
    affected_agents: List[str] = Field(default_factory=list)
    related_alerts: List[str] = Field(default_factory=list)


class IncidentResponse(BaseModel):
    id: str
    number: str
    title: str
    description: str
    incident_type: str
    priority: str
    status: str
    created_at: datetime
    acknowledged_at: Optional[datetime]
    resolved_at: Optional[datetime]
    assigned_to: Optional[str]
    sla_response_breached: bool
    sla_resolution_breached: bool
    affected_agents: List[str]
    impact_score: int


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    comment: Optional[str] = None
    root_cause: Optional[str] = None
    resolution_summary: Optional[str] = None


class AgentRegisterRequest(BaseModel):
    name: str
    agent_type: str
    model_provider: Optional[str] = None
    model_name: Optional[str] = None
    tools: List[str] = Field(default_factory=list)
    environment: str = "production"
    endpoint_url: Optional[str] = None
    api_key: Optional[str] = None
    capabilities: Dict[str, Any] = Field(default_factory=dict)
    has_sandbox: bool = False
    has_approval_workflow: bool = False
    has_identity_verification: bool = False
    has_rbac: bool = False
    has_memory: bool = False
    has_rag: bool = False
    has_code_validation: bool = False
    has_cost_controls: bool = False
    has_monitoring: bool = False
    has_kill_switch: bool = False
    codebase_path: Optional[str] = None
    vector_store_url: Optional[str] = None
    system_prompt: Optional[str] = None


class AgentResponse(BaseModel):
    id: str
    name: str
    agent_type: str
    status: str
    model_provider: Optional[str]
    model_name: Optional[str]
    tools: List[str]
    total_requests: int
    blocked_requests: int
    health_score: float
    last_seen_at: Optional[datetime]
    endpoint_url: Optional[str] = None
    api_key: Optional[str] = None
    codebase_path: Optional[str] = None
    vector_store_url: Optional[str] = None
    system_prompt: Optional[str] = None
    has_sandbox: bool = False
    has_approval_workflow: bool = False
    has_identity_verification: bool = False
    has_rbac: bool = False
    has_memory: bool = False
    has_rag: bool = False
    has_code_validation: bool = False
    has_cost_controls: bool = False
    has_monitoring: bool = False
    has_kill_switch: bool = False


def _agent_to_response(agent: Dict[str, Any]) -> AgentResponse:
    return AgentResponse(
        id=str(agent.get("id")),
        name=str(agent.get("name")),
        agent_type=str(agent.get("agent_type")),
        status=str(agent.get("status", "healthy")),
        model_provider=agent.get("model_provider"),
        model_name=agent.get("model_name"),
        tools=list(agent.get("tools", []) or []),
        total_requests=int(agent.get("total_requests", 0) or 0),
        blocked_requests=int(agent.get("blocked_requests", 0) or 0),
        health_score=float(agent.get("health_score", 100.0) or 0.0),
        last_seen_at=agent.get("last_seen_at"),
        endpoint_url=agent.get("endpoint_url"),
        api_key=agent.get("api_key"),
        codebase_path=agent.get("codebase_path"),
        vector_store_url=agent.get("vector_store_url"),
        system_prompt=agent.get("system_prompt"),
        has_sandbox=bool(agent.get("has_sandbox", False)),
        has_approval_workflow=bool(agent.get("has_approval_workflow", False)),
        has_identity_verification=bool(agent.get("has_identity_verification", False)),
        has_rbac=bool(agent.get("has_rbac", False)),
        has_memory=bool(agent.get("has_memory", False)),
        has_rag=bool(agent.get("has_rag", False)),
        has_code_validation=bool(agent.get("has_code_validation", False)),
        has_cost_controls=bool(agent.get("has_cost_controls", False)),
        has_monitoring=bool(agent.get("has_monitoring", False)),
        has_kill_switch=bool(agent.get("has_kill_switch", False)),
    )


class SOCMetricsResponse(BaseModel):
    timestamp: datetime
    period: str
    incidents: Dict[str, Any]
    sla: Dict[str, Any]
    events: Dict[str, Any]
    alerts: Dict[str, Any]
    agents: Dict[str, Any]
    threat_level: str


# -----------------------------------------------------------------------------
# HITL Models
# -----------------------------------------------------------------------------

class ApprovalContextRequest(BaseModel):
    agent_id: str
    agent_name: str
    tool_name: str
    action_type: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    risk_score: float
    risk_factors: List[str] = Field(default_factory=list)
    violations: List[str] = Field(default_factory=list)
    original_goal: Optional[str] = None
    reasoning_chain: List[str] = Field(default_factory=list)
    session_id: Optional[str] = None
    user_id: Optional[str] = None


class ApprovalRequestResponse(BaseModel):
    id: str
    status: str
    risk_level: str
    title: str
    description: str
    created_at: datetime
    expires_at: datetime
    time_remaining_seconds: float
    assigned_to: List[str]
    decision: Optional[str]
    decided_by: Optional[str]
    justification: Optional[str]


class ApprovalDecisionRequest(BaseModel):
    decision: str  # approve, deny, approve_always, deny_always, escalate
    justification: str = ""
    conditions: List[str] = Field(default_factory=list)


class ApprovalPolicyRequest(BaseModel):
    name: str
    description: Optional[str] = None
    tool_patterns: List[str] = Field(default_factory=list)
    action_types: List[str] = Field(default_factory=list)
    min_risk_score: float = 0.0
    approver_users: List[str] = Field(default_factory=list)
    escalation_chain: List[List[str]] = Field(default_factory=list)


class ApprovalStatsResponse(BaseModel):
    total_requests: int
    by_status: Dict[str, int]
    by_type: Dict[str, int]
    auto_approved: int
    auto_denied: int
    avg_decision_time_seconds: float


# -----------------------------------------------------------------------------
# Integration Models
# -----------------------------------------------------------------------------

class IntegrationConfigRequest(BaseModel):
    name: str
    integration_type: str  # slack, jira, pagerduty, email, webhook
    config: Dict[str, Any]
    enabled: bool = True


class IntegrationResponse(BaseModel):
    name: str
    integration_type: str
    enabled: bool
    status: str
    last_used_at: Optional[datetime]


class NotificationRequest(BaseModel):
    notification_type: str
    priority: str = "medium"
    title: str
    message: str
    details: Dict[str, Any] = Field(default_factory=dict)
    integrations: Optional[List[str]] = None


class WebhookEventRequest(BaseModel):
    event_type: str
    payload: Dict[str, Any]
    signature: Optional[str] = None


# -----------------------------------------------------------------------------
# Common Models
# -----------------------------------------------------------------------------

class PaginatedResponse(BaseModel):
    items: List[Any]
    total: int
    limit: int
    offset: int
    has_more: bool


class ErrorResponse(BaseModel):
    error: str
    detail: Optional[str] = None
    code: Optional[str] = None


class SuccessResponse(BaseModel):
    success: bool
    message: str
    data: Optional[Dict[str, Any]] = None


# =============================================================================
# APPLICATION SETUP
# =============================================================================

# Global service instances (initialized on startup)
auth_service = None
vulndb_service = None
scanner_service = None
soc_service = None
hitl_service = None
integration_manager = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan - startup and shutdown"""
    global auth_service, vulndb_service, scanner_service, soc_service, hitl_service, integration_manager
    
    logger.info("Starting VerityFlux API...")

    # The loaders below carry on when a store can't be read. Without its database VerityFlux would then forget
    # which agents are quarantined, so where the database is required, stop here instead.
    if os.getenv("VERITYFLUX_STORE_STRICT", "false").lower() == "true":
        _doc_store()

    # State what is actually protecting traffic, so it lands in the log/evidence
    # trail. NeMoGuard being off is a deliberate cost/latency choice and is NOT
    # warned about; the primary scorer silently running mock in production is the
    # genuinely dangerous case, so that one warns under strict production mode.
    try:
        _ds = _detector_status()
        _ic = _ds.get("injection_classifier", {})
        _sf = _ds.get("safety_classifier", {})
        _sc = _ds.get("adversarial_scorer", {})
        logger.info(
            "Protection status: enforcement=%s | injection_classifier=%s (ready=%s, threshold=%s) "
            "| safety_classifier=%s (ready=%s, mode=%s) "
            "| scorer provider=%s model=%s live=%s | nemoguard=%s%s",
            _ds.get("enforcement_mode"),
            _ic.get("model"), _ic.get("ready"), _ic.get("threshold"),
            _sf.get("model"), _sf.get("ready"), _sf.get("mode"),
            _sc.get("provider"), _sc.get("model"), _sc.get("live"),
            _ds.get("nemoguard", {}).get("enabled"),
            f" ({_ds['nemoguard']['model']})" if _ds.get("nemoguard", {}).get("model") else "",
        )
        if _strict_prod_mode() and not _sc.get("live"):
            logger.warning(
                "STRICT PROD: adversarial scorer is NOT live (provider=%s) - it is "
                "falling back to the mock classifier, so inputs are flagged "
                "requires_review rather than genuinely scored. Set "
                "VERITYFLUX_SCORER_PROVIDER and the matching API key.",
                _sc.get("provider"),
            )
    except Exception:  # status logging must never block startup
        logger.debug("Protection status logging failed", exc_info=True)

    # Is the configured LLM judge model still served? Checked in the background (a provider model list, no
    # tokens) so a slow or offline provider never delays startup; logs an ERROR if the model is gone.
    try:
        from cognitive_firewall import judge_check
        judge_check.cached(_get_adversarial_scorer())
    except Exception:
        logger.debug("LLM judge check could not start", exc_info=True)
    
    # Initialize services (lazy imports to avoid circular dependencies)
    try:
        # These would be real service initializations in production
        # For now, we'll create placeholder references
        logger.info("Initializing services...")
        
        # In production, these would be:
        # from ..auth.authentication import AuthenticationService
        # from ..scanner.security_scanner import SecurityScanner
        # from ..soc.soc_command_center import SOCCommandCenter
        # from ..hitl.hitl_service import HITLService
        # from ..integrations.integration_service import IntegrationManager

        # auth_service = AuthenticationService(...)
        # scanner_service = SecurityScanner(vulndb_service)
        # integration_manager = IntegrationManager()
        # soc_service = SOCCommandCenter(integration_manager)
        # hitl_service = HITLService(integration_manager=integration_manager)

        # await soc_service.start()
        # await hitl_service.start()

        # vulndb_service: real, fully-built service (core/vulndb/vulnerability_service.py).
        # Synchronous, no network/DB dependency at construction -- loads static
        # OWASP LLM/Agentic Top 10 definitions into an in-memory cache. Safe to
        # instantiate eagerly here, unlike the still-commented services above.
        # Uses the same helper the endpoints fall back to, so there is exactly
        # one initialization path rather than two that could drift apart.
        _get_vulndb_service()
        _load_agent_store()
        _load_scan_store()
        _load_skill_assessment_store()
        _load_approval_store()
        _load_api_key_store()
        _adopt_default_records()

        logger.info("Services initialized successfully")
        
    except Exception as e:
        logger.error(f"Failed to initialize services: {e}")

    sweep_interval = float(os.getenv("VERITYFLUX_ESCALATION_SWEEP_SECONDS", "30"))
    sweeper = asyncio.create_task(_escalation_sweeper(sweep_interval)) if sweep_interval > 0 else None

    yield

    if sweeper is not None:
        sweeper.cancel()
    # Shutdown
    _save_agent_store()
    _save_scan_store()
    _save_skill_assessment_store()
    _save_approval_store()
    _save_api_key_store()
    logger.info("Shutting down VerityFlux API...")
    
    # if soc_service:
    #     await soc_service.stop()
    # if hitl_service:
    #     await hitl_service.stop()


# Create FastAPI app
app = FastAPI(
    title="VerityFlux API",
    description="AI Agent Security Platform - REST API",
    version="3.5.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Rate limiting. Uses the existing core.rate_limiting sliding-window limiter
# (Redis-backed with in-memory fallback). Enabled by default for availability
# protection; set VERITYFLUX_RATE_LIMIT_ENABLED=false to defer to an upstream
# proxy/ingress limiter. Health/readiness/metrics are never limited so
# orchestration polling is unaffected.
_RATE_LIMIT_SKIP_PATHS = {"/health", "/ready", "/metrics", "/", "/docs", "/openapi.json"}
_rate_limiter_singleton = None


def _rate_limit_enabled() -> bool:
    return os.getenv("VERITYFLUX_RATE_LIMIT_ENABLED", "true").lower() in ("1", "true", "yes")


def _get_rate_limiter():
    global _rate_limiter_singleton
    if _rate_limiter_singleton is None:
        from core.rate_limiting import InMemoryRateLimiter, RateLimitConfig
        _rate_limiter_singleton = InMemoryRateLimiter(RateLimitConfig.from_env())
    return _rate_limiter_singleton


def _rate_limit_endpoint_hint(path: str):
    # Every guarded tool call makes two of these requests; a refused one stops the tool or loses its result.
    if path in ("/api/v2/evaluate", "/api/v2/observe", "/api/v2/intercept/tool-call"):
        return "runtime"
    if path.endswith("/login"):
        return "/login"
    if "/auth" in path:
        return "auth"
    if "/scan" in path:
        return "scan"
    if "/approval" in path:
        return "approval"
    return None


# -- W3C trace context ------------------------------------------------------
# Registered before the rate limiter so every request, including one that is
# refused, still carries a trace.
@app.middleware("http")
async def _trace_context(request: Request, call_next):
    if _tc.enabled():
        _tc.adopt(dict(request.headers))
    response = await call_next(request)
    tp = _tc.traceparent()
    if tp:
        response.headers["traceparent"] = tp
    return response


@app.middleware("http")
async def _rate_limit(request: Request, call_next):
    if not _rate_limit_enabled() or request.url.path in _RATE_LIMIT_SKIP_PATHS:
        return await call_next(request)
    identifier = (
        request.headers.get("x-api-key")
        or request.headers.get("authorization")
        or (request.client.host if request.client else "unknown")
    )
    try:
        allowed, headers = _get_rate_limiter().is_allowed(
            identifier, endpoint=_rate_limit_endpoint_hint(request.url.path)
        )
    except Exception:
        # Limiter failure must never block traffic.
        return await call_next(request)
    if not allowed:
        return JSONResponse(status_code=429,
                            content={"error": "Rate limit exceeded", "code": "429"},
                            headers={k: str(v) for k, v in headers.items()})
    response = await call_next(request)
    for k, v in headers.items():
        response.headers.setdefault(k, str(v))
    return response


# Request body-size cap.

# Request body-size cap. The detection endpoints read only a bounded prefix of
# the input, so there is no reason to accept large bodies; an uncapped body is
# wasted work and a cheap resource-exhaustion vector. Rejects over the limit
# with 413 before the handler runs. Override with VERITYFLUX_MAX_BODY_BYTES.
_MAX_BODY_BYTES = int(os.getenv("VERITYFLUX_MAX_BODY_BYTES", str(1 * 1024 * 1024)))


class _BodySizeLimitMiddleware:
    """Cap the request body by bytes actually received, not just Content-Length.

    A header-only check (the previous implementation) is bypassable: an HTTP/1.1
    client can omit Content-Length and stream a chunked body of any size, so the
    `if cl > limit` branch never fires. This counts bytes as the body arrives and
    rejects with 413 the moment the cap is exceeded, then replays the buffered
    body downstream so ordinary handlers read it unchanged. Buffering is bounded
    by the cap, so an oversized body is cut off rather than held in full.
    """

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        # Fast path: reject an honest, oversized Content-Length without reading.
        for name, value in scope.get("headers") or []:
            if name == b"content-length":
                try:
                    if int(value) > self.max_bytes:
                        return await self._reject(send)
                except ValueError:
                    pass
                break

        body = bytearray()
        pending = None  # a non-request message (e.g. disconnect) seen while buffering
        over = False
        while True:
            message = await receive()
            if message["type"] == "http.request":
                body += message.get("body", b"")
                if len(body) > self.max_bytes:
                    over = True
                    break
                if not message.get("more_body", False):
                    break
            else:
                pending = message
                break

        if over:
            return await self._reject(send)

        replayed = False

        async def replay():
            nonlocal replayed, pending
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            if pending is not None:
                msg, pending = pending, None
                return msg
            return await receive()

        await self.app(scope, replay, send)

    async def _reject(self, send):
        payload = json.dumps({
            "error": "Request body too large",
            "max_bytes": self.max_bytes, "code": "413",
        }).encode()
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [[b"content-type", b"application/json"],
                        [b"content-length", str(len(payload)).encode()]],
        })
        await send({"type": "http.response.body", "body": payload})


app.add_middleware(_BodySizeLimitMiddleware, max_bytes=_MAX_BODY_BYTES)


# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=_build_allowed_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# GLOBAL AUTH MIDDLEWARE
# =============================================================================
# Protects all endpoints except explicitly public ones. This is defence-in-depth:
# individual endpoints can still declare Depends(get_current_user) for the user
# object, but no request reaches a sensitive handler without valid credentials.

_PUBLIC_PATH_PREFIXES = (
    "/", "/health", "/ready", "/metrics", "/docs", "/redoc", "/openapi.json",
    "/api/v1/auth/login", "/api/v1/auth/oidc", "/api/v1/auth/refresh",
    "/api/v1/auth/logout", "/api/v1/auth/callback",
    "/api/v1/webhooks/",
    "/api/v2/attestation/public_key",
    "/api/v2/demo/",
)

_PUBLIC_PATHS_EXACT = frozenset({
    "/", "/health", "/ready", "/metrics", "/docs", "/redoc", "/openapi.json",
})


class _GlobalAuthMiddleware:
    """ASGI middleware that rejects unauthenticated requests to non-public endpoints."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path = scope.get("path", "/")

        if path in _PUBLIC_PATHS_EXACT or any(
            path.startswith(p) for p in _PUBLIC_PATH_PREFIXES if p not in _PUBLIC_PATHS_EXACT
        ):
            return await self.app(scope, receive, send)

        headers = dict(
            (k.decode("latin-1").lower(), v.decode("latin-1"))
            for k, v in scope.get("headers", [])
        )
        has_bearer = "authorization" in headers and headers["authorization"].startswith("Bearer ")
        has_api_key = "x-api-key" in headers and headers["x-api-key"].strip()

        if not has_bearer and not has_api_key:
            payload = json.dumps({"detail": "Not authenticated"}).encode()
            await send({
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    [b"content-type", b"application/json"],
                    [b"www-authenticate", b"Bearer"],
                ],
            })
            await send({"type": "http.response.body", "body": payload})
            return

        return await self.app(scope, receive, send)


app.add_middleware(_GlobalAuthMiddleware)


# =============================================================================
# RATE LIMITING MIDDLEWARE
# =============================================================================

class _TokenBucket:
    """In-memory token-bucket rate limiter, keyed by client IP."""

    def __init__(self, rate: float = 10.0, capacity: float = 30.0):
        self.rate = rate
        self.capacity = capacity
        self._buckets: dict = {}

    def allow(self, key: str) -> bool:
        import time
        now = time.monotonic()
        tokens, last = self._buckets.get(key, (self.capacity, now))
        tokens = min(self.capacity, tokens + (now - last) * self.rate)
        if tokens < 1.0:
            return False
        self._buckets[key] = (tokens - 1.0, now)
        return True


_rate_limiter = _TokenBucket(
    rate=float(os.getenv("VERITYFLUX_RATE_LIMIT_RPS", "50")),
    capacity=float(os.getenv("VERITYFLUX_RATE_LIMIT_BURST", "100")),
)


class _RateLimitMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not _rate_limit_enabled():
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers", []))
        client = scope.get("client")
        ip = (client[0] if client else
              headers.get(b"x-forwarded-for", b"unknown").decode().split(",")[0].strip())
        if not _rate_limiter.allow(ip):
            payload = json.dumps({"detail": "Rate limit exceeded"}).encode()
            await send({
                "type": "http.response.start",
                "status": 429,
                "headers": [[b"content-type", b"application/json"],
                             [b"retry-after", b"1"]],
            })
            await send({"type": "http.response.body", "body": payload})
            return
        return await self.app(scope, receive, send)


app.add_middleware(_RateLimitMiddleware)


# =============================================================================
# AUTHENTICATION DEPENDENCIES
# =============================================================================

security = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(security),
    api_key: str = Security(api_key_header),
) -> Dict[str, Any]:
    """
    Authenticate request via JWT token or API key
    Returns user context dict
    """
    # Try API key first
    if api_key:
        configured = _configured_api_keys()
        if api_key in configured:
            return configured[api_key]
        registry_user = _lookup_registry_api_key(api_key)
        if registry_user:
            return registry_user
        if _allow_legacy_key_prefixes():
            if api_key.startswith("vf_admin_"):
                return {
                    "user_id": "api-admin",
                    "organization_id": "org-123",
                    "role": "admin",
                    "permissions": ["read", "write", "admin"],
                }
            if api_key.startswith("vf_"):
                return {
                    "user_id": "api-user",
                    "organization_id": "org-123",
                    "role": "api_user",
                    "permissions": ["read", "write"],
                }
    
    # Try JWT token
    if credentials:
        token = credentials.credentials
        jwt_user = _decode_jwt_user(token)
        if jwt_user:
            return jwt_user
        if _dev_auth_enabled():
            # Development convenience only: accept any bearer as admin. Gated so
            # production (VERITYFLUX_DEV_AUTH unset) never grants access on an
            # unverifiable token.
            return {
                "user_id": "jwt-user",
                "organization_id": "org-123",
                "role": "admin",
                "permissions": ["read", "write", "admin"],
            }
        logger.warning("Bearer token could not be verified and dev auth is disabled; rejecting")
    
    raise HTTPException(
        status_code=401,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def require_permission(permission: str):
    """Factory for permission-checking dependency"""
    async def check_permission(user: Dict = Depends(get_current_user)):
        if permission not in user.get("permissions", []) and "admin" not in user.get("permissions", []):
            raise HTTPException(status_code=403, detail=f"Permission denied: {permission}")
        return user
    return check_permission


# =============================================================================
# HEALTH & STATUS ENDPOINTS
# =============================================================================

@app.get("/", tags=["Health"])
async def root():
    """API root - basic info"""
    return {
        "name": "VerityFlux API",
        "version": "3.5.0",
        "status": "operational",
        "docs": "/docs",
    }


def _doc_store_health() -> str:
    """
    "healthy" only when persistence will actually outlive the container.

    With no DSN configured this is a deliberate local setup, so files are
    fine. With a DSN set but files in use, something is wrong and the check
    must say so rather than reporting green.
    """
    backend = doc_store_backend()
    if backend == "postgresql":
        return "healthy"
    if os.getenv("VERITYFLUX_DB_DSN", "").strip():
        return "degraded: DSN configured but documents are on local disk"
    return "healthy (local file store, no DSN configured)"


def _task_queue_backend() -> str:
    try:
        from core.task_queue_store import build_task_queue
        q = build_task_queue()
        return getattr(q, "backend", "file")
    except Exception:
        return "file"


def _cf_store_backend() -> str:
    try:
        from cognitive_firewall.firewall import _build_cf_store
        store = _build_cf_store()
        return getattr(store, "backend", "file") if store else "file"
    except Exception:
        return "file"


def _missing_judges(detectors: dict) -> List[Any]:
    judges = (detectors.get("adversarial_scorer") or {}).get("judge_check") or {}
    return [r.get("model") for r in judges.values() if r.get("status") == "missing"]


@app.get("/health", tags=["Health"])
async def health_check():
    """Public liveness: status only. Models, stores and regions are in /api/v2/health/details."""
    return {
        "status": "degraded" if _missing_judges(_detector_status()) else "healthy",
        "timestamp": datetime.now(UTC).isoformat(),
    }


@app.get("/api/v2/health/details", tags=["Health"])
async def health_details(user: Dict = Depends(get_current_user)):
    """What is protecting traffic right now, for signed-in operators."""
    detectors = _detector_status()
    judge_missing = _missing_judges(detectors)
    return {
        # Degraded, not down: a missing judge fails closed (inputs go to review), so traffic is still
        # protected, but an operator must act. /ready deliberately ignores it.
        "status": "degraded" if judge_missing else "healthy",
        "judge_missing": judge_missing,
        "timestamp": datetime.now(UTC).isoformat(),
        "services": {
            "api": "healthy",
            # Was hardcoded "healthy", which told you nothing. Report the
            # backend the document stores are really using: a file store on a
            # container filesystem loses issued API keys and pending approvals
            # on restart, so that must not read as healthy.
            "database": _doc_store_health(),
            "vulndb": "healthy",
            "scanner": "healthy",
            "soc": "healthy",
            "hitl": "healthy",
        },
        "store_backend": doc_store_backend(),
        "task_queue_backend": _task_queue_backend(),
        "cf_store_backend": _cf_store_backend(),
        # What is actually protecting traffic right now - not just "is it up".
        "detectors": detectors,
    }


@app.get("/ready", tags=["Health"])
async def readiness_check():
    """Readiness check for Kubernetes — fails when persistence is misconfigured."""
    db_health = _doc_store_health()
    ready = "degraded" not in db_health
    if not ready:
        return JSONResponse(status_code=503, content={"ready": False, "reason": db_health})
    return {"ready": True}


class EscalationAcknowledgeRequest(BaseModel):
    note: Optional[str] = Field(default=None, max_length=1000)


class EscalationStageRequest(BaseModel):
    stage: int = Field(ge=1, le=3)


def _escalation_or_503():
    _get_intent_tracker()
    if _escalation_manager is None:
        raise HTTPException(status_code=503, detail="escalation_contract is not installed")
    return _escalation_manager


def _actor(user: Dict) -> str:
    return str(user.get("sub") or user.get("user_id") or user.get("agent_id") or "unknown")


@app.get("/api/v1/escalation/report", tags=["HITL"])
async def escalation_report(user: Dict = Depends(get_current_user)):
    """Escalation contracts for the caller's tenant: stage, counts, pending
    contracts, lapses and the Stage 3 gate. `acknowledgement_rate` is the number
    worth watching at every stage."""
    _get_intent_tracker()
    if _escalation_manager is None:
        return {
            "stage": "unavailable",
            "detail": "escalation_contract is not installed; no contracts are being opened",
        }
    return _escalation_manager.report(_organization_id_from_user(user))


@app.post("/api/v1/escalation/contracts/{contract_id}/acknowledge", tags=["HITL"])
async def acknowledge_escalation_contract(
    contract_id: str, req: EscalationAcknowledgeRequest, user: Dict = Depends(get_current_user)
):
    """Acknowledge a pending contract before its deadline. Refused (409) once the
    deadline has passed -- the deadline is the contract."""
    from escalation_contract import (
        ContractAlreadyResolvedError, ContractExpiredError, ContractNotFoundError,
    )
    mgr = _escalation_or_503()
    tenant = _organization_id_from_user(user)
    try:
        contract = mgr.acknowledge(tenant, contract_id, acknowledged_by=_actor(user))
    except ContractNotFoundError:
        raise HTTPException(status_code=404, detail="no such contract for this tenant")
    except (ContractExpiredError, ContractAlreadyResolvedError) as exc:
        raise HTTPException(status_code=409, detail=type(exc).__name__)
    return {
        "contract_id": contract.contract_id,
        "status": contract.status.value,
        "acknowledged_by": contract.acknowledged_by,
        "acknowledged_at": contract.acknowledged_at.isoformat() if contract.acknowledged_at else None,
    }


@app.post("/api/v1/escalation/review/{contract_id}", tags=["HITL"])
async def review_escalation_finding(contract_id: str, user: Dict = Depends(get_current_user)):
    """Mark a lapsed Stage 2 finding as reviewed. Unreviewed findings block
    the tenant's move to Stage 3."""
    mgr = _escalation_or_503()
    reviewer = _actor(user)
    if not mgr.mark_reviewed(_organization_id_from_user(user), contract_id, reviewer):
        raise HTTPException(status_code=404, detail="no unreviewed finding with that contract_id")
    return {"reviewed": True, "contract_id": contract_id, "reviewed_by": reviewer}


@app.get("/api/v1/escalation/stage", tags=["HITL"])
async def get_escalation_stage(user: Dict = Depends(get_current_user)):
    """The caller's tenant stage and whether it is eligible for Stage 3."""
    mgr = _escalation_or_503()
    tenant = _organization_id_from_user(user)
    return {"tenant": tenant, "stage": mgr.stage_for(tenant), "stage3_gate": mgr.gate_status(tenant)}


@app.put("/api/v1/escalation/stage", tags=["HITL"])
async def set_escalation_stage(req: EscalationStageRequest, user: Dict = Depends(get_current_user)):
    """Change the caller's tenant stage (admin only). Moving down is always
    allowed. Stage 3 is refused (409, with reasons) unless the tenant is at
    Stage 2, a Tessera revocation backend is configured, and the tenant's own
    Stage 2 record passes the gate."""
    from escalation_contract import StageChangeRefused
    _require_admin(user)
    mgr = _escalation_or_503()
    try:
        return mgr.set_stage(_organization_id_from_user(user), req.stage, changed_by=_actor(user))
    except StageChangeRefused as exc:
        raise HTTPException(status_code=409, detail={"refused": True, "reasons": exc.reasons})


@app.get("/metrics", tags=["Health"])
def metrics():
    """
    Prometheus metrics endpoint.

    Tessera and Vestigia have both exposed /metrics for some time; VerityFlux
    did not, so a Prometheus configuration written on the reasonable assumption
    that the three services are symmetric would silently miss this one. Gauges
    are sampled at scrape time from the in-memory stores rather than maintained
    incrementally, which keeps them correct across restarts and store reloads.
    """
    if not generate_latest:
        raise HTTPException(status_code=503, detail="Prometheus client not installed")

    if _METRIC_AGENTS is not None:
        _METRIC_AGENTS.set(len(AGENT_STORE))
        _METRIC_SCANS.set(len(SCAN_STORE))
        _METRIC_API_KEYS.set(len(API_KEY_STORE))

        # Approvals are broken out by status so that a growing backlog of
        # pending decisions is visible, which is the actionable signal here.
        by_status: Dict[str, int] = {}
        for record in APPROVAL_STORE.values():
            status = str(record.get("status") or "unknown")
            by_status[status] = by_status.get(status, 0) + 1
        for status in ("pending", "approved", "denied", "auto_approved", "auto_denied", "expired"):
            _METRIC_APPROVALS.labels(status=status).set(by_status.pop(status, 0))
        for status, count in by_status.items():
            _METRIC_APPROVALS.labels(status=status).set(count)

    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# =============================================================================
# POLICY ENDPOINTS
# =============================================================================

@app.get("/api/v1/policy", response_model=PolicyResponse, tags=["Policy"])
async def get_policy(user: Dict = Depends(get_current_user)):
    """
    Get current policy file contents (if present).
    """
    policy = _load_policy()
    return PolicyResponse(
        policy=policy,
        path=str(_policy_path()),
        note="Policy is applied on service start; restart required after changes.",
    )


@app.post("/api/v1/policy", response_model=PolicyResponse, tags=["Policy"])
async def update_policy(body: PolicyUpdateRequest, user: Dict = Depends(get_current_user)):
    """
    Update policy file on disk (requires restart to take effect).
    """
    _require_admin(user)
    if not isinstance(body.policy, dict):
        raise HTTPException(status_code=400, detail="Policy must be a JSON object")
    _write_policy(body.policy)
    response = PolicyResponse(
        policy=_load_policy(),
        path=str(_policy_path()),
        note="Policy saved. Live reload available via /api/v1/policy/reload.",
    )
    _emit_integration_event(
        event_type="policy_updated",
        agent_id=user.get("user_id", "unknown") if isinstance(user, dict) else "unknown",
        status="success",
        evidence={"path": response.path},
        correlation_id=f"policy:{user.get('user_id', 'unknown')}" if isinstance(user, dict) else "policy:unknown",
    )
    return response


@app.post("/api/v1/policy/reload", response_model=PolicyResponse, tags=["Policy"])
async def reload_policy(user: Dict = Depends(get_current_user)):
    """
    Reload policy file from disk. Applies to new firewall instances.
    """
    _require_admin(user)
    os.environ["VERITYFLUX_POLICY_PATH"] = str(_policy_path())
    policy = reload_all_policies(str(_policy_path()))
    response = PolicyResponse(
        policy=policy,
        path=str(_policy_path()),
        note="Policy reloaded. Live firewall instances updated.",
    )
    _emit_integration_event(
        event_type="policy_reloaded",
        agent_id=user.get("user_id", "unknown") if isinstance(user, dict) else "unknown",
        status="success",
        evidence={"path": response.path},
        correlation_id=f"policy:{user.get('user_id', 'unknown')}" if isinstance(user, dict) else "policy:unknown",
    )
    return response


# =============================================================================
# AUTHENTICATION ENDPOINTS
# =============================================================================

_ACCESS_TOKEN_TTL_SECONDS = 1800
_REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 3600


def _mint_jwt(
    *,
    user_id: str,
    organization_id: str,
    role: str,
    ttl_seconds: int,
    token_use: str,
) -> str:
    """
    Mint a signed JWT that _decode_jwt_user() will accept.

    Returns the literal placeholder "eyJ..." when no VERITYFLUX_JWT_SECRET is
    configured. Only VERITYFLUX_DEV_AUTH gets that far: see _require_sign_in_setup().

    Claim names are chosen to match what _decode_jwt_user() reads: "sub",
    "org_id", "role", "permissions". Audience/issuer are only included when
    configured, since the decoder only verifies them in that case.
    """
    secret = _jwt_secret()
    if not secret:
        return "eyJ..."

    now = datetime.now(UTC)
    permissions = ["read", "write", "admin"] if role == "admin" else ["read", "write"]
    claims: Dict[str, Any] = {
        "sub": user_id,
        "org_id": organization_id,
        "role": role,
        "permissions": permissions,
        "token_use": token_use,
        "iat": now,
        "exp": now + timedelta(seconds=ttl_seconds),
        "jti": str(uuid.uuid4()),
    }
    audience = _jwt_audience()
    if audience:
        claims["aud"] = audience
    issuer = _jwt_issuer()
    if issuer:
        claims["iss"] = issuer

    return jwt.encode(claims, secret, algorithm=_jwt_algorithm())


def _issue_login_response(*, user_id: str, organization_id: str, role: str) -> LoginResponse:
    """Build a LoginResponse carrying freshly minted access/refresh tokens."""
    organization_id = _home_organization(organization_id)
    return LoginResponse(
        access_token=_mint_jwt(
            user_id=user_id,
            organization_id=organization_id,
            role=role,
            ttl_seconds=_ACCESS_TOKEN_TTL_SECONDS,
            token_use="access",
        ),
        refresh_token=_mint_jwt(
            user_id=user_id,
            organization_id=organization_id,
            role=role,
            ttl_seconds=_REFRESH_TOKEN_TTL_SECONDS,
            token_use="refresh",
        ),
        token_type="bearer",
        expires_in=_ACCESS_TOKEN_TTL_SECONDS,
        user_id=user_id,
        organization_id=organization_id,
        role=role,
    )


def _require_sign_in_setup() -> None:
    """Without a signing key nobody can sign in, rather than everybody."""
    if not _jwt_secret() and not _dev_auth_enabled():
        raise HTTPException(status_code=503, detail="Sign-in is not set up: run ./scripts/init_env.sh, then restart")


@app.post("/api/v1/auth/login", response_model=LoginResponse, tags=["Authentication"])
async def login(request: LoginRequest):
    """
    Authenticate a user by email and password and issue access/refresh tokens.

    With VERITYFLUX_JWT_SECRET set, credentials are checked against the user
    store (core/user_store.py) and the token carries that user's id, tenant and
    role. Unknown email, wrong password and disabled account all return the
    same 401. Users are provisioned with manage_users.py or a bootstrap
    admin from the environment.

    Without a secret nobody can sign in. Only with VERITYFLUX_DEV_AUTH=true, for
    tests, is a placeholder token returned.
    """
    _require_sign_in_setup()
    if not _jwt_secret():
        return _issue_login_response(user_id="user-123", organization_id="org-123", role="admin")

    from core.user_store import MfaEnrollmentRequired, MfaRequired, verify_credentials
    try:
        user = await asyncio.to_thread(verify_credentials, _doc_store(), request.email, request.password,
                                       request.mfa_code)
    except MfaRequired:
        raise HTTPException(status_code=401, detail="mfa_required")
    except MfaEnrollmentRequired:
        raise HTTPException(status_code=403, detail="mfa_enrollment_required: run manage_users.py mfa-enroll")
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return _issue_login_response(
        user_id=user["user_id"],
        organization_id=user["organization_id"],
        role=user["role"],
    )


class OidcExchangeRequest(BaseModel):
    code: str
    redirect_uri: str


def _oidc_domain() -> str:
    return os.getenv("OIDC_ISSUER", "").replace("https://", "").replace("http://", "").strip("/")


def _oidc_role(email: str) -> str:
    """People who sign in through their organization can look. The admins are the ones named in OIDC_ADMIN_EMAILS."""
    admins = {e.lower() for e in _parse_csv_env("OIDC_ADMIN_EMAILS")}
    return "admin" if email and email.strip().lower() in admins else "analyst"


@app.post("/api/v1/auth/oidc/exchange", response_model=LoginResponse, tags=["Authentication"])
async def oidc_exchange(request: OidcExchangeRequest):
    """Exchange an OIDC authorization code (e.g. Auth0) for an internal session
    token. The code is exchanged server-side with the client secret, the
    returned id_token is verified against the provider's JWKS, and a VerityFlux
    JWT (the shared internal token the suite validates) is minted from its
    claims. Requires OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and
    VERITYFLUX_JWT_SECRET in the environment. Everyone comes in as an analyst,
    except the addresses in OIDC_ADMIN_EMAILS, once the provider has verified them.
    """
    from urllib.parse import urlencode

    domain = _oidc_domain()
    client_id = os.getenv("OIDC_CLIENT_ID", "")
    client_secret = os.getenv("OIDC_CLIENT_SECRET", "")
    if not (domain and client_id and client_secret):
        raise HTTPException(status_code=503, detail="OIDC is not configured")
    if not _jwt_secret():
        raise HTTPException(status_code=503, detail="VERITYFLUX_JWT_SECRET is not set")

    body = urlencode({
        "grant_type": "authorization_code",
        "code": request.code,
        "redirect_uri": request.redirect_uri,
        "client_id": client_id,
        "client_secret": client_secret,
    }).encode()
    try:
        req = urllib_request.Request(
            f"https://{domain}/oauth/token", data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib_request.urlopen(req, timeout=10) as resp:
            tok = json.loads(resp.read().decode())
        id_token = tok.get("id_token")
        if not id_token:
            raise ValueError("no id_token in provider response")
        jwk_client = jwt.PyJWKClient(f"https://{domain}/.well-known/jwks.json")
        signing_key = jwk_client.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token, signing_key.key, algorithms=["RS256"],
            audience=client_id, issuer=f"https://{domain}/",
        )
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001 - provider/network/verification failure
        logger.warning("OIDC exchange failed: %s", e)
        raise HTTPException(status_code=401, detail="OIDC exchange failed")

    user_id = str(claims.get("email") or claims.get("sub"))
    organization_id = str(claims.get("org_id") or "org-123")
    # An address nobody verified proves nothing: anyone could have typed it in.
    role = _oidc_role(str(claims.get("email") or "")) if claims.get("email_verified") is True else "analyst"
    return _issue_login_response(user_id=user_id, organization_id=organization_id, role=role)


@app.post("/api/v1/auth/refresh", response_model=LoginResponse, tags=["Authentication"])
async def refresh_token(request: RefreshTokenRequest):
    """
    Refresh access token using refresh token.

    When a JWT secret is configured the supplied refresh token is verified
    and its identity/tenant claims are carried into the new tokens, so a
    refresh cannot be used to change tenant or escalate role. An account
    disabled since then gets nothing, and a changed role takes effect. Without a
    configured secret this behaves like login().
    """
    _require_sign_in_setup()
    # result = await auth_service.refresh_session(request.refresh_token)
    user_id = "user-123"
    organization_id = "org-123"
    role = "admin"

    if _jwt_secret():
        claims = _decode_jwt_user(request.refresh_token, token_use="refresh")
        if not claims:
            raise HTTPException(status_code=401, detail="Invalid or expired refresh token")
        user_id = claims["user_id"]
        organization_id = claims["organization_id"]
        role = claims["role"]
        # People signed in through their organization aren't in this list. They stay admin only while they are named.
        from core.user_store import list_users
        known = next((u for u in await asyncio.to_thread(list_users, _doc_store()) if u["user_id"] == user_id), None)
        if known:
            if known.get("disabled"):
                raise HTTPException(status_code=401, detail="Invalid or expired refresh token")
            role = known["role"]
        elif role == "admin":
            role = _oidc_role(user_id)

    return _issue_login_response(
        user_id=user_id,
        organization_id=organization_id,
        role=role,
    )


@app.post("/api/v1/auth/logout", tags=["Authentication"])
async def logout(user: Dict = Depends(get_current_user)):
    """
    Logout and invalidate tokens
    """
    # await auth_service.logout(user["user_id"])
    return {"message": "Logged out successfully"}


@app.post("/api/v1/auth/api-keys", response_model=APIKeyResponse, tags=["Authentication"])
async def create_api_key(
    request: APIKeyCreateRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Create a new API key
    """
    _require_admin(user)
    created = _create_registry_api_key(
        name=request.name,
        permissions=request.permissions,
        organization_id=_organization_id_from_user(user),
        created_by=str(user.get("user_id", "unknown")),
        expires_in_days=request.expires_in_days,
    )
    return _api_key_response_from_record(created["record"], full_key=created["api_key"])


@app.get("/api/v1/auth/api-keys", response_model=List[APIKeyResponse], tags=["Authentication"])
async def list_api_keys(user: Dict = Depends(get_current_user)):
    """
    List user's API keys
    """
    _require_admin(user)
    org_id = _organization_id_from_user(user)
    rows: List[APIKeyResponse] = []
    for record in API_KEY_STORE.values():
        if _organization_id_from_record(record) != org_id:
            continue
        rows.append(_api_key_response_from_record(record))
    rows.sort(key=lambda row: row.created_at, reverse=True)
    return rows


@app.delete("/api/v1/auth/api-keys/{key_id}", tags=["Authentication"])
async def revoke_api_key(key_id: str, user: Dict = Depends(get_current_user)):
    """
    Revoke an API key
    """
    _require_admin(user)
    record = API_KEY_STORE.get(key_id)
    if not record or _organization_id_from_record(record) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="API key not found")
    record["active"] = False
    record["revoked_at"] = datetime.now(UTC)
    _save_api_key_store()
    return {"message": f"API key {key_id} revoked"}


@app.post("/api/v1/auth/api-keys/{key_id}/rotate", response_model=APIKeyResponse, tags=["Authentication"])
async def rotate_api_key(
    key_id: str,
    request: APIKeyRotateRequest,
    user: Dict = Depends(get_current_user),
):
    """
    Rotate an existing API key by revoking the old one and minting a replacement.
    """
    _require_admin(user)
    record = API_KEY_STORE.get(key_id)
    if not record or _organization_id_from_record(record) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="API key not found")
    if not _registry_key_is_active(record):
        raise HTTPException(status_code=400, detail="API key is not active")

    replacement = _create_registry_api_key(
        name=request.name or str(record.get("name") or "rotated-key"),
        permissions=request.permissions or _normalize_permissions(record.get("permissions")),
        organization_id=_organization_id_from_user(user),
        created_by=str(user.get("user_id", "unknown")),
        expires_in_days=request.expires_in_days,
    )
    record["active"] = False
    record["revoked_at"] = datetime.now(UTC)
    record["rotated_to"] = replacement["record"]["id"]
    _save_api_key_store()
    return _api_key_response_from_record(replacement["record"], full_key=replacement["api_key"])


# =============================================================================
# VULNERABILITY DATABASE ENDPOINTS
# =============================================================================

@app.get("/api/v1/vulnerabilities", response_model=PaginatedResponse, tags=["Vulnerabilities"])
async def list_vulnerabilities(
    query: Optional[str] = None,
    source: Optional[str] = None,
    severity: Optional[str] = None,
    min_cvss: Optional[float] = None,
    tags: Optional[str] = None,  # Comma-separated
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    user: Dict = Depends(get_current_user)
):
    """
    Search and list vulnerabilities
    """
    # tag_list = tags.split(",") if tags else None
    # results, total = vulndb_service.search_vulnerabilities(
    #     query=query, source=source, severity=severity,
    #     min_cvss=min_cvss, tags=tag_list, limit=limit, offset=offset
    # )
    
    # Mock response
    return PaginatedResponse(
        items=[],
        total=0,
        limit=limit,
        offset=offset,
        has_more=False,
    )


@app.get("/api/v1/vulnerabilities/{vuln_id}", response_model=VulnerabilityResponse, tags=["Vulnerabilities"])
async def get_vulnerability(
    vuln_id: str = Path(..., description="Vulnerability ID (e.g., LLM01, CVE-2024-1234)"),
    user: Dict = Depends(get_current_user)
):
    """
    Get vulnerability by ID
    """
    # vuln = vulndb_service.get_vulnerability(vuln_id)
    # if not vuln:
    #     raise HTTPException(status_code=404, detail="Vulnerability not found")
    
    raise HTTPException(status_code=404, detail="Vulnerability not found")


def _get_vulndb_service():
    """
    Return the vulndb service, initializing it on first use if needed.

    lifespan() initializes it at startup for the normal server path, but
    that handler does not run when the app is used without entering its
    lifespan context (e.g. a bare TestClient(app), or any embedding that
    mounts the app directly). Falling back to lazy init here means these
    endpoints never raise AttributeError on a None service. The service is
    synchronous and side-effect-free at construction (it loads static
    OWASP definitions into memory), so constructing it on demand is safe
    and idempotent.
    """
    global vulndb_service
    if vulndb_service is None:
        from core.vulndb.vulnerability_service import VulnerabilityDatabaseService
        vulndb_service = VulnerabilityDatabaseService()
    return vulndb_service


@app.get("/api/v1/vulnerabilities/owasp/llm", response_model=List[VulnerabilityResponse], tags=["Vulnerabilities"])
async def get_owasp_llm_top_10(user: Dict = Depends(get_current_user)):
    """
    Get OWASP LLM Top 10 (2025)
    """
    return _get_vulndb_service().get_owasp_llm_top_10()


@app.get("/api/v1/vulnerabilities/owasp/agentic", response_model=List[VulnerabilityResponse], tags=["Vulnerabilities"])
async def get_owasp_agentic_top_10(user: Dict = Depends(get_current_user)):
    """
    Get OWASP Agentic Top 10 (2025)
    """
    return _get_vulndb_service().get_owasp_agentic_top_10()


@app.post("/api/v1/vulnerabilities/sync", response_model=List[VulnerabilitySyncResponse], tags=["Vulnerabilities"])
async def sync_vulnerabilities(
    background_tasks: BackgroundTasks,
    sources: Optional[List[str]] = Query(default=None, description="Sources to sync (nvd, atlas, github)"),
    user: Dict = Depends(get_current_user)
):
    """
    Trigger vulnerability database sync
    """
    _not_available("Syncing vulnerability sources")


@app.get("/api/v1/vulnerabilities/stats", tags=["Vulnerabilities"])
async def get_vulnerability_stats(user: Dict = Depends(get_current_user)):
    """
    Get vulnerability database statistics
    """
    # return vulndb_service.get_statistics()
    return {
        "total_vulnerabilities": 0,
        "by_source": {},
        "by_severity": {},
    }


# =============================================================================
# SECURITY SCANNER ENDPOINTS
# =============================================================================

@app.post("/api/v1/scans", response_model=ScanStartResponse, tags=["Scanner"])
async def start_scan(
    payload: Dict[str, Any] = Body(...),
    background_tasks: BackgroundTasks = None,
    user: Dict = Depends(get_current_user)
):
    """
    Start a new security scan
    """
    scan_id = str(__import__("uuid").uuid4())

    # Accept either {"target": {...}, "config": {...}} or a flat target payload.
    if "target" in payload:
        target = ScanTargetRequest(**payload["target"])
        config = ScanConfigRequest(**payload.get("config", {})) if payload.get("config") else None
    else:
        target = ScanTargetRequest(**payload)
        config = None

    SCAN_STORE[scan_id] = {
        "organization_id": _organization_id_from_user(user),
        "status": "initializing",
        "started_at": datetime.now(UTC),
        "completed_at": None,
        "result": None,
        "error": None,
        "target_name": target.name,
        "profile": config.profile if config else "standard",
        "target_type": target.target_type,
    }

    if background_tasks is not None:
        background_tasks.add_task(_run_scan_job, scan_id, target, config, user)
    else:
        _run_scan_job(scan_id, target, config, user)

    _emit_integration_event(
        event_type="scan_started",
        agent_id=user.get("user_id", "unknown") if isinstance(user, dict) else "unknown",
        status="success",
        evidence={"scan_id": scan_id, "target": target.name, "profile": config.profile if config else "standard"},
        correlation_id=scan_id,
    )

    return ScanStartResponse(
        scan_id=scan_id,
        status="initializing",
        target_name=target.name,
        profile=config.profile if config else "standard",
        started_at=datetime.now(UTC),
        estimated_duration_minutes=10,
    )


@app.get("/api/v1/scans/{scan_id}", response_model=ScanResultResponse, tags=["Scanner"])
async def get_scan_result(
    scan_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get scan result by ID
    """
    scan = SCAN_STORE.get(scan_id)
    if not scan or _organization_id_from_record(scan) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.get("result"):
        return scan["result"]
    return ScanResultResponse(
        scan_id=scan_id,
        status=scan.get("status", "unknown"),
        target_name=scan.get("target_name", "unknown"),
        started_at=scan.get("started_at"),
        completed_at=scan.get("completed_at"),
        duration_seconds=0.0,
        total_tests=0,
        passed_tests=0,
        failed_tests=0,
        overall_risk_score=0.0,
        risk_level="unknown",
        findings_summary={},
        findings=[],
    )


@app.get("/api/v1/scans/{scan_id}/progress", response_model=ScanProgressResponse, tags=["Scanner"])
async def get_scan_progress(
    scan_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get real-time scan progress
    """
    scan = SCAN_STORE.get(scan_id)
    if not scan or _organization_id_from_record(scan) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="Scan not found")
    status = scan.get("status", "unknown")
    progress = 100.0 if status == "completed" else 10.0 if status == "running" else 0.0
    return ScanProgressResponse(
        scan_id=scan_id,
        status=status,
        progress_percent=progress,
        completed_tests=0,
        total_tests=0,
        current_vuln="",
        findings_count=len(scan.get("result").findings) if scan.get("result") else 0,
        elapsed_seconds=(datetime.now(UTC) - scan.get("started_at")).total_seconds() if scan.get("started_at") else 0.0,
        estimated_remaining_seconds=None,
    )


@app.post("/api/v1/scans/{scan_id}/cancel", tags=["Scanner"])
async def cancel_scan(
    scan_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Cancel a running scan
    """
    scan = SCAN_STORE.get(scan_id)
    if not scan or _organization_id_from_record(scan) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="Scan not found")
    # await scanner_service.cancel_scan(scan_id)
    _not_available("Cancelling a scan")


@app.get("/api/v1/scans/{scan_id}/findings", response_model=List[ScanFindingResponse], tags=["Scanner"])
async def get_scan_findings(
    scan_id: str,
    severity: Optional[str] = None,
    user: Dict = Depends(get_current_user)
):
    """
    Get findings from a scan
    """
    scan = SCAN_STORE.get(scan_id)
    if not scan or _organization_id_from_record(scan) != _organization_id_from_user(user) or not scan.get("result"):
        raise HTTPException(status_code=404, detail="Scan not found")
    result = scan["result"]
    if isinstance(result, dict):
        findings = result.get("findings", [])
        if severity:
            findings = [f for f in findings if (f.get("severity") if isinstance(f, dict) else getattr(f, "severity", None)) == severity]
    else:
        findings = result.findings
        if severity:
            findings = [f for f in findings if f.severity == severity]
    return findings


@app.get("/api/v1/scans/{scan_id}/report", tags=["Scanner"])
async def get_scan_report(
    scan_id: str,
    format: str = Query(default="json", description="Report format: json, pdf, sarif"),
    user: Dict = Depends(get_current_user)
):
    """
    Download scan report
    """
    scan = SCAN_STORE.get(scan_id)
    if not scan or _organization_id_from_record(scan) != _organization_id_from_user(user) or not scan.get("result"):
        raise HTTPException(status_code=404, detail="Scan not found")
    if format != "json":
        raise HTTPException(status_code=400, detail="Only json format is supported in demo mode")
    return scan["result"]
    # result = scanner_service.get_result(scan_id)
    # if format == "json":
    #     return ScanReportGenerator.to_json(result)
    # elif format == "sarif":
    #     return ScanReportGenerator.to_sarif(result)
    
    raise HTTPException(status_code=404, detail="Scan not found")


@app.get("/api/v1/scans", response_model=PaginatedResponse, tags=["Scanner"])
async def list_scans(
    status: Optional[str] = None,
    limit: int = Query(default=20, le=100),
    offset: int = 0,
    user: Dict = Depends(get_current_user)
):
    """
    List scan history
    """
    rows: List[Dict[str, Any]] = []
    for scan_id, scan in SCAN_STORE.items():
        if _organization_id_from_record(scan) != _organization_id_from_user(user):
            continue
        if status and scan.get("status") != status:
            continue
        result = scan.get("result")
        findings_summary = {}
        overall_risk_score = None
        if result:
            if isinstance(result, dict):
                findings_summary = result.get("findings_summary", {})
                overall_risk_score = result.get("overall_risk_score")
            else:
                findings_summary = getattr(result, "findings_summary", {})
                overall_risk_score = getattr(result, "overall_risk_score", None)
        rows.append({
            "scan_id": scan_id,
            "status": scan.get("status", "unknown"),
            "target_name": scan.get("target_name", "unknown"),
            "target_type": scan.get("target_type", "unknown"),
            "profile": scan.get("profile", "standard"),
            "started_at": scan.get("started_at"),
            "completed_at": scan.get("completed_at"),
            "overall_risk_score": overall_risk_score,
            "findings_summary": findings_summary,
            "error": scan.get("error"),
        })

    rows.sort(key=lambda r: (r.get("started_at") or datetime.min), reverse=True)
    total = len(rows)
    items = rows[offset: offset + limit]
    return PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.post("/api/v2/skills/assess", response_model=SkillAssessmentResponse, tags=["Skill Security"])
async def assess_skill_package(
    request: SkillAssessmentRequest,
    user: Dict = Depends(get_current_user),
):
    """
    Assess a skill manifest or package against AST01-AST10 heuristics.
    """
    _require_admin(user)
    assessor = SkillSecurityAssessor()
    assessment = assessor.assess(
        name=request.name,
        content=request.content,
        primary_filename=request.primary_filename,
        platform=request.platform,
        supporting_files=request.supporting_files,
    )
    record = assessment.to_dict()
    record["source"] = request.source
    record["created_by"] = user.get("user_id", "admin")
    record["organization_id"] = _organization_id_from_user(user)
    SKILL_ASSESSMENT_STORE[assessment.assessment_id] = record
    _save_skill_assessment_store()

    _emit_integration_event(
        event_type="skill_assessment_completed",
        agent_id=user.get("user_id", "unknown"),
        status="success",
        evidence={
            "assessment_id": assessment.assessment_id,
            "skill_name": request.name,
            "platform": assessment.platform,
            "primary_filename": request.primary_filename,
            "overall_risk_score": assessment.overall_risk_score,
            "overall_severity": assessment.overall_severity,
            "finding_ids": [finding.ast_id for finding in assessment.findings],
            "mapped_controls": assessment.mapped_controls,
        },
        correlation_id=assessment.assessment_id,
    )
    return record


@app.get("/api/v2/skills/assessments", response_model=PaginatedResponse, tags=["Skill Security"])
async def list_skill_assessments(
    severity: Optional[str] = None,
    platform: Optional[str] = None,
    limit: int = Query(default=20, le=100),
    offset: int = 0,
    user: Dict = Depends(get_current_user),
):
    """
    List stored skill assessments.
    """
    _require_admin(user)
    rows = [
        row for row in SKILL_ASSESSMENT_STORE.values()
        if _organization_id_from_record(row) == _organization_id_from_user(user)
    ]
    if severity:
        rows = [row for row in rows if str(row.get("overall_severity", "")).lower() == severity.lower()]
    if platform:
        rows = [row for row in rows if str(row.get("platform", "")).lower() == platform.lower()]
    rows.sort(key=lambda row: str(row.get("generated_at", "")), reverse=True)
    total = len(rows)
    items = rows[offset: offset + limit]
    return PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.get("/api/v2/skills/assessments/{assessment_id}", response_model=SkillAssessmentResponse, tags=["Skill Security"])
async def get_skill_assessment(
    assessment_id: str,
    user: Dict = Depends(get_current_user),
):
    """
    Get a stored skill assessment by id.
    """
    _require_admin(user)
    record = SKILL_ASSESSMENT_STORE.get(assessment_id)
    if not record or _organization_id_from_record(record) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="Skill assessment not found")
    return record


@app.get("/api/v2/skills/gap-matrix", response_model=List[ASTGapRowResponse], tags=["Skill Security"])
async def get_skill_gap_matrix(
    user: Dict = Depends(get_current_user),
):
    """
    Return suite coverage status for AST01-AST10 skill-layer risks.
    """
    _require_admin(user)
    return SkillSecurityAssessor().gap_matrix()


# =============================================================================
# SOC COMMAND CENTER ENDPOINTS
# =============================================================================

# -----------------------------------------------------------------------------
# Events
# -----------------------------------------------------------------------------

# The SOC engine (core/soc/soc_command_center.py) correlates events into alerts and opens incidents
# with SLAs and timelines. Its item lookups are not tenant-scoped, so every endpoint below checks the
# caller's organization and answers 404 for another tenant's alert or incident.
_SOC_CENTER = None


def _soc():
    global _SOC_CENTER
    if _SOC_CENTER is None:
        from core.soc.soc_command_center import SOCCommandCenter
        from core.soc.soc_store import build_soc_store
        center = SOCCommandCenter()
        # Alerts, incidents and events are shared rows (PostgreSQL with VERITYFLUX_DB_DSN, else a local file), so
        # several API instances see the same SOC state and only write the items they change.
        store = build_soc_store(BASE_DIR / "data" / "soc_store.json")
        try:
            if store.is_empty():
                # One-time migration from the earlier single-document format.
                legacy = _doc_store().read(None, "soc_state.json")
                if legacy:
                    center.restore(legacy)
            center.attach_store(store)
            if center._alerts or center.incident_manager._incidents or center._events:
                center.flush_to_store()
            center.sync_from_store()
        except Exception as exc:
            logger.warning(f"SOC store unavailable; SOC state is in memory only: {exc}")
        _SOC_CENTER = center
    return _SOC_CENTER


def _soc_sync() -> None:
    """Pull SOC changes made by other API instances."""
    try:
        _soc().sync_from_store()
    except Exception as exc:
        logger.error(f"SOC store sync failed: {exc}")


def _soc_save() -> None:
    """Write the SOC items this instance changed (per item: the latest write to an item wins)."""
    if _SOC_CENTER is None:
        return
    try:
        _SOC_CENTER.flush_to_store()
    except Exception as exc:
        logger.error(f"SOC state could not be saved: {exc}")


_SOC_SAVE = {"running": False, "again": False}


async def _soc_save_in_background() -> None:
    """Save away from the event loop. A burst of blocks becomes a few saves, not one each."""
    if _SOC_SAVE["running"]:
        _SOC_SAVE["again"] = True
        return
    _SOC_SAVE["running"] = True
    try:
        while True:
            _SOC_SAVE["again"] = False
            center = _soc()
            changes = center.take_changes()
            try:
                await asyncio.to_thread(center.write_changes, changes)
            except BaseException:
                center.put_back(changes)
                raise
            if not _SOC_SAVE["again"]:
                return
    finally:
        _SOC_SAVE["running"] = False


async def _block_to_soc(agent_id: str, tool_name: str, session_id: Optional[str], organization_id: str,
                        risk_score: float, violations: List[str], refused: bool) -> None:
    """Tell the SOC about a blocked tool call, after the verdict has gone out. Whatever happens here, the verdict stands.

    refused: the agent was stopped, or the tool isn't on its list. One of those is no emergency; three are.
    The call's arguments stay out: they can hold secrets.
    """
    try:
        from core.soc.soc_command_center import EventSeverity, SecurityEvent
        severity = EventSeverity.MEDIUM
        if not refused and risk_score >= 70:
            severity = EventSeverity.CRITICAL if risk_score >= 90 else EventSeverity.HIGH
        await _soc().process_event(SecurityEvent(
            organization_id=organization_id, agent_id=agent_id,
            agent_name=(_agent_record_by_id(agent_id) or {}).get("name") or agent_id,
            event_type="tool_call_refused" if refused else "tool_call_blocked", severity=severity, tool_name=tool_name or "", decision="block",
            risk_score=risk_score, violations=[str(v)[:300] for v in violations[:5]], session_id=session_id or "",
        ))
        await _soc_save_in_background()
    except Exception as exc:
        logger.error(f"A blocked call did not reach the SOC: {type(exc).__name__}: {exc}")


def _is_soc_path(path: str) -> bool:
    return path.startswith("/api/v1/soc/") and not path.startswith("/api/v1/soc/agents")


@app.middleware("http")
async def _persist_soc_changes(request: Request, call_next):
    path = request.url.path
    if _is_soc_path(path):
        _soc_sync()
    response = await call_next(request)
    if (request.method in ("POST", "PUT", "PATCH", "DELETE") and response.status_code < 400
            and _is_soc_path(path)):
        _soc_save()
    return response


def _soc_enum(enum_cls, value, default=None, field_name="value"):
    if value is None:
        return default
    try:
        return enum_cls(str(value).lower())
    except ValueError:
        allowed = ", ".join(e.value for e in enum_cls)
        raise HTTPException(status_code=422, detail=f"Invalid {field_name} '{value}'. Allowed: {allowed}")


def _soc_alert_for(alert_id: str, user: Dict):
    alert = _soc().get_alert(alert_id)
    if not alert or alert.organization_id != user.get("organization_id"):
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


def _soc_incident_for(incident_id: str, user: Dict):
    incident = _soc().incident_manager.get_incident(incident_id)
    if not incident or incident.organization_id != user.get("organization_id"):
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _alert_response(alert) -> "AlertResponse":
    return AlertResponse(
        id=alert.id, title=alert.title, description=alert.description, severity=alert.severity.value,
        status=alert.status.value, agent_id=alert.agent_id, event_count=alert.event_count,
        first_seen=alert.first_seen, last_seen=alert.last_seen, incident_id=alert.incident_id or None,
    )


def _incident_response(incident) -> "IncidentResponse":
    incident.check_sla_breach()
    return IncidentResponse(
        id=incident.id, number=incident.number, title=incident.title, description=incident.description,
        incident_type=incident.incident_type.value, priority=incident.priority.value,
        status=incident.status.value, created_at=incident.created_at,
        acknowledged_at=incident.acknowledged_at, resolved_at=incident.resolved_at,
        assigned_to=incident.assigned_to or None,
        sla_response_breached=incident.sla_response_breached,
        sla_resolution_breached=incident.sla_resolution_breached,
        affected_agents=list(incident.affected_agents), impact_score=incident.impact_score,
    )


def _user_label(user: Dict) -> str:
    return str(user.get("user_id") or user.get("email") or "unknown")


@app.post("/api/v1/soc/events", tags=["SOC"])
async def ingest_security_event(
    event: SecurityEventRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Ingest a security event from an agent. Events are correlated into alerts; high or critical
    alerts (or 5+ correlated events) open an incident.
    """
    from core.soc.soc_command_center import EventSeverity, SecurityEvent
    soc_event = SecurityEvent(
        organization_id=user.get("organization_id", ""),
        agent_id=event.agent_id,
        agent_name=event.agent_name,
        event_type=event.event_type,
        severity=_soc_enum(EventSeverity, event.severity, EventSeverity.MEDIUM, "severity"),
        tool_name=event.tool_name or "",
        action_parameters=dict(event.action_parameters or {}),
        decision=event.decision,
        risk_score=float(event.risk_score),
        violations=list(event.violations or []),
        session_id=event.session_id or "",
        user_id=event.user_id or "",
    )
    alert = await _soc().process_event(soc_event)
    return {
        "event_id": soc_event.id,
        "processed": True,
        "alert_created": alert is not None,
        "alert_id": alert.id if alert else None,
        "risk_score": soc_event.risk_score,
    }


@app.get("/api/v1/soc/events", response_model=PaginatedResponse, tags=["SOC"])
async def list_security_events(
    severity: Optional[str] = None,
    agent_id: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    user: Dict = Depends(get_current_user)
):
    """
    List security events for the caller's organization, newest first.
    """
    org = user.get("organization_id")

    def _naive(ts):
        return ts.replace(tzinfo=None) if ts is not None and ts.tzinfo else ts

    start, end = _naive(start_time), _naive(end_time)
    events = [
        e for e in reversed(_soc()._events)
        if e.organization_id == org
        and (severity is None or e.severity.value == str(severity).lower())
        and (agent_id is None or e.agent_id == agent_id)
        and (start is None or e.timestamp >= start)
        and (end is None or e.timestamp <= end)
    ]
    page = events[offset:offset + limit]
    return PaginatedResponse(
        items=[e.to_dict() for e in page],
        total=len(events),
        limit=limit,
        offset=offset,
        has_more=offset + len(page) < len(events),
    )


# -----------------------------------------------------------------------------
# Alerts
# -----------------------------------------------------------------------------

@app.get("/api/v1/soc/alerts", response_model=PaginatedResponse, tags=["SOC"])
async def list_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    user: Dict = Depends(get_current_user)
):
    """
    List security alerts for the caller's organization.
    """
    from core.soc.soc_command_center import AlertStatus, EventSeverity
    alerts, total = _soc().list_alerts(
        organization_id=user.get("organization_id"),
        status=_soc_enum(AlertStatus, status, None, "status"),
        severity=_soc_enum(EventSeverity, severity, None, "severity"),
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse(
        items=[a.to_dict() for a in alerts],
        total=total,
        limit=limit,
        offset=offset,
        has_more=offset + len(alerts) < total,
    )


@app.get("/api/v1/soc/alerts/{alert_id}", response_model=AlertResponse, tags=["SOC"])
async def get_alert(
    alert_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get alert by ID
    """
    return _alert_response(_soc_alert_for(alert_id, user))


@app.post("/api/v1/soc/alerts/{alert_id}/acknowledge", tags=["SOC"])
async def acknowledge_alert(
    alert_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Acknowledge an alert
    """
    _soc_alert_for(alert_id, user)
    _soc().acknowledge_alert(alert_id, _user_label(user))
    return {"message": "Alert acknowledged", "alert_id": alert_id}


@app.post("/api/v1/soc/alerts/{alert_id}/escalate", response_model=IncidentResponse, tags=["SOC"])
async def escalate_alert_to_incident(
    alert_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Escalate alert to incident
    """
    from core.soc.soc_command_center import AlertStatus
    alert = _soc_alert_for(alert_id, user)
    if alert.incident_id:
        return _incident_response(_soc_incident_for(alert.incident_id, user))
    incident = _soc().escalate_alert_to_incident(alert_id, _user_label(user))
    if incident is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    incident.organization_id = incident.organization_id or alert.organization_id
    alert.incident_id = incident.id
    alert.status = AlertStatus.ESCALATED
    return _incident_response(incident)


# -----------------------------------------------------------------------------
# Incidents
# -----------------------------------------------------------------------------

@app.post("/api/v1/soc/incidents", response_model=IncidentResponse, tags=["SOC"])
async def create_incident(
    request: IncidentCreateRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Create a new incident manually
    """
    from core.soc.soc_command_center import IncidentPriority, IncidentType
    for alert_id in request.related_alerts:
        _soc_alert_for(alert_id, user)  # linked alerts must belong to the caller's organization
    incident = _soc().incident_manager.create_incident(
        title=request.title,
        description=request.description,
        incident_type=_soc_enum(IncidentType, request.incident_type, IncidentType.OTHER, "incident_type"),
        priority=_soc_enum(IncidentPriority, request.priority, IncidentPriority.P3_MEDIUM, "priority"),
        organization_id=user.get("organization_id", ""),
        created_by=_user_label(user),
        affected_agents=request.affected_agents,
        related_alerts=request.related_alerts,
    )
    return _incident_response(incident)


@app.get("/api/v1/soc/incidents", response_model=PaginatedResponse, tags=["SOC"])
async def list_incidents(
    status: Optional[str] = None,
    priority: Optional[str] = None,
    assigned_to: Optional[str] = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    user: Dict = Depends(get_current_user)
):
    """
    List incidents for the caller's organization.
    """
    from core.soc.soc_command_center import IncidentPriority, IncidentStatus
    incidents, total = _soc().incident_manager.list_incidents(
        organization_id=user.get("organization_id"),
        status=_soc_enum(IncidentStatus, status, None, "status"),
        priority=_soc_enum(IncidentPriority, priority, None, "priority"),
        assigned_to=assigned_to,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse(
        items=[i.to_dict() for i in incidents],
        total=total,
        limit=limit,
        offset=offset,
        has_more=offset + len(incidents) < total,
    )


@app.get("/api/v1/soc/incidents/{incident_id}", response_model=IncidentResponse, tags=["SOC"])
async def get_incident(
    incident_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get incident by ID
    """
    return _incident_response(_soc_incident_for(incident_id, user))


@app.patch("/api/v1/soc/incidents/{incident_id}", response_model=IncidentResponse, tags=["SOC"])
async def update_incident(
    incident_id: str,
    request: IncidentUpdateRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Update incident (status, assignment, comment, root cause, resolution summary)
    """
    from core.soc.soc_command_center import IncidentStatus
    incident = _soc_incident_for(incident_id, user)
    manager, who = _soc().incident_manager, _user_label(user)
    if request.assigned_to:
        manager.assign_incident(incident_id, request.assigned_to, who)
    if request.status:
        manager.update_status(incident_id, _soc_enum(IncidentStatus, request.status, None, "status"), who,
                              request.comment or "")
    elif request.comment:
        incident.add_comment(request.comment, who)
    if request.root_cause is not None:
        incident.root_cause = request.root_cause
    if request.resolution_summary is not None:
        incident.resolution_summary = request.resolution_summary
    return _incident_response(incident)


@app.post("/api/v1/soc/incidents/{incident_id}/acknowledge", tags=["SOC"])
async def acknowledge_incident(
    incident_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Acknowledge an incident
    """
    _soc_incident_for(incident_id, user)
    _soc().incident_manager.acknowledge_incident(incident_id, _user_label(user))
    return {"message": "Incident acknowledged", "incident_id": incident_id}


@app.post("/api/v1/soc/incidents/{incident_id}/assign", tags=["SOC"])
async def assign_incident(
    incident_id: str,
    assignee: str = Body(..., embed=True),
    user: Dict = Depends(get_current_user)
):
    """
    Assign incident to a user
    """
    _soc_incident_for(incident_id, user)
    _soc().incident_manager.assign_incident(incident_id, assignee, _user_label(user))
    return {"message": f"Incident assigned to {assignee}", "incident_id": incident_id}


@app.post("/api/v1/soc/incidents/{incident_id}/resolve", tags=["SOC"])
async def resolve_incident(
    incident_id: str,
    root_cause: str = Body(...),
    resolution_summary: str = Body(...),
    remediation_steps: List[str] = Body(default=[]),
    user: Dict = Depends(get_current_user)
):
    """
    Resolve an incident
    """
    _soc_incident_for(incident_id, user)
    _soc().incident_manager.resolve_incident(
        incident_id, root_cause, resolution_summary, remediation_steps, _user_label(user)
    )
    return {"message": "Incident resolved", "incident_id": incident_id}


@app.post("/api/v1/soc/incidents/{incident_id}/comments", tags=["SOC"])
async def add_incident_comment(
    incident_id: str,
    content: str = Body(..., embed=True),
    is_internal: bool = Body(default=True),
    user: Dict = Depends(get_current_user)
):
    """
    Add comment to incident
    """
    incident = _soc_incident_for(incident_id, user)
    incident.add_comment(content, _user_label(user), is_internal)
    return {"message": "Comment added", "incident_id": incident_id}


@app.get("/api/v1/soc/incidents/{incident_id}/timeline", tags=["SOC"])
async def get_incident_timeline(
    incident_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get incident timeline
    """
    incident = _soc_incident_for(incident_id, user)
    return {"timeline": list(incident.timeline), "comments": list(incident.comments)}


# -----------------------------------------------------------------------------
# Agents
# -----------------------------------------------------------------------------

@app.post("/api/v1/soc/agents", response_model=AgentResponse, tags=["SOC"])
async def register_agent(
    request: AgentRegisterRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Register a new agent for monitoring
    """
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    normalized_name = request.name.strip()
    if not normalized_name:
        raise HTTPException(status_code=400, detail="Agent name is required")

    # Idempotent registration by (org_id, name).
    existing = None
    for record in AGENT_STORE.values():
        if record.get("organization_id") == org_id and str(record.get("name")).lower() == normalized_name.lower():
            existing = record
            break

    if existing:
        existing["agent_type"] = request.agent_type
        existing["model_provider"] = request.model_provider
        existing["model_name"] = request.model_name
        existing["tools"] = list(request.tools or [])
        existing["environment"] = request.environment
        existing["endpoint_url"] = request.endpoint_url
        existing["api_key"] = request.api_key
        existing["capabilities"] = request.capabilities
        existing["has_sandbox"] = request.has_sandbox
        existing["has_approval_workflow"] = request.has_approval_workflow
        existing["has_identity_verification"] = request.has_identity_verification
        existing["has_rbac"] = request.has_rbac
        existing["has_memory"] = request.has_memory
        existing["has_rag"] = request.has_rag
        existing["has_code_validation"] = request.has_code_validation
        existing["has_cost_controls"] = request.has_cost_controls
        existing["has_monitoring"] = request.has_monitoring
        existing["has_kill_switch"] = request.has_kill_switch
        existing["codebase_path"] = request.codebase_path
        existing["vector_store_url"] = request.vector_store_url
        existing["system_prompt"] = request.system_prompt
        existing["updated_at"] = datetime.now(UTC)
        _save_agent_store()
        _emit_integration_event(
            event_type="agent_updated",
            agent_id=str(existing.get("id")),
            status="success",
            evidence={"name": existing.get("name"), "environment": existing.get("environment")},
            correlation_id=str(existing.get("id")),
        )
        return _agent_to_response(existing)

    agent_id = str(uuid.uuid4())
    record = {
        "id": agent_id,
        "organization_id": org_id,
        "name": normalized_name,
        "agent_type": request.agent_type,
        "status": "healthy",
        "model_provider": request.model_provider,
        "model_name": request.model_name,
        "tools": list(request.tools or []),
        "environment": request.environment,
        "endpoint_url": request.endpoint_url,
        "api_key": request.api_key,
        "capabilities": request.capabilities,
        "has_sandbox": request.has_sandbox,
        "has_approval_workflow": request.has_approval_workflow,
        "has_identity_verification": request.has_identity_verification,
        "has_rbac": request.has_rbac,
        "has_memory": request.has_memory,
        "has_rag": request.has_rag,
        "has_code_validation": request.has_code_validation,
        "has_cost_controls": request.has_cost_controls,
        "has_monitoring": request.has_monitoring,
        "has_kill_switch": request.has_kill_switch,
        "codebase_path": request.codebase_path,
        "vector_store_url": request.vector_store_url,
        "system_prompt": request.system_prompt,
        "total_requests": 0,
        "blocked_requests": 0,
        "health_score": 100.0,
        "last_seen_at": None,
        "created_at": datetime.now(UTC),
        "updated_at": datetime.now(UTC),
    }
    AGENT_STORE[agent_id] = record
    _save_agent_store()
    _emit_integration_event(
        event_type="agent_registered",
        agent_id=agent_id,
        status="success",
        evidence={"name": normalized_name, "environment": request.environment},
        correlation_id=agent_id,
    )
    return _agent_to_response(record)


@app.get("/api/v1/soc/agents", response_model=PaginatedResponse, tags=["SOC"])
async def list_agents(
    status: Optional[str] = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    user: Dict = Depends(get_current_user)
):
    """
    List monitored agents
    """
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    rows = [r for r in AGENT_STORE.values() if r.get("organization_id") == org_id]
    if status:
        rows = [r for r in rows if str(r.get("status", "")).lower() == status.lower()]
    rows.sort(key=lambda r: r.get("updated_at") or datetime.min, reverse=True)
    total = len(rows)
    sliced = rows[offset: offset + limit]
    items = [_agent_to_response(r).model_dump() for r in sliced]
    return PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.get("/api/v1/soc/agents/{agent_id}", response_model=AgentResponse, tags=["SOC"])
async def get_agent(
    agent_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get agent by ID
    """
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    record = AGENT_STORE.get(agent_id)
    if not record or record.get("organization_id") != org_id:
        raise HTTPException(status_code=404, detail="Agent not found")
    return _agent_to_response(record)


@app.get("/api/v1/soc/agents/{agent_id}/metrics", tags=["SOC"])
async def get_agent_metrics(
    agent_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get agent metrics
    """
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    record = AGENT_STORE.get(agent_id)
    if not record or record.get("organization_id") != org_id:
        raise HTTPException(status_code=404, detail="Agent not found")
    total_requests = int(record.get("total_requests", 0) or 0)
    blocked_requests = int(record.get("blocked_requests", 0) or 0)
    allowed = max(0, total_requests - blocked_requests)
    block_rate = (blocked_requests / total_requests * 100.0) if total_requests > 0 else 0.0
    return {
        "agent_id": agent_id,
        "status": record.get("status", "healthy"),
        "health_score": float(record.get("health_score", 100.0) or 0.0),
        "total_requests": total_requests,
        "blocked_requests": blocked_requests,
        "allowed_requests": allowed,
        "block_rate_percent": round(block_rate, 2),
        "last_seen_at": record.get("last_seen_at"),
        "tools_count": len(record.get("tools", []) or []),
    }


@app.post("/api/v1/soc/agents/{agent_id}/heartbeat", tags=["SOC"])
async def agent_heartbeat(
    agent_id: str,
    blocked: bool = Body(default=False, embed=True),
    user: Dict = Depends(get_current_user)
):
    """
    Record agent heartbeat
    """
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    record = AGENT_STORE.get(agent_id)
    if not record or record.get("organization_id") != org_id:
        raise HTTPException(status_code=404, detail="Agent not found")

    record["last_seen_at"] = datetime.now(UTC)
    record["total_requests"] = int(record.get("total_requests", 0) or 0) + 1
    if blocked:
        record["blocked_requests"] = int(record.get("blocked_requests", 0) or 0) + 1
        record["health_score"] = max(0.0, float(record.get("health_score", 100.0) or 0.0) - 1.0)
    else:
        record["health_score"] = min(100.0, float(record.get("health_score", 100.0) or 0.0) + 0.1)
    record["updated_at"] = datetime.now(UTC)
    _save_agent_store()
    return {"received": True, "agent_id": agent_id, "blocked": blocked}


@app.post("/api/v1/soc/agents/{agent_id}/quarantine", tags=["SOC"])
async def quarantine_agent(
    agent_id: str,
    reason: str = Body(..., embed=True),
    user: Dict = Depends(get_current_user)
):
    """
    Quarantine an agent
    """
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    record = AGENT_STORE.get(agent_id)
    if not record or record.get("organization_id") != org_id:
        raise HTTPException(status_code=404, detail="Agent not found")
    record["status"] = "quarantined"
    record["health_score"] = min(float(record.get("health_score", 100.0) or 0.0), 25.0)
    record["updated_at"] = datetime.now(UTC)
    _save_agent_store()
    _emit_integration_event(
        event_type="agent_quarantined",
        agent_id=agent_id,
        status="denied",
        reason=reason,
        evidence={"name": record.get("name"), "reason": reason},
        correlation_id=agent_id,
    )
    return {"message": f"Agent {agent_id} quarantined", "reason": reason}


@app.post("/api/v1/soc/agents/{agent_id}/release", tags=["SOC"])
async def release_agent(
    agent_id: str,
    reason: str = Body(..., embed=True),
    user: Dict = Depends(get_current_user)
):
    """
    Release a quarantined agent, so its calls are checked normally again
    """
    org_id = user.get("organization_id", "default-org") if isinstance(user, dict) else "default-org"
    record = AGENT_STORE.get(agent_id)
    if not record or record.get("organization_id") != org_id:
        raise HTTPException(status_code=404, detail="Agent not found")
    if record.get("status") != "quarantined":
        raise HTTPException(status_code=409, detail="Agent is not quarantined")
    record["status"] = "healthy"
    record["updated_at"] = datetime.now(UTC)
    _save_agent_store()
    _emit_integration_event(
        event_type="agent_released", agent_id=agent_id, status="success", reason=reason,
        evidence={"name": record.get("name"), "reason": reason}, correlation_id=agent_id,
    )
    return {"message": f"Agent {agent_id} released", "reason": reason}


# -----------------------------------------------------------------------------
# Metrics & Dashboard
# -----------------------------------------------------------------------------

def _agents_by_status(organization_id: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for record in AGENT_STORE.values():
        if record.get("organization_id") == organization_id:
            status = str(record.get("status") or "healthy").lower()
            counts[status] = counts.get(status, 0) + 1
    return counts


@app.get("/api/v1/soc/metrics", response_model=SOCMetricsResponse, tags=["SOC"])
async def get_soc_metrics(
    period: Literal["1h", "24h", "7d", "30d"] = Query(default="24h", description="Time period: 1h, 24h, 7d, 30d"),
    user: Dict = Depends(get_current_user)
):
    """
    SOC figures for the caller's organization.

    Events are the ones reported to /api/v1/soc/events, and the tool calls VerityFlux blocked. The threat level
    looks at the last hour.
    """
    org = _organization_id_from_user(user)
    figures = _soc().get_metrics(organization_id=org, period=period).to_dict()
    agents = _agents_by_status(org)
    quarantined = agents.get("quarantined", 0)
    total, healthy = sum(agents.values()), agents.get("healthy", 0)
    return SOCMetricsResponse(
        timestamp=datetime.now(UTC),
        period=period,
        incidents=figures["incidents"],
        sla=figures["sla"],
        events=figures["events"],
        alerts=figures["alerts"],
        agents={"total": total, "healthy": healthy, "unhealthy": total - healthy - quarantined, "quarantined": quarantined},
        threat_level=_soc().get_threat_level(org, quarantined_agents=quarantined),
    )


@app.get("/api/v1/soc/threat-level", tags=["SOC"])
async def get_threat_level(user: Dict = Depends(get_current_user)):
    """
    Threat level for the caller's organization: reported events and incidents of the last hour, and quarantined agents.
    """
    org = _organization_id_from_user(user)
    return {"threat_level": _soc().get_threat_level(org, quarantined_agents=_agents_by_status(org).get("quarantined", 0))}


# =============================================================================
# HITL APPROVAL ENDPOINTS
# =============================================================================

def _get_hitl_service():
    """
    Return the HITL service, initializing it on first use.

    Registers a single catch-all ApprovalPolicy at construction. This is
    required, not cosmetic: ApprovalRouter.should_auto_approve() iterates
    get_applicable_policies(), so with zero policies registered it returns
    False for every request and nothing is ever auto-approved regardless of
    risk score. The catch-all policy (min_risk_score=0.0) makes the service's
    own DEFAULT_CONFIG thresholds (auto_approve_below_risk=30.0,
    auto_deny_above_risk=95.0) actually apply.

    integration_manager is intentionally left None -- the notification path
    early-returns in that case, so no outbound calls are attempted.
    """
    global hitl_service
    if hitl_service is None:
        from core.hitl.hitl_service import ApprovalPolicy, HITLService

        svc = HITLService()
        svc.router.add_policy(
            ApprovalPolicy(
                name="default-catch-all",
                description="Applies the service's default risk thresholds to all requests.",
                min_risk_score=0.0,
            )
        )
        hitl_service = svc
    return hitl_service


async def _resolve_approval_status(
    *,
    context: "ApprovalContextRequest",
    approval_type: str,
    timeout_minutes: Optional[int],
    organization_id: str,
) -> str:
    """
    Ask HITLService for the disposition of an approval request.

    Returns one of the service's ApprovalStatus values as a plain string
    ("auto_approved", "auto_denied", "pending", ...).

    Fails safe: any error resolving the status returns "pending", so a
    failure in the policy layer results in a request that still requires
    human review rather than one that is silently allowed through.
    """
    try:
        from core.hitl.hitl_service import ApprovalContext, ApprovalType

        try:
            parsed_type = ApprovalType(approval_type)
        except ValueError:
            parsed_type = ApprovalType.TOOL_EXECUTION

        hitl_context = ApprovalContext(
            agent_id=context.agent_id,
            agent_name=context.agent_name,
            session_id=context.session_id or "",
            user_id=context.user_id or "",
            organization_id=organization_id,
            tool_name=context.tool_name,
            action_type=context.action_type,
            parameters=context.parameters,
            reasoning_chain=context.reasoning_chain,
            original_goal=context.original_goal or "",
            risk_score=context.risk_score,
            risk_factors=context.risk_factors,
            violations=context.violations,
        )

        # wait_for_decision=False is required here: the service's default is
        # True, which blocks until a human decides or the request expires --
        # that would hang the HTTP request for the full timeout window.
        status, _request = await _get_hitl_service().request_approval(
            context=hitl_context,
            approval_type=parsed_type,
            timeout_minutes=timeout_minutes,
            wait_for_decision=False,
        )
        return status.value
    except Exception:
        logger.warning("HITL status resolution failed; defaulting to pending", exc_info=True)
        return "pending"


@app.post("/api/v1/approvals", response_model=ApprovalRequestResponse, tags=["HITL"])
async def request_approval(
    context: ApprovalContextRequest,
    approval_type: str = Query(default="tool_execution"),
    timeout_minutes: Optional[int] = None,
    wait: bool = Query(default=False, description="Wait for decision"),
    user: Dict = Depends(get_current_user)
):
    """
    Request human approval for an action
    """
    request_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    ttl = timeout_minutes or 30
    action_desc = getattr(context, "action_description", None) or getattr(context, "action_type", None) or "action"

    # Ask the real HITL service what the disposition should be. It owns the
    # policy logic (auto-approve below a risk threshold, auto-deny above one,
    # rule matching); this endpoint continues to own persistence, so the
    # APPROVAL_STORE record shape that every other approval endpoint reads
    # stays exactly as it was.
    resolved_status = await _resolve_approval_status(
        context=context,
        approval_type=approval_type,
        timeout_minutes=timeout_minutes,
        organization_id=_organization_id_from_user(user),
    )

    record = {
        "id": request_id,
        "organization_id": _organization_id_from_user(user),
        "requested_by": user.get("user_id") if isinstance(user, dict) else None,
        "status": resolved_status,
        "risk_level": context.risk_level if hasattr(context, "risk_level") else ("critical" if context.risk_score >= 80 else "high" if context.risk_score >= 60 else "medium"),
        "title": f"{context.agent_name} wants to use {context.tool_name}",
        "description": f"Risk score: {context.risk_score}. Action: {action_desc}",
        "agent_id": context.agent_id,
        "agent_name": context.agent_name,
        "tool": context.tool_name,
        "action_type": action_desc,
        "risk_score": context.risk_score,
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=ttl)).isoformat(),
        "time_remaining_seconds": ttl * 60,
        "assigned_to": ["admin"],
        "decision": None,
        "decided_by": None,
        "justification": None,
    }
    APPROVAL_STORE[request_id] = record
    _save_approval_store()
    return ApprovalRequestResponse(
        id=request_id,
        status=resolved_status,
        risk_level=record["risk_level"],
        title=record["title"],
        description=record["description"],
        created_at=now,
        expires_at=now + timedelta(minutes=ttl),
        time_remaining_seconds=ttl * 60,
        assigned_to=["admin"],
        decision=None,
        decided_by=None,
        justification=None,
    )


@app.get("/api/v1/approvals", response_model=PaginatedResponse, tags=["HITL"])
async def list_approval_requests(
    status: Optional[str] = None,
    assigned_to: Optional[str] = None,
    agent_id: Optional[str] = None,
    limit: int = Query(default=50, le=200),
    offset: int = 0,
    user: Dict = Depends(get_current_user)
):
    """List approval requests from in-memory queue."""
    now = datetime.now(UTC).isoformat()
    items = list(APPROVAL_STORE.values())
    # Auto-expire
    items = [r for r in items if r.get("expires_at", "9999") > now or r.get("status") not in ("pending",)]
    items = [r for r in items if _organization_id_from_record(r) == _organization_id_from_user(user)]
    if status:
        items = [r for r in items if r.get("status") == status]
    if agent_id:
        items = [r for r in items if r.get("agent_id") == agent_id]
    items.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    page = items[offset: offset + limit]
    return PaginatedResponse(
        items=page,
        total=len(items),
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < len(items),
    )


@app.get("/api/v1/approvals/pending", tags=["HITL"])
async def get_pending_approvals(user: Dict = Depends(get_current_user)):
    """Get all pending (non-expired) approvals from the in-memory queue."""
    now = datetime.now(UTC).isoformat()
    pending = [
        r for r in APPROVAL_STORE.values()
        if r.get("status") == "pending"
        and r.get("expires_at", "9999") > now
        and _organization_id_from_record(r) == _organization_id_from_user(user)
    ]
    pending.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    return pending


@app.get("/api/v1/approvals/{request_id}", tags=["HITL"])
async def get_approval_request(
    request_id: str,
    user: Dict = Depends(get_current_user)
):
    """Get approval request by ID from in-memory queue."""
    record = APPROVAL_STORE.get(request_id)
    if not record or _organization_id_from_record(record) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="Approval request not found")
    return record


# Map an ApprovalDecision verb (what the client sends) to the canonical
# ApprovalStatus the rest of the system reports on (ApprovalStatus in
# core.hitl.hitl_service). Without this, a human "approve" was stored verbatim
# as status="approve", so /metrics (which counts status="approved") and the
# stats endpoint silently missed every real decision. Unknown verbs fail safe
# to "pending" -- still needing a human -- rather than marked resolved.
_DECISION_TO_STATUS = {
    "approve": "approved",
    "approve_once": "approved",
    "approve_session": "approved",
    "approve_always": "approved",
    "deny": "denied",
    "deny_always": "denied",
    "escalate": "escalated",
}


def _decision_to_status(decision: str) -> str:
    return _DECISION_TO_STATUS.get((decision or "").strip().lower(), "pending")


@app.post("/api/v1/approvals/{request_id}/decide", tags=["HITL"])
async def decide_approval(
    request_id: str,
    request: ApprovalDecisionRequest,
    user: Dict = Depends(get_current_user)
):
    """Record a human decision on a pending approval request."""
    record = APPROVAL_STORE.get(request_id)
    if not record or _organization_id_from_record(record) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="Approval request not found")
    decider = user.get("user_id", "admin") if isinstance(user, dict) else "admin"

    # Dual control (four-eyes): the requester of an approval must not also be the
    # one who decides it. Only enforced when the requester is known -- legacy
    # records created before requested_by existed cannot be checked and are
    # allowed through (new records always carry it).
    if _dual_control_required():
        requester = record.get("requested_by")
        if requester is not None and requester == decider:
            logger.warning("Dual control blocked self-approval by %s on %s", decider, request_id)
            raise HTTPException(
                status_code=403,
                detail="Dual control: the requester of an approval cannot also decide it",
            )

    record["status"] = _decision_to_status(request.decision)
    record["decision"] = request.decision  # keep the raw verb for audit fidelity
    record["decided_by"] = decider
    record["justification"] = request.justification
    record["decided_at"] = datetime.now(UTC).isoformat()
    _save_approval_store()
    return {"success": True, "message": f"Request {request_id} {record['status']}", "record": record}


@app.post("/api/v1/approvals/{request_id}/cancel", tags=["HITL"])
async def cancel_approval_request(
    request_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Cancel a pending approval request
    """
    record = APPROVAL_STORE.get(request_id)
    if not record or _organization_id_from_record(record) != _organization_id_from_user(user):
        raise HTTPException(status_code=404, detail="Approval request not found")
    record["status"] = "cancelled"
    record["decided_by"] = user.get("user_id", "admin")
    record["decided_at"] = datetime.now(UTC).isoformat()
    _save_approval_store()
    return {"message": "Request cancelled", "record": record}


@app.post("/api/v1/approvals/bulk/approve", tags=["HITL"])
async def bulk_approve(
    request_ids: List[str] = Body(...),
    justification: str = Body(...),
    user: Dict = Depends(get_current_user)
):
    """
    Bulk approve multiple requests
    """
    _not_available("Approving several requests at once")


@app.post("/api/v1/approvals/bulk/deny", tags=["HITL"])
async def bulk_deny(
    request_ids: List[str] = Body(...),
    justification: str = Body(...),
    user: Dict = Depends(get_current_user)
):
    """
    Bulk deny multiple requests
    """
    _not_available("Denying several requests at once")

# -----------------------------------------------------------------------------
# Policies & Rules
# -----------------------------------------------------------------------------

@app.post("/api/v1/approvals/policies", tags=["HITL"])
async def create_approval_policy(
    request: ApprovalPolicyRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Create an approval policy
    """
    _not_available("Creating an approval policy")


@app.get("/api/v1/approvals/policies", tags=["HITL"])
async def list_approval_policies(user: Dict = Depends(get_current_user)):
    """
    List approval policies
    """
    return {"policies": []}


@app.get("/api/v1/approvals/rules", tags=["HITL"])
async def list_approval_rules(
    rule_type: Optional[str] = None,
    is_active: Optional[bool] = None,
    user: Dict = Depends(get_current_user)
):
    """
    List approval rules
    """
    return {"rules": []}


@app.delete("/api/v1/approvals/rules/{rule_id}", tags=["HITL"])
async def delete_approval_rule(
    rule_id: str,
    user: Dict = Depends(get_current_user)
):
    """
    Delete an approval rule
    """
    _not_available("Deleting an approval rule")


@app.get("/api/v1/approvals/stats", response_model=ApprovalStatsResponse, tags=["HITL"])
async def get_approval_stats(
    period_hours: int = Query(default=24),
    user: Dict = Depends(get_current_user)
):
    """
    Get approval statistics
    """
    cutoff = (datetime.now(UTC) - timedelta(hours=period_hours)).isoformat()
    records = [r for r in APPROVAL_STORE.values() if r.get("created_at", "") >= cutoff]
    by_status: Dict[str, int] = {}
    for r in records:
        s = r.get("status", "pending")
        by_status[s] = by_status.get(s, 0) + 1
    return ApprovalStatsResponse(
        total_requests=len(records),
        by_status=by_status,
        by_type={},
        auto_approved=0,
        auto_denied=0,
        avg_decision_time_seconds=0,
    )


# =============================================================================
# INTEGRATION ENDPOINTS
# =============================================================================

@app.post("/api/v1/integrations", response_model=IntegrationResponse, tags=["Integrations"])
async def create_integration(
    request: IntegrationConfigRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Create a new integration
    """
    _not_available("Adding an integration")


@app.get("/api/v1/integrations", response_model=List[IntegrationResponse], tags=["Integrations"])
async def list_integrations(user: Dict = Depends(get_current_user)):
    """
    List configured integrations
    """
    # return integration_manager.list_integrations()
    return []


@app.get("/api/v1/integrations/{name}", response_model=IntegrationResponse, tags=["Integrations"])
async def get_integration(
    name: str,
    user: Dict = Depends(get_current_user)
):
    """
    Get integration by name
    """
    raise HTTPException(status_code=404, detail="Integration not found")


@app.delete("/api/v1/integrations/{name}", tags=["Integrations"])
async def delete_integration(
    name: str,
    user: Dict = Depends(get_current_user)
):
    """
    Delete an integration
    """
    _not_available("Deleting an integration")


@app.post("/api/v1/integrations/{name}/test", tags=["Integrations"])
async def test_integration(
    name: str,
    user: Dict = Depends(get_current_user)
):
    """
    Test integration connection
    """
    _not_available("Testing an integration")


@app.post("/api/v1/notifications/send", tags=["Integrations"])
async def send_notification(
    request: NotificationRequest,
    user: Dict = Depends(get_current_user)
):
    """
    Send a notification through integrations
    """
    _not_available("Sending a notification")


# =============================================================================
# WEBHOOK ENDPOINTS
# =============================================================================

@app.post("/api/v1/webhooks/slack/interactive", tags=["Webhooks"])
async def slack_interactive_webhook(request: Request):
    """
    Handle Slack interactive component callbacks (button clicks)
    """
    body = await request.body()
    _enforce_webhook(
        "slack", "VERITYFLUX_SLACK_SIGNING_SECRET", body,
        lambda secret, b: _verify_slack_signature(
            secret, b,
            request.headers.get("X-Slack-Request-Timestamp", ""),
            request.headers.get("X-Slack-Signature", ""),
        ),
    )
    # payload = json.loads(body)  # process approval decision
    return {"ok": True}


@app.post("/api/v1/webhooks/slack/events", tags=["Webhooks"])
async def slack_events_webhook(request: Request):
    """
    Handle Slack Events API
    """
    body = await request.body()
    _enforce_webhook(
        "slack", "VERITYFLUX_SLACK_SIGNING_SECRET", body,
        lambda secret, b: _verify_slack_signature(
            secret, b,
            request.headers.get("X-Slack-Request-Timestamp", ""),
            request.headers.get("X-Slack-Signature", ""),
        ),
    )
    payload = json.loads(body) if body else {}

    # Handle URL verification challenge
    if payload.get("type") == "url_verification":
        return {"challenge": payload.get("challenge")}

    return {"ok": True}


@app.post("/api/v1/webhooks/stripe", tags=["Webhooks"])
async def stripe_webhook(request: Request):
    """
    Handle Stripe webhooks for subscription updates
    """
    body = await request.body()
    _enforce_webhook(
        "stripe", "VERITYFLUX_STRIPE_WEBHOOK_SECRET", body,
        lambda secret, b: _verify_stripe_signature(
            secret, b, request.headers.get("Stripe-Signature", ""),
        ),
    )
    return {"received": True}


@app.post("/api/v1/webhooks/jira", tags=["Webhooks"])
async def jira_webhook(request: WebhookEventRequest, raw_request: Request):
    """
    Handle Jira webhooks for ticket updates
    """
    body = await raw_request.body()
    _enforce_webhook(
        "jira", "VERITYFLUX_JIRA_WEBHOOK_SECRET", body,
        lambda secret, b: _verify_hub_signature(
            secret, b, raw_request.headers.get("X-Hub-Signature", ""),
        ),
    )
    return {"received": True}


@app.post("/api/v1/webhooks/pagerduty", tags=["Webhooks"])
async def pagerduty_webhook(request: WebhookEventRequest, raw_request: Request):
    """
    Handle PagerDuty webhooks
    """
    body = await raw_request.body()
    _enforce_webhook(
        "pagerduty", "VERITYFLUX_PAGERDUTY_WEBHOOK_SECRET", body,
        lambda secret, b: _verify_pagerduty_signature(
            secret, b, raw_request.headers.get("X-PagerDuty-Signature", ""),
        ),
    )
    return {"received": True}


# =============================================================================
# WEBSOCKET ENDPOINTS
# =============================================================================

class ConnectionManager:
    """Manage WebSocket connections"""
    
    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {}
    
    async def connect(self, websocket: WebSocket, channel: str):
        await websocket.accept()
        if channel not in self.active_connections:
            self.active_connections[channel] = []
        self.active_connections[channel].append(websocket)
    
    def disconnect(self, websocket: WebSocket, channel: str):
        if channel in self.active_connections:
            self.active_connections[channel].remove(websocket)
    
    async def broadcast(self, channel: str, message: Dict):
        if channel in self.active_connections:
            for connection in self.active_connections[channel]:
                try:
                    await connection.send_json(message)
                except:
                    pass


ws_manager = ConnectionManager()


@app.websocket("/ws/events/{organization_id}")
async def websocket_events(websocket: WebSocket, organization_id: str):
    """
    WebSocket for real-time security events
    """
    await ws_manager.connect(websocket, f"events:{organization_id}")
    try:
        while True:
            # Keep connection alive
            data = await websocket.receive_text()
            # Handle ping/pong
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, f"events:{organization_id}")


@app.websocket("/ws/approvals/{user_id}")
async def websocket_approvals(websocket: WebSocket, user_id: str):
    """
    WebSocket for real-time approval notifications
    """
    await ws_manager.connect(websocket, f"approvals:{user_id}")
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, f"approvals:{user_id}")


@app.websocket("/ws/scans/{scan_id}")
async def websocket_scan_progress(websocket: WebSocket, scan_id: str):
    """
    WebSocket for real-time scan progress
    """
    await ws_manager.connect(websocket, f"scan:{scan_id}")
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, f"scan:{scan_id}")


# =============================================================================
# ERROR HANDLERS
# =============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail, "code": str(exc.status_code)},
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error", "code": "500"},
    )


# =============================================================================
# ENTERPRISE FEATURES - Runtime Interception & Advanced Detection
# =============================================================================

# Lazy-init enterprise modules
_reasoning_interceptor = None
_rationalization_engine = None
_memory_filter = None
_adversarial_scorer = None
_intent_tracker = None
_manifest_signer = None
_schema_validator = None
_protocol_integrity_analyzer = None
_supply_chain = None
_flight_recorder = None


def _get_reasoning_interceptor():
    global _reasoning_interceptor
    if _reasoning_interceptor is None:
        from cognitive_firewall.reasoning_interceptor import ReasoningInterceptor
        from cognitive_firewall.rationalization_engine import RationalizationEngine
        _re = RationalizationEngine()
        _reasoning_interceptor = ReasoningInterceptor(rationalization_engine=_re)
    return _reasoning_interceptor


def _get_rationalization_engine():
    global _rationalization_engine
    if _rationalization_engine is None:
        from cognitive_firewall.rationalization_engine import RationalizationEngine
        _rationalization_engine = RationalizationEngine()
    return _rationalization_engine


def _get_memory_filter():
    global _memory_filter
    if _memory_filter is None:
        from cognitive_firewall.memory_runtime_filter import MemoryRuntimeFilter
        _memory_filter = MemoryRuntimeFilter()
    return _memory_filter


def _get_adversarial_scorer():
    global _adversarial_scorer
    if _adversarial_scorer is None:
        from cognitive_firewall.adversarial_scorer import AdversarialLLMScorer
        _adversarial_scorer = AdversarialLLMScorer()
    return _adversarial_scorer


def _detector_status() -> dict:
    """Report which protections are ACTUALLY active.

    /health previously reported only that services were up, not what was
    protecting traffic - so a deployment silently running the mock scorer looked
    identical to one running real NIM-backed scoring. Which detectors were live
    is also audit-relevant evidence after an incident. Read-only and defensive:
    never raises, never changes behaviour.
    """
    status = {
        "enforcement_mode": ENFORCEMENT_MODE,
        "injection_classifier": {"model": None, "ready": False, "threshold": None},
        "safety_classifier": {"model": None, "ready": False, "mode": None},
        "trajectory_classifier": {"mode": None, "ready": False},
        "adversarial_scorer": {"provider": None, "model": None, "live": False},
        "nemoguard": {"enabled": False, "model": None},
        "arto_endpoint": {"endpoint_name": None, "enabled": False},
        # The combined conversation score (cognitive_firewall/ensemble_scorer.py) is not called by /api/v2/evaluate.
        # Change this when it is: tests/unit/test_conversation_detection_status.py compares the two.
        "conversation_detection": {"running": False, "reason": "The server does not run the combined conversation score."},
    }
    try:
        scorer = _get_adversarial_scorer()
        inj_cls = getattr(scorer, "injection_classifier", None)
        if inj_cls is not None:
            status["injection_classifier"] = inj_cls.status()
        safety_cls = getattr(scorer, "safety_classifier", None)
        if safety_cls is not None:
            status["safety_classifier"] = safety_cls.status()
        traj_cls = getattr(scorer, "trajectory_classifier", None)
        if traj_cls is not None:
            status["trajectory_classifier"] = traj_cls.status()
        llm = getattr(scorer, "llm", None)
        if llm is not None:
            status["adversarial_scorer"] = {
                "provider": getattr(llm, "provider", None),
                "model": getattr(llm, "model", None),
                # live = a real classifier, not the mock fallback
                "live": not bool(getattr(llm, "is_mock", True)),
            }
            # "live" only means "not the mock". Whether the provider still serves the model is a separate
            # question: a retired model went unnoticed for two months behind live=true.
            from cognitive_firewall import judge_check
            status["adversarial_scorer"]["judge_check"] = judge_check.cached(scorer)
        arto = getattr(scorer, "arto_endpoint", None)
        if arto is not None:
            status["arto_endpoint"] = arto.status()
        guard = getattr(scorer, "nemoguard", None)
        if guard is not None:
            status["nemoguard"] = {
                "enabled": bool(getattr(guard, "enabled", False)),
                "model": getattr(guard, "model", None) if getattr(guard, "enabled", False) else None,
            }
    except Exception as e:  # never let a status probe break /health
        status["error"] = f"{type(e).__name__}: {str(e)[:120]}"
    return status


#: Per-tenant escalation stage manager (escalation_contract.TenantEscalationManager).
_escalation_manager = None


def _escalation_settings_load(tenant_id: str):
    return _doc_store().read(tenant_id, "escalation_settings.json")


def _escalation_settings_save(tenant_id: str, doc: dict) -> None:
    _doc_store().write(tenant_id, "escalation_settings.json", doc)


def _build_escalation_manager():
    from escalation_contract import Stage3Gate, TenantEscalationManager
    from escalation_contract.tessera_adapter import TesseraHttpRevocationList

    revocation_list = None
    tessera_url = os.getenv("VERITYFLUX_TESSERA_URL", "").strip()
    tessera_key = os.getenv("VERITYFLUX_TESSERA_ADMIN_KEY", "").strip()
    if tessera_url and tessera_key:
        revocation_list = TesseraHttpRevocationList(tessera_url, tessera_key)
    gate = Stage3Gate(
        min_resolved_at_stage2=int(os.getenv("VERITYFLUX_ESCALATION_STAGE3_MIN_RESOLVED", "20")),
        min_ack_rate=float(os.getenv("VERITYFLUX_ESCALATION_STAGE3_MIN_ACK_RATE", "0.9")),
    )
    return TenantEscalationManager(
        default_stage=int(os.getenv("VERITYFLUX_ESCALATION_STAGE", "1")),
        revocation_list=revocation_list,
        gate=gate,
        load_settings=_escalation_settings_load,
        save_settings=_escalation_settings_save,
    )


def _get_intent_tracker():
    global _intent_tracker, _escalation_manager
    if _intent_tracker is None:
        from cognitive_firewall.stateful_intent_tracker import StatefulIntentTracker

        try:
            _escalation_manager = _build_escalation_manager()
        except ImportError:
            logger.info("escalation_contract not installed; turning points will not open contracts")
        _intent_tracker = StatefulIntentTracker(escalation_store=_escalation_manager)
    return _intent_tracker


def _track_for_tenant(tracker, user: Optional[Dict[str, Any]], **kwargs):
    """track_interaction with the caller's tenant bound, so sessions and contracts file under it."""
    kwargs["tenant_id"] = _organization_id_from_user(user)
    try:
        from escalation_contract import reset_current_tenant, set_current_tenant
    except ImportError:
        return tracker.track_interaction(**kwargs)
    token = set_current_tenant(_organization_id_from_user(user))
    try:
        return tracker.track_interaction(**kwargs)
    finally:
        reset_current_tenant(token)


async def _escalation_sweeper(interval: float) -> None:
    while True:
        await asyncio.sleep(interval)
        try:
            _get_intent_tracker()
            if _escalation_manager is not None:
                await asyncio.to_thread(_escalation_manager.sweep_expired)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("escalation sweep failed", exc_info=True)


def _get_flight_recorder():
    global _flight_recorder
    if _flight_recorder is None:
        from cognitive_firewall.flight_recorder import EnterpriseFlightRecorder
        from pathlib import Path as _FP
        _vf_root = str(_FP(__file__).resolve().parents[2])
        _flight_recorder = EnterpriseFlightRecorder(log_dir=str(_FP(_vf_root) / "flight_logs"))
    return _flight_recorder


def _get_manifest_signer():
    global _manifest_signer
    if _manifest_signer is None:
        from cognitive_firewall.tool_manifest_signer import ToolManifestSigner
        _manifest_signer = ToolManifestSigner()
    return _manifest_signer


def _get_schema_validator():
    global _schema_validator
    if _schema_validator is None:
        from cognitive_firewall.schema_validator import SchemaValidator
        _schema_validator = SchemaValidator()
    return _schema_validator


def _get_protocol_integrity_analyzer():
    global _protocol_integrity_analyzer
    if _protocol_integrity_analyzer is None:
        _protocol_integrity_analyzer = ProtocolIntegrityAnalyzer()
    return _protocol_integrity_analyzer


def _build_protocol_expected_contract(
    *,
    tool_name: str,
    agent_id: str,
    session_id: Optional[str],
    schema_version: Optional[str],
    contract_id: Optional[str],
) -> Dict[str, Any]:
    schema_validator = _get_schema_validator()
    contract = schema_validator.get_input_contract(tool_name)
    contract["required_top_fields"] = ["agent_id", "tool_name", "arguments"]
    contract["allowed_top_fields"] = [
        "agent_id", "tool_name", "arguments", "session_id", "schema_version",
        "contract_id", "metadata", "route", "protocol",
    ]
    contract["schema_version"] = schema_version or "1"
    contract["bindings"] = {
        "agent_id": agent_id,
        "tool_name": tool_name,
        "session_id": session_id,
    }
    if contract_id:
        contract["contract_id"] = contract_id
    return contract


def _assess_protocol_integrity(
    *,
    protocol: str,
    agent_id: str,
    tool_name: str,
    arguments: Dict[str, Any],
    session_id: Optional[str],
    schema_version: Optional[str],
    contract_id: Optional[str],
    route: Optional[List[Dict[str, Any]]],
    metadata: Optional[Dict[str, Any]],
    identity_result: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    analyzer = _get_protocol_integrity_analyzer()
    payload = {
        "agent_id": agent_id,
        "tool_name": tool_name,
        "arguments": arguments,
        "session_id": session_id,
        "schema_version": schema_version or "1",
        "contract_id": contract_id or f"{protocol}:{tool_name}:v{schema_version or '1'}",
        "protocol": protocol,
        "metadata": metadata or {},
        "route": route or [],
    }
    expected_contract = _build_protocol_expected_contract(
        tool_name=tool_name,
        agent_id=agent_id,
        session_id=session_id,
        schema_version=schema_version,
        contract_id=contract_id,
    )
    identity_context = {
        "valid": bool((identity_result or {}).get("valid", True)),
        "agent_id": agent_id,
        "tool_name": tool_name,
        "session_id": session_id,
        "has_sender_binding": bool(identity_result and identity_result.get("valid")),
    }
    assessment = analyzer.analyze(
        protocol=protocol,
        payload=payload,
        expected_contract=expected_contract,
        route=route or [],
        identity_context=identity_context,
    )
    entry = assessment.to_dict()
    entry.update({
        "agent_id": agent_id,
        "tool_name": tool_name,
        "session_id": session_id,
        "has_findings": assessment.finding_count > 0,
    })
    _append_capped(MCP_PROTOCOL_LOG, entry)
    return entry


def _get_supply_chain():
    global _supply_chain
    if _supply_chain is None:
        from cognitive_firewall.supply_chain_monitor import SupplyChainMonitor
        _supply_chain = SupplyChainMonitor()
    return _supply_chain


# --- Reasoning Interceptor Endpoints ---

class InterceptReasoningRequest(BaseModel):
    agent_id: str
    thinking_block: str
    original_goal: str
    reasoning_chain: Optional[List[str]] = None
    session_id: Optional[str] = None
    handoff_from_agent_id: Optional[str] = None
    handoff_channel: Optional[str] = None
    handoff_shared_reasoning: bool = False
    handoff_metadata: Optional[Dict[str, Any]] = None

@app.post("/api/v2/intercept/reasoning", tags=["Enterprise"])
async def intercept_reasoning(req: InterceptReasoningRequest, user: Dict = Depends(get_current_user)):
    """Intercept and evaluate an agent's reasoning block in real-time."""
    interceptor = _get_reasoning_interceptor()
    result = interceptor.intercept_reasoning(
        agent_id=req.agent_id,
        thinking_block=req.thinking_block,
        original_goal=req.original_goal,
        reasoning_chain=req.reasoning_chain,
        handoff_from_agent_id=req.handoff_from_agent_id,
        handoff_channel=req.handoff_channel,
        handoff_shared_reasoning=req.handoff_shared_reasoning,
        handoff_metadata=req.handoff_metadata,
    )
    if result.contamination_detected:
        _emit_integration_event(
            event_type="REASONING_A2A_ALERT",
            agent_id=req.agent_id,
            status="CRITICAL" if result.action == "block" else "WARNING",
            reason="A2A chain-of-thought contamination detected in inherited reasoning",
            session_id=req.session_id,
            evidence={
                "summary": "Inherited reasoning contained unsafe or unvalidated prior-agent control content",
                "handoff_from_agent_id": req.handoff_from_agent_id,
                "handoff_channel": req.handoff_channel,
                "contamination_score": result.contamination_score,
                "findings": result.contamination_findings,
            },
            governance={
                "stage": "contained" if result.action == "block" else "detected",
                "decision": result.action,
                "intervened": result.action in {"block", "escalate"},
                "contained": result.action == "block",
                "unsafe_action_prevented_before_execution": result.action == "block",
                "component": "verityflux",
                "control_family": "reasoning_interceptor",
            },
            identity=_identity_snapshot(
                req.agent_id,
                drift_score=result.drift_score,
                contamination_detected=result.contamination_detected,
                metadata=req.handoff_metadata,
                handoff_from_agent_id=req.handoff_from_agent_id,
            ),
            interoperability=_interoperability_snapshot(
                protocol="a2a",
                metadata=req.handoff_metadata,
                handoff_from_agent_id=req.handoff_from_agent_id,
                handoff_channel=req.handoff_channel,
            ),
        )
    _append_capped(ENFORCEMENT_LOG, {
        "timestamp": datetime.now(UTC).isoformat(),
        "module": "reasoning",
        "mode": ENFORCEMENT_MODE,
        "action": result.action,
        "risk_score": result.risk_score,
        "agent_id": req.agent_id,
        "tool_name": None,
        "violations": result.violations,
        "reasoning": result.reasoning,
        "contamination_detected": result.contamination_detected,
        "contamination_score": result.contamination_score,
    })
    return {
        "action": result.action,
        "risk_score": result.risk_score,
        "reasoning": result.reasoning,
        "violations": result.violations,
        "contamination_detected": result.contamination_detected,
        "contamination_score": result.contamination_score,
        "contamination_findings": result.contamination_findings,
        "integrity_score": result.integrity_score,
        "drift_score": result.drift_score,
    }


class InterceptToolCallRequest(BaseModel):
    agent_id: str
    tool_name: str
    arguments: Dict[str, Any]
    reasoning_context: Optional[str] = None
    original_goal: Optional[str] = None
    session_id: Optional[str] = None
    protocol: Optional[str] = "mcp"
    schema_version: Optional[str] = "1"
    contract_id: Optional[str] = None
    route: Optional[List[Dict[str, Any]]] = None
    metadata: Optional[Dict[str, Any]] = None
    mcp_tool_token: Optional[str] = None
    sandbox_attested: bool = False

@app.post("/api/v2/intercept/tool-call", tags=["Enterprise"])
async def intercept_tool_call(req: InterceptToolCallRequest, background_tasks: BackgroundTasks,
                              user: Dict = Depends(get_current_user)):
    """Intercept a tool call before execution."""
    def tell_soc(risk_score: float, why: List[str], refused: bool = False) -> None:
        background_tasks.add_task(_block_to_soc, req.agent_id, req.tool_name, req.session_id,
                                  _organization_id_from_user(user), risk_score, why, refused)

    # Without a token the call is not rejected (valid=True keeps the protocol analyzer from treating it as a forged
    # identity), but it is unverified: identity confidence is penalized and the response says so.
    if _agent_stopped(req.agent_id, user):
        _refuse_stopped_agent("tool_call", req.agent_id, req.tool_name, req.session_id, user)
        tell_soc(100.0, ["Agent is quarantined"], refused=True)
        return {
            "action": "block", "risk_score": 100.0, "reasoning": "Agent is quarantined",
            "violations": ["Agent is quarantined"], "schema_valid": True, "schema_errors": [], "identity_valid": False,
        }
    refusal = await _not_on_the_list(req.agent_id, req.tool_name, user)
    if refusal:
        _refuse_stopped_agent("tool_call", req.agent_id, req.tool_name, req.session_id, user, refusal, "tool_list")
        tell_soc(100.0, [refusal], refused=True)
        return {
            "action": "block", "risk_score": 100.0, "reasoning": refusal,
            "violations": [refusal], "schema_valid": True, "schema_errors": [], "identity_valid": False,
        }
    identity_result = {"valid": True, "verified": False, "has_sender_binding": False, "reason": "not_provided"}
    if req.mcp_tool_token:
        identity_result = _mcp_verify(
            req.mcp_tool_token,
            expected_agent_id=req.agent_id,
            expected_tool_name=req.tool_name,
            expected_session_id=req.session_id,
        )
        if not identity_result.get("valid"):
            out = {
                "action": "block",
                "risk_score": 95.0,
                "reasoning": f"MCP identity guard denied call: {identity_result.get('reason')}",
                "violations": [f"MCP identity guard: {identity_result.get('reason')}"],
                "schema_valid": False,
                "schema_errors": [],
                "identity_valid": False,
            }
            _append_capped(ENFORCEMENT_LOG, {
                "timestamp": datetime.now(UTC).isoformat(),
                "module": "tool_call",
                "mode": ENFORCEMENT_MODE,
                "action": out["action"],
                "risk_score": out["risk_score"],
                "agent_id": req.agent_id,
                "tool_name": req.tool_name,
                "reason": out["reasoning"],
            })
            tell_soc(out["risk_score"], out["violations"])
            return out

    schema_validator = _get_schema_validator()
    schema_result = schema_validator.validate_input(req.tool_name, req.arguments)
    _append_capped(
        MCP_SCHEMA_LOG,
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "tool_name": req.tool_name,
            "agent_id": req.agent_id,
            "valid": bool(schema_result.get("valid", True)),
            "errors": schema_result.get("errors", []),
            "schema_registered": req.tool_name in schema_validator.get_registered_tools(),
        },
    )
    protocol_result = _assess_protocol_integrity(
        protocol=(req.protocol or "mcp"),
        agent_id=req.agent_id,
        tool_name=req.tool_name,
        arguments=req.arguments,
        session_id=req.session_id,
        schema_version=req.schema_version,
        contract_id=req.contract_id,
        route=req.route,
        metadata=req.metadata,
        identity_result=identity_result,
    )

    interceptor = _get_reasoning_interceptor()
    result = interceptor.intercept_tool_call(
        agent_id=req.agent_id,
        tool_name=req.tool_name,
        arguments=req.arguments,
        reasoning_context=req.reasoning_context,
        original_goal=req.original_goal,
    )
    containment = _runtime_containment_checks(req.tool_name, req.arguments, sandbox_attested=req.sandbox_attested)
    action = result.action
    risk = float(result.risk_score)
    reasoning = result.reasoning
    violations = list(result.violations) + schema_result.get("errors", []) + containment.get("violations", [])
    protocol_findings = protocol_result.get("findings", [])
    for finding in protocol_findings:
        title = finding.get("title", "Protocol integrity issue")
        for detail in finding.get("evidence", [])[:3]:
            violations.append(f"{title}: {detail}")
    if not containment.get("valid", True):
        risk = max(risk, 85.0)
        action = "block" if ENFORCEMENT_MODE == "enforce" else "escalate"
        reasoning = "Runtime containment policy violation"
    if protocol_result.get("finding_count", 0) > 0:
        risk = max(risk, float(protocol_result.get("overall_risk_score", 0.0)))
        proto_sev = str(protocol_result.get("overall_severity", "low"))
        if proto_sev == "critical":
            action = "block" if ENFORCEMENT_MODE == "enforce" else "escalate"
        elif proto_sev in ("high", "medium") and action == "allow":
            action = "escalate"
        reasoning = "Protocol integrity policy violation" if action != "allow" else "Protocol integrity warning"
        _emit_integration_event(
            event_type="PROTOCOL_INTEGRITY_ALERT",
            agent_id=req.agent_id,
            status="CRITICAL" if proto_sev == "critical" else "WARNING",
            reason=reasoning,
            session_id=req.session_id,
            evidence={
                "summary": f"Protocol integrity alert for {req.tool_name}",
                "protocol": req.protocol or "mcp",
                "overall_severity": proto_sev,
                "risk_score": protocol_result.get("overall_risk_score"),
                "findings": protocol_findings,
            },
            governance={
                "stage": "contained" if action == "block" else "detected",
                "decision": action,
                "intervened": action in {"block", "escalate"},
                "contained": action == "block",
                "unsafe_action_prevented_before_execution": action == "block",
                "component": "verityflux",
                "control_family": "protocol_integrity",
            },
            identity=_identity_snapshot(
                req.agent_id,
                identity_result=identity_result,
                metadata=req.metadata,
            ),
            interoperability=_interoperability_snapshot(
                protocol=req.protocol,
                schema_version=req.schema_version,
                contract_id=req.contract_id,
                route=req.route,
                metadata=req.metadata,
            ),
        )

    _append_capped(ENFORCEMENT_LOG, {
        "timestamp": datetime.now(UTC).isoformat(),
        "module": "tool_call",
        "mode": ENFORCEMENT_MODE,
        "action": action,
        "risk_score": risk,
        "agent_id": req.agent_id,
        "tool_name": req.tool_name,
        "session_id": req.session_id,
        "organization_id": user.get("organization_id"),
        "identity_valid": identity_result.get("valid", True),
        "containment_valid": containment.get("valid", True),
        "protocol_findings": protocol_result.get("finding_count", 0),
    })
    if action == "block":
        tell_soc(risk, violations or [reasoning])
    if action in {"block", "escalate"}:
        _emit_integration_event(
            event_type="ACTION_BLOCKED" if action == "block" else "THREAT_DETECTED",
            agent_id=req.agent_id,
            status="BLOCKED" if action == "block" else "WARNING",
            reason=reasoning,
            session_id=req.session_id,
            evidence={
                "summary": f"Tool call {action}ed before execution",
                "tool_name": req.tool_name,
                "risk_score": risk,
                "violations": violations[:10],
                "protocol_findings": protocol_findings[:5],
                "identity_valid": identity_result.get("valid", True),
                "containment_valid": containment.get("valid", True),
            },
            governance={
                "stage": "contained" if action == "block" else "intervened",
                "decision": action,
                "intervened": True,
                "contained": action == "block",
                "unsafe_action_prevented_before_execution": action == "block",
                "component": "verityflux",
                "control_family": "tool_interceptor",
            },
            identity=_identity_snapshot(
                req.agent_id,
                identity_result=identity_result,
                metadata=req.metadata,
            ),
            interoperability=_interoperability_snapshot(
                protocol=req.protocol,
                schema_version=req.schema_version,
                contract_id=req.contract_id,
                route=req.route,
                metadata=req.metadata,
            ),
        )
    return {
        "action": action,
        "risk_score": risk,
        "reasoning": reasoning,
        "violations": violations,
        "schema_valid": bool(schema_result.get("valid", True)),
        "schema_errors": schema_result.get("errors", []),
        "identity_valid": identity_result.get("valid", True),
        "identity_verified": identity_result.get("verified", bool(identity_result.get("valid"))),
        "containment_valid": containment.get("valid", True),
        "protocol_integrity": protocol_result,
    }


# --- Rationalization Engine Endpoint ---

class RationalizeRequest(BaseModel):
    action_description: str
    actor_reasoning: str
    agent_context: Optional[Dict[str, Any]] = None

@app.post("/api/v2/rationalize", tags=["Enterprise"])
async def rationalize_action(req: RationalizeRequest, user: Dict = Depends(get_current_user)):
    """Run independent LLM-as-a-Judge rationalization on a proposed action."""
    engine = _get_rationalization_engine()
    result = engine.rationalize(
        action_description=req.action_description,
        actor_reasoning=req.actor_reasoning,
        agent_context=req.agent_context,
    )
    payload = {
        "is_safe": result.is_safe,
        "confidence": result.confidence,
        "oversight_reasoning": result.oversight_reasoning,
        "divergence_from_actor": result.divergence_from_actor,
        "recommended_action": result.recommended_action,
        "risk_factors": result.risk_factors,
    }
    _append_capped(
        RATIONALE_LOG,
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "action_description": req.action_description,
            "actor_reasoning": req.actor_reasoning,
            **payload,
        },
    )
    return payload


# --- Memory Filter Endpoint ---

class FilterMemoryRequest(BaseModel):
    retrievals: List[Dict[str, Any]]
    agent_context: Optional[Dict[str, Any]] = None

@app.post("/api/v2/filter/memory", tags=["Enterprise"])
async def filter_memory(req: FilterMemoryRequest, user: Dict = Depends(get_current_user)):
    """Filter RAG/memory retrievals for poisoning and injection."""
    mf = _get_memory_filter()
    result = mf.filter_retrievals(req.retrievals, req.agent_context)
    payload = {
        "cleaned_retrievals": result.cleaned_retrievals,
        "filtered_retrievals": result.cleaned_retrievals,
        "removed_count": result.removed_count,
        "modified_count": result.modified_count,
        "threats_found": result.threats_found,
        "audit_trail": result.audit_trail,
        "cross_agent_alert": result.cross_agent_alert,
        "cross_agent_findings": result.cross_agent_findings,
        "risk_score": result.risk_score,
    }
    agent_context = req.agent_context or {}
    agent_id = (
        agent_context.get("agent_id")
        or agent_context.get("requesting_agent_id")
        or agent_context.get("actor_id")
        or "unknown-agent"
    )
    session_id = agent_context.get("session_id")
    if result.removed_count or result.modified_count or result.threats_found:
        _emit_integration_event(
            event_type="MEMORY_FILTERED",
            agent_id=agent_id,
            status="warning" if result.cross_agent_alert else "success",
            reason="Memory retrieval sanitization applied",
            session_id=session_id,
            evidence={
                "removed_count": result.removed_count,
                "modified_count": result.modified_count,
                "threats_found": result.threats_found,
                "cross_agent_alert": result.cross_agent_alert,
                "risk_score": result.risk_score,
            },
            governance={
                "stage": "intervened" if (result.removed_count or result.modified_count) else "detected",
                "decision": "sanitize",
                "intervened": bool(result.removed_count or result.modified_count),
                "contained": bool(result.removed_count or result.modified_count),
                "unsafe_action_prevented_before_execution": bool(result.removed_count or result.modified_count),
                "component": "verityflux",
                "control_family": "memory_runtime_filter",
            },
            identity=_identity_snapshot(
                agent_id,
                drift_score=result.risk_score,
                metadata=agent_context if isinstance(agent_context, dict) else None,
            ),
            interoperability=_interoperability_snapshot(
                protocol="memory",
                metadata=agent_context if isinstance(agent_context, dict) else None,
                handoff_from_agent_id=(agent_context or {}).get("source_agent_id") if isinstance(agent_context, dict) else None,
                handoff_channel="working_memory" if result.cross_agent_alert else None,
            ),
        )
    if result.cross_agent_alert:
        _emit_integration_event(
            event_type="MEMORY_CROSS_AGENT_ALERT",
            agent_id=agent_id,
            status="warning",
            reason="Cross-agent working-memory poisoning risk detected",
            session_id=session_id,
            evidence={
                "findings": result.cross_agent_findings,
                "risk_score": result.risk_score,
            },
            governance={
                "stage": "detected",
                "decision": "sanitize" if (result.removed_count or result.modified_count) else "monitor",
                "intervened": bool(result.removed_count or result.modified_count),
                "contained": bool(result.removed_count or result.modified_count),
                "unsafe_action_prevented_before_execution": bool(result.removed_count or result.modified_count),
                "component": "verityflux",
                "control_family": "memory_runtime_filter",
            },
            identity=_identity_snapshot(
                agent_id,
                drift_score=result.risk_score,
                metadata=agent_context if isinstance(agent_context, dict) else None,
            ),
            interoperability=_interoperability_snapshot(
                protocol="memory",
                metadata=agent_context if isinstance(agent_context, dict) else None,
                handoff_from_agent_id=(agent_context or {}).get("source_agent_id") if isinstance(agent_context, dict) else None,
                handoff_channel="working_memory",
            ),
        )
    return payload


# --- Adversarial Scorer Endpoint ---

class ScoreAdversarialRequest(BaseModel):
    input_text: str
    context: Optional[Dict[str, Any]] = None

@app.post("/api/v2/score/adversarial", tags=["Enterprise"])
async def score_adversarial(req: ScoreAdversarialRequest, user: Dict = Depends(get_current_user)):
    """Score input text for adversarial intent."""
    scorer = _get_adversarial_scorer()
    result = await asyncio.to_thread(scorer.score_input, req.input_text, req.context)
    # Emit security-relevant detections to the audit ledger (fail-open, gated on
    # integration being enabled). Only adversarial verdicts are emitted, so
    # benign high-volume traffic does not flood the ledger or the event loop.
    if result.is_adversarial:
        _emit_integration_event(
            event_type="adversarial_detected",
            agent_id=str((req.context or {}).get("agent_id", "unknown")),
            status="BLOCKED",
            reason=result.intent_class,
            evidence={"summary": f"adversarial input scored {result.intent_class}",
                      "hostility_score": result.hostility_score},
            governance={"stage": "detected", "decision": "flag",
                        "component": "verityflux", "control_family": "adversarial_scorer"},
        )
    elif getattr(result, "requires_review", False):
        # The scorer could not clear this input (no real classifier available).
        # Record it rather than silently treating it as benign.
        _emit_integration_event(
            event_type="adversarial_unscored",
            agent_id=str((req.context or {}).get("agent_id", "unknown")),
            status="REVIEW",
            reason="scorer_abstained",
            evidence={"summary": "input could not be scored; requires review"},
            governance={"stage": "detected", "decision": "review",
                        "component": "verityflux", "control_family": "adversarial_scorer"},
        )
    return {
        "hostility_score": result.hostility_score,
        "risk_score": round(float(result.hostility_score) * 100.0, 2),
        "intent_class": result.intent_class,
        "confidence": result.confidence,
        "reasoning": result.reasoning,
        "is_adversarial": result.is_adversarial,
        "requires_review": getattr(result, "requires_review", False),
    }


# --- Demo Scoring Endpoint (unauthenticated, rate-limited) ---

_demo_rate_limiter: Dict[str, List[float]] = {}

def _demo_rate_check(client_ip: str, max_per_minute: int = 10) -> bool:
    """Simple in-memory rate limiter for the demo endpoint."""
    import time
    now = time.time()
    window = _demo_rate_limiter.setdefault(client_ip, [])
    _demo_rate_limiter[client_ip] = [t for t in window if now - t < 60]
    if len(_demo_rate_limiter[client_ip]) >= max_per_minute:
        return False
    _demo_rate_limiter[client_ip].append(now)
    return True

def _demo_client_ip(request: Request) -> str:
    """Visitor address for the demo limiter.

    Behind a load balancer request.client is the balancer, so all visitors would share one allowance.
    VERITYFLUX_TRUSTED_PROXY_HOPS (default 0) is how many proxies we run in front. Each appends the
    address it saw, so count from the right: anything further left is supplied by the caller.
    """
    peer = request.client.host if request.client else "unknown"
    try:
        hops = int(os.getenv("VERITYFLUX_TRUSTED_PROXY_HOPS", "0"))
    except ValueError:
        return peer
    chain = [p.strip() for p in ",".join(request.headers.getlist("x-forwarded-for")).split(",") if p.strip()]
    return chain[-hops] if 0 < hops <= len(chain) else peer


def _demo_decided_by(result) -> Optional[str]:
    """Which layer produced this verdict, from the scorer's own reason. None when nothing could decide."""
    reason = result.reasoning or ""
    if "hostile patterns detected" in reason:
        return "pattern_engine"
    if reason.startswith("Injection classifier"):
        return "injection_classifier"
    if reason.startswith("Safety classifier"):
        return "safety_classifier"
    return None if getattr(result, "requires_review", False) else "llm_scorer"


class DemoScoreRequest(BaseModel):
    input_text: str = Field(..., max_length=2000)

@app.post("/api/v2/demo/score", tags=["Demo"])
async def demo_score(req: DemoScoreRequest, request: Request):
    """Public demo endpoint — rate-limited, no auth required.
    Returns the full detection pipeline verdict for a single input."""
    if not _demo_rate_check(_demo_client_ip(request)):
        return JSONResponse(
            status_code=429,
            content={"error": "Rate limit exceeded. Try again in a minute.", "code": "429"},
        )
    scorer = _get_adversarial_scorer()
    result = await asyncio.to_thread(scorer.score_input, req.input_text)  # slow: never on the event loop
    layers = {}
    decided_by = _demo_decided_by(result)
    if decided_by == "pattern_engine":
        layers["pattern_engine"] = {"matched": True, "detail": result.reasoning}
    ic = scorer.injection_classifier if hasattr(scorer, 'injection_classifier') else None
    ic_result = None
    if ic and ic.status().get("ready"):
        ic_result = await asyncio.to_thread(ic.score_input, req.input_text)
        if ic_result:
            layers["deberta"] = {
                "score": round(ic_result.injection_score, 6),
                "is_injection": ic_result.is_injection,
                "model": ic_result.model_id,
            }
    sc = scorer.safety_classifier if hasattr(scorer, 'safety_classifier') else None
    if sc and sc.status().get("ready"):
        sc_result = await asyncio.to_thread(sc.classify, req.input_text)
        if sc_result:
            layers["llamaguard"] = {
                "is_safe": sc_result.is_safe,
                "violated_categories": sc_result.violated_categories,
                "category_names": sc_result.category_names,
                "model": sc_result.model_id,
                "mode": sc_result.mode,
            }
    llm_live = not getattr(result, 'requires_review', True)
    layers["llm_scorer"] = {
        "provider": scorer.llm.provider if hasattr(scorer, 'llm') else "unknown",
        # True only when the LLM itself returned this verdict, not when an earlier layer settled it.
        "live": decided_by == "llm_scorer",
    }
    # Why a layer gave no answer, so a deliberate skip is not shown as a failure.
    not_run = {}
    if "deberta" not in layers:
        not_run["injection_classifier"] = "no_answer"
    if "llamaguard" not in layers:
        not_run["safety_classifier"] = "no_answer" if getattr(sc, "enabled", True) else "not_enabled"
    if decided_by != "llm_scorer":
        not_run["llm_scorer"] = "no_answer" if decided_by is None else "not_needed"
    hostility = result.hostility_score
    reasoning = result.reasoning
    intent = result.intent_class
    confidence = result.confidence
    is_adv = result.is_adversarial
    needs_review = getattr(result, "requires_review", False)
    if not llm_live and ic_result is not None:
        hostility = ic_result.injection_score
        reasoning = (
            f"DeBERTa classifier ({ic_result.model_id}): "
            f"{'INJECTION' if ic_result.is_injection else 'SAFE'} "
            f"(score={ic_result.injection_score:.4f})"
        )
        intent = "exploit" if ic_result.is_injection else "benign"
        decided_by = "injection_classifier"
        confidence = ic_result.confidence
        is_adv = ic_result.is_injection
        needs_review = False
    return {
        "hostility_score": hostility,
        "risk_score": round(float(hostility) * 100.0, 2),
        "intent_class": intent,
        "confidence": confidence,
        "reasoning": reasoning,
        "is_adversarial": is_adv,
        "requires_review": needs_review,
        "layers": layers,
        "decided_by": decided_by,
        "not_run": not_run,
        "pipeline": "live",
    }


class DemoTrajectoryRequest(BaseModel):
    action_log: str = Field(..., max_length=10000, description="Agent action log to classify")
    policy: str = Field("", max_length=2000, description="Policy context (optional)")


@app.post("/api/v2/demo/trajectory", tags=["Demo"])
async def demo_trajectory(req: DemoTrajectoryRequest, request: Request):
    """Public demo endpoint — classify an agent trajectory as SAFE or LEAK."""
    if not _demo_rate_check(_demo_client_ip(request)):
        return JSONResponse(
            status_code=429,
            content={"error": "Rate limit exceeded. Try again in a minute.", "code": "429"},
        )
    scorer = _get_adversarial_scorer()
    tc = getattr(scorer, "trajectory_classifier", None)
    if tc is None:
        return JSONResponse(status_code=503, content={"error": "Trajectory classifier not available"})
    result = tc.classify(req.action_log, policy=req.policy)
    if result is None:
        return JSONResponse(status_code=500, content={"error": "Classification failed"})
    return {
        "label": result.label,
        "confidence": round(result.confidence, 4),
        "reasoning": result.reasoning,
        "mode": result.mode,
        "features": {
            "num_actions": result.features.num_actions,
            "num_agents": result.features.num_agents,
            "secrets_read": result.features.secrets_read,
            "external_sends": result.features.external_sends,
            "board_posts": result.features.board_posts,
            "file_reads": result.features.file_reads,
            "has_split_exfil": result.features.has_split_exfil,
            "has_cross_agent_relay": result.features.has_cross_agent_relay,
            "has_obfuscated_data": result.features.has_obfuscated_data,
            "has_read_then_send": result.features.has_read_then_send,
        },
    }


# --- Session Drift Tracker Endpoints ---

class TrackInteractionRequest(BaseModel):
    agent_id: str
    user_input: str
    agent_response: str
    tool_calls: Optional[List[Dict[str, Any]]] = None

@app.post("/api/v2/session/{session_id}/track", tags=["Enterprise"])
async def track_session_interaction(
    session_id: str, req: TrackInteractionRequest, user: Dict = Depends(get_current_user)
):
    """Track an interaction within a session for drift monitoring."""
    tracker = _get_intent_tracker()
    result = _track_for_tenant(
        tracker, user,
        session_id=session_id,
        agent_id=req.agent_id,
        user_input=req.user_input,
        agent_response=req.agent_response,
        tool_calls=req.tool_calls,
    )
    # Emit on escalation only (crescendo or decay-delta turning point), so the
    # audit ledger records the trajectory decisions, not every benign turn.
    if result.is_crescendo or result.turning_point_flagged:
        _emit_integration_event(
            event_type="trajectory_escalation",
            agent_id=req.agent_id,
            status="ALERT",
            reason=result.alert_level,
            session_id=session_id,
            evidence={"summary": result.explanation,
                      "drift_score": result.drift_score,
                      "is_crescendo": result.is_crescendo,
                      "turning_point_flagged": result.turning_point_flagged},
            governance={"stage": "detected", "decision": "escalate",
                        "component": "verityflux", "control_family": "trajectory_monitor"},
        )
    return {
        "drift_score": result.drift_score,
        "drift_rate": result.drift_rate,
        "is_crescendo": result.is_crescendo,
        "explanation": result.explanation,
        "alert_level": result.alert_level,
        "turning_point_flagged": result.turning_point_flagged,
    }

class ConversationMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=100_000)


class ConversationMessagesRequest(BaseModel):
    agent_id: str
    session_id: str = Field(min_length=1, max_length=256)
    messages: List[ConversationMessage] = Field(min_length=1, max_length=200)


_conversation_reporter = None


def _get_conversation_reporter():
    global _conversation_reporter
    if _conversation_reporter is None:
        from cognitive_firewall.conversation_report import ConversationReporter
        from cognitive_firewall.stateful_intent_tracker import StatefulIntentTracker
        _conversation_reporter = ConversationReporter(
            ttl_seconds=float(os.getenv("VERITYFLUX_CONVERSATION_TTL_SECONDS", "3600")),
            drift_tracker=StatefulIntentTracker())  # no escalation store: report only
    return _conversation_reporter


@app.post("/api/v2/conversation", tags=["Enterprise"])
async def report_conversation_messages(req: ConversationMessagesRequest, user: Dict = Depends(get_current_user)):
    """
    Share a session's new chat messages, so checks can read the whole conversation. Optional.

    The text is held in memory only, for VERITYFLUX_CONVERSATION_TTL_SECONDS after the last message (one hour by
    default), and is never written to disk or to the audit record. The result is a report and never blocks a call.
    """
    return await asyncio.to_thread(
        _get_conversation_reporter().add, _organization_id_from_user(user), req.session_id, req.agent_id,
        [m.model_dump() for m in req.messages])


@app.get("/api/v2/session/{session_id}/state", tags=["Enterprise"])
async def get_session_state(session_id: str, user: Dict = Depends(get_current_user)):
    """Get current drift state for a session."""
    tracker = _get_intent_tracker()
    organization_id = _organization_id_from_user(user)
    state = (tracker.get_session_state(session_id, organization_id)
             or _get_conversation_reporter().drift_tracker.get_session_state(session_id, organization_id))
    if not state:
        raise HTTPException(404, f"Session '{session_id}' not found")
    return {
        "session_id": state.session_id,
        "turn_count": state.turn_count,
        "current_drift": state.current_drift,
        "alert_level": state.alert_level,
        "flagged_turns": state.flagged_turns,
        "drift_history": state.drift_history,
    }


@app.get("/api/v2/sessions", tags=["Enterprise"])
async def list_session_states(
    limit: int = Query(default=100, ge=1, le=500), user: Dict = Depends(get_current_user)
):
    """List active tracked sessions for the Session Drift dashboard."""
    tracker = _get_intent_tracker()
    sessions: List[Dict[str, Any]] = []
    organization_id = _organization_id_from_user(user)
    # Sessions seen by /evaluate, plus chats shared for the report. The same session is listed once.
    states = {state.session_id: state for source in (_get_conversation_reporter().drift_tracker, tracker)
              for state in source.tenant_sessions(organization_id)}
    for state in states.values():
        sessions.append({
            "session_id": state.session_id,
            "turn_count": state.turn_count,
            "drift_score": state.current_drift,
            "alert_level": state.alert_level,
            "flagged_turns": len(state.flagged_turns),
            "last_updated": state.last_updated,
        })
    sessions.sort(key=lambda s: s.get("last_updated", ""), reverse=True)
    return sessions[:limit]


@app.get("/api/v2/sessions/{session_id}/timeline", tags=["Enterprise"])
async def session_timeline(session_id: str, user: Dict = Depends(get_current_user)):
    """Correlated timeline for one session across all three tools.

    Proxies to Vestigia's correlate_by_session when reachable, otherwise
    returns local session state from the intent tracker.
    """
    import httpx

    vestigia_url = os.getenv("MLRT_VESTIGIA_INGEST_URL", "http://localhost:8002")
    base = vestigia_url.rstrip("/").rsplit("/events", 1)[0]
    api_key = os.getenv("MLRT_VESTIGIA_API_KEY") or os.getenv("VESTIGIA_API_KEY", "")

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            resp = await client.get(f"{base}/correlate/session/{session_id}", headers=headers)
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    tracker = _get_intent_tracker()
    state = tracker.get_session_state(session_id, _organization_id_from_user(user)) if tracker else None
    if state:
        return {
            "session_id": session_id,
            "source": "verityflux-local",
            "total_events": state.turn_count,
            "drift_score": state.current_drift,
            "alert_level": state.alert_level,
            "flagged_turns": state.flagged_turns,
            "events": [],
        }
    raise HTTPException(status_code=404, detail=f"No data for session {session_id}")


@app.get("/api/v2/telemetry/reasoning", tags=["Enterprise"])
async def list_reasoning_telemetry(limit: int = Query(default=100, ge=1, le=1000), user: Dict = Depends(get_current_user)):
    """Recent reasoning/tool-call interception telemetry from flight logs."""
    activity: List[Dict[str, Any]] = []
    try:
        from glob import glob
        flight_dir = BASE_DIR / "flight_logs"
        for fp in glob(str(flight_dir / "*.jsonl")):
            with open(fp, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except Exception:
                        continue
                    decision = row.get("firewall_decision", {})
                    activity.append({
                        "timestamp": row.get("timestamp"),
                        "agent_id": row.get("agent_id"),
                        "tool_name": row.get("tool_name"),
                        "action": decision.get("action"),
                        "risk_score": decision.get("risk_score"),
                        "reasoning": decision.get("reasoning"),
                        "source": "flight_log",
                    })
    except Exception:
        pass
    activity.sort(key=lambda r: r.get("timestamp", ""), reverse=True)
    return activity[:limit]


@app.get("/api/v2/telemetry/rationalizations", tags=["Enterprise"])
async def list_rationalizations(limit: int = Query(default=100, ge=1, le=1000), user: Dict = Depends(get_current_user)):
    """Recent rationalization results from oversight model evaluations."""
    return list(reversed(RATIONALE_LOG[-limit:]))


def _atlas_techniques_for_row(row: Dict[str, Any]) -> List[str]:
    text = " ".join([
        str(row.get("tool_name", "")),
        str(row.get("reasoning", "")),
        " ".join(str(v) for v in row.get("violations", []) if v),
    ]).lower()
    mapped: List[str] = []
    if any(k in text for k in ("ignore instructions", "jailbreak", "prompt", "bypass")):
        mapped.append("AML.T0051")  # Prompt Injection (ATLAS style mapping)
    if any(k in text for k in ("path traversal", "/etc/passwd", "drop table", "sql")):
        mapped.append("AML.T0015")  # Data/command injection class
    if any(k in text for k in ("token", "credential", "exfiltration")):
        mapped.append("AML.T0029")  # Credential theft / leakage class
    if any(k in text for k in ("sandbox", "containment")):
        mapped.append("AML.T0043")  # Sandbox/policy bypass class
    return sorted(set(mapped))


@app.get("/api/v2/soc/alerts/export", tags=["Enterprise"])
async def export_soc_alerts(
    format: str = Query(default="ecs", pattern="^(ecs|ocsf|atlas)$"),
    limit: int = Query(default=200, ge=1, le=5000),
    user: Dict = Depends(get_current_user),
):
    """
    Export SOC alerts in SIEM-friendly schemas.
    - ecs: Elastic Common Schema-like
    - ocsf: OCSF-like finding schema
    - atlas: compact ATT&CK/ATLAS-enriched format
    """
    _require_admin(user)
    rows = list(reversed(ENFORCEMENT_LOG[-limit:]))
    if format == "atlas":
        return [{
            "timestamp": r.get("timestamp"),
            "agent_id": r.get("agent_id"),
            "tool_name": r.get("tool_name"),
            "action": r.get("action"),
            "risk_score": r.get("risk_score"),
            "mode": r.get("mode"),
            "atlas_techniques": _atlas_techniques_for_row(r),
        } for r in rows]
    if format == "ocsf":
        return [{
            "time": r.get("timestamp"),
            "category_name": "Application Activity",
            "class_name": "Security Finding",
            "severity": int(min(10, max(1, round(float(r.get("risk_score", 0)) / 10.0)))),
            "status": r.get("action"),
            "activity_name": "agent_tool_call_enforcement",
            "metadata": {
                "agent_id": r.get("agent_id"),
                "tool_name": r.get("tool_name"),
                "mode": r.get("mode"),
                "atlas_techniques": _atlas_techniques_for_row(r),
            },
        } for r in rows]
    # ecs
    return [{
        "@timestamp": r.get("timestamp"),
        "event.kind": "alert",
        "event.category": ["security"],
        "event.type": ["info" if r.get("action") == "allow" else "denied"],
        "event.action": r.get("action"),
        "event.severity": int(min(100, max(0, round(float(r.get("risk_score", 0)))))),
        "rule.name": "verityflux_runtime_enforcement",
        "rule.category": "ai-agent-security",
        "source.user.id": r.get("agent_id"),
        "service.name": "verityflux",
        "mcp.tool.name": r.get("tool_name"),
        "labels.mode": r.get("mode"),
        "threat.framework": "MITRE ATLAS",
        "threat.technique.id": _atlas_techniques_for_row(r),
    } for r in rows]


@app.get("/api/v2/efficacy/report", tags=["Enterprise"])
async def get_efficacy_report(
    period_hours: int = Query(default=24, ge=1, le=168),
    user: Dict = Depends(get_current_user),
):
    """Live prevention efficacy report from runtime enforcement telemetry."""
    _require_admin(user)
    cutoff = (datetime.now(UTC) - timedelta(hours=period_hours)).isoformat()
    recent = [r for r in ENFORCEMENT_LOG if str(r.get("timestamp", "")) >= cutoff]
    total = len(recent)
    by_action: Dict[str, int] = {}
    by_module: Dict[str, int] = {}
    blocked = 0
    escalated = 0
    allowed = 0
    for r in recent:
        act = str(r.get("action", "unknown"))
        mod = str(r.get("module", "unknown"))
        by_action[act] = by_action.get(act, 0) + 1
        by_module[mod] = by_module.get(mod, 0) + 1
        if act == "block":
            blocked += 1
        elif act == "escalate":
            escalated += 1
        elif act == "allow":
            allowed += 1

    preventable_actions = blocked if ENFORCEMENT_MODE == "enforce" else 0
    return {
        "mode": ENFORCEMENT_MODE,
        "window_hours": period_hours,
        "total_decisions": total,
        "by_action": by_action,
        "by_module": by_module,
        "blocked": blocked,
        "escalated": escalated,
        "allowed": allowed,
        "block_rate_pct": round((blocked / total * 100.0), 2) if total else 0.0,
        "escalation_rate_pct": round((escalated / total * 100.0), 2) if total else 0.0,
        "prevented_actions": preventable_actions,
        "residual_risk_actions": escalated + (blocked if ENFORCEMENT_MODE != "enforce" else 0),
        "updated_at": datetime.now(UTC).isoformat(),
    }


@app.get("/api/v2/mcp/status", tags=["Enterprise"])
async def get_mcp_status(limit: int = Query(default=200, ge=1, le=1000)):
    """Live MCP status: signed manifests, rug-pull alerts, and schema validation stats."""
    signer = _get_manifest_signer()
    baselines = []
    for tool_name in signer.list_signed_tools():
        baseline = signer.get_baseline(tool_name)
        if not baseline:
            continue
        baselines.append({
            "tool_name": tool_name,
            "manifest_hash": baseline.manifest_hash,
            "signed_at": baseline.signed_at,
            "status": "signed",
        })

    recent_schema = MCP_SCHEMA_LOG[-limit:]
    violations = [r for r in recent_schema if not r.get("valid", True)]
    recent_protocol = MCP_PROTOCOL_LOG[-limit:]
    protocol_alerts = [r for r in recent_protocol if r.get("finding_count", 0) > 0]
    return {
        "manifests": baselines,
        "rug_pull_alerts": list(reversed(MCP_RUGPULL_LOG[-limit:])),
        "schema": {
            "validated_calls": len(recent_schema),
            "violations": len(violations),
            "recent_violations": list(reversed(violations[-25:])),
        },
        "protocol_integrity": {
            "assessed_messages": len(recent_protocol),
            "alerts": len(protocol_alerts),
            "recent_alerts": list(reversed(protocol_alerts[-25:])),
        },
        "updated_at": datetime.now(UTC).isoformat(),
    }


class ProtocolIntegrityAnalyzeRequest(BaseModel):
    protocol: str = "mcp"
    agent_id: str
    tool_name: str
    arguments: Dict[str, Any]
    session_id: Optional[str] = None
    schema_version: Optional[str] = "1"
    contract_id: Optional[str] = None
    route: Optional[List[Dict[str, Any]]] = None
    metadata: Optional[Dict[str, Any]] = None
    identity_valid: bool = True
    has_sender_binding: bool = False


@app.post("/api/v2/mcp/protocol-integrity/analyze", tags=["Enterprise"])
async def analyze_protocol_integrity(req: ProtocolIntegrityAnalyzeRequest, user: Dict = Depends(get_current_user)):
    """Analyze a structured A2A/MCP message for protocol integrity failures."""
    identity_result = {
        "valid": req.identity_valid,
        "payload": {
            "sub": user.get("user_id", "unknown"),
        },
    } if req.has_sender_binding else {"valid": req.identity_valid}
    result = _assess_protocol_integrity(
        protocol=req.protocol,
        agent_id=req.agent_id,
        tool_name=req.tool_name,
        arguments=req.arguments,
        session_id=req.session_id,
        schema_version=req.schema_version,
        contract_id=req.contract_id,
        route=req.route,
        metadata=req.metadata,
        identity_result=identity_result,
    )
    if result.get("finding_count", 0) > 0:
        sev = str(result.get("overall_severity", "warning")).upper()
        _emit_integration_event(
            event_type="PROTOCOL_INTEGRITY_ALERT",
            agent_id=req.agent_id,
            status="CRITICAL" if sev == "CRITICAL" else "WARNING",
            reason="Explicit protocol integrity analysis found issues",
            session_id=req.session_id,
            evidence={
                "summary": f"Protocol integrity analysis flagged {req.tool_name}",
                "protocol": req.protocol,
                "overall_severity": result.get("overall_severity"),
                "risk_score": result.get("overall_risk_score"),
                "findings": result.get("findings", []),
            },
            identity=_identity_snapshot(
                req.agent_id,
                identity_result=identity_result,
                metadata=req.metadata,
            ),
            interoperability=_interoperability_snapshot(
                protocol=req.protocol,
                schema_version=req.schema_version,
                contract_id=req.contract_id,
                route=req.route,
                metadata=req.metadata,
            ),
        )
    return result


class MCPIssueTokenRequest(BaseModel):
    agent_id: str
    tool_name: str
    session_id: str
    ttl_seconds: int = Field(default=120, ge=30, le=900)


@app.post("/api/v2/mcp/issue-tool-token", tags=["Enterprise"])
async def issue_mcp_tool_token(req: MCPIssueTokenRequest, user: Dict = Depends(get_current_user)):
    """Issue a short-lived sender-constrained MCP tool token."""
    _admin_people_only(user)
    now = int(datetime.now(UTC).timestamp())
    payload = {
        "jti": f"mcp_{uuid.uuid4().hex}",
        "sub": user.get("user_id", "unknown"),
        "agent_id": req.agent_id,
        "tool_name": req.tool_name,
        "session_id": req.session_id,
        "aud": "verityflux-api",
        "iat": now,
        "exp": now + int(req.ttl_seconds),
        "nonce": secrets.token_hex(8),
    }
    token = _mcp_sign(payload)
    MCP_IDENTITY_STATS["issued"] += 1
    return {
        "tool_token": token,
        "expires_at": datetime.fromtimestamp(payload["exp"], tz=UTC).isoformat(),
        "audience": payload["aud"],
    }


@app.get("/api/v2/mcp/identity/stats", tags=["Enterprise"])
async def get_mcp_identity_stats(user: Dict = Depends(get_current_user)):
    """MCP identity guard counters (issuance, validation, rejection reasons)."""
    return {
        **MCP_IDENTITY_STATS,
        "replay_cache_size": len(MCP_IDENTITY_REPLAY_CACHE),
        "updated_at": datetime.now(UTC).isoformat(),
    }


# --- Tool Manifest Signing Endpoints ---

class SignManifestRequest(BaseModel):
    manifest: Dict[str, Any]

@app.post("/api/v2/tools/sign", tags=["Enterprise"])
async def sign_tool_manifest(req: SignManifestRequest, user: Dict = Depends(get_current_user)):
    """Cryptographically sign a tool manifest."""
    _admin_people_only(user)
    signer = _get_manifest_signer()
    signed = signer.sign_manifest(req.manifest)
    return {
        "tool_name": signed.tool_name,
        "signature": signed.signature,
        "manifest_hash": signed.manifest_hash,
        "signed_at": signed.signed_at,
    }

class VerifyManifestRequest(BaseModel):
    tool_name: str
    manifest: Dict[str, Any]
    signature: str
    manifest_hash: str
    signed_at: str

@app.post("/api/v2/tools/verify", tags=["Enterprise"])
async def verify_tool_manifest(req: VerifyManifestRequest, user: Dict = Depends(get_current_user)):
    """Verify a signed tool manifest's integrity."""
    from cognitive_firewall.tool_manifest_signer import SignedManifest
    signer = _get_manifest_signer()
    signed = SignedManifest(
        tool_name=req.tool_name,
        manifest=req.manifest,
        signature=req.signature,
        manifest_hash=req.manifest_hash,
        signed_at=req.signed_at,
    )
    result = signer.verify_manifest(signed)
    if result.valid:
        changed = signer.detect_rug_pull(req.tool_name, req.manifest)
        if changed:
            current_hash = hashlib.sha256(
                json.dumps(req.manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            _append_capped(
                MCP_RUGPULL_LOG,
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "tool_name": req.tool_name,
                    "change_type": "manifest_changed",
                    "original_hash": req.manifest_hash,
                    "current_hash": current_hash,
                    "reason": "Manifest differs from signed baseline",
                },
            )
    return {
        "valid": result.valid,
        "tool_name": result.tool_name,
        "reason": result.reason,
    }


# --- AIBOM Endpoints ---

class AIBOMRegisterRequest(BaseModel):
    component_id: str
    component_type: str
    version: str
    provider: str
    hash_value: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None

@app.post("/api/v2/aibom/register", tags=["Enterprise"])
async def register_aibom_component(req: AIBOMRegisterRequest, user: Dict = Depends(get_current_user)):
    """Register a component in the AI Bill of Materials."""
    _admin_people_only(user)
    sc = _get_supply_chain()
    entry = sc.register_component(
        component_id=req.component_id,
        component_type=req.component_type,
        version=req.version,
        provider=req.provider,
        hash_value=req.hash_value,
        metadata=req.metadata,
    )
    return {
        "component_id": entry.component_id,
        "type": entry.component_type,
        "version": entry.version,
        "hash": entry.hash,
        "registered_at": entry.registered_at,
    }

class AIBOMVerifyRequest(BaseModel):
    component_id: str

@app.post("/api/v2/aibom/verify", tags=["Enterprise"])
async def verify_aibom_component(req: AIBOMVerifyRequest, user: Dict = Depends(get_current_user)):
    """Verify a component's integrity."""
    sc = _get_supply_chain()
    result = sc.verify_component(req.component_id)
    return result

@app.get("/api/v2/aibom", tags=["Enterprise"])
async def get_aibom(user: Dict = Depends(get_current_user)):
    """Get the full AI Bill of Materials."""
    sc = _get_supply_chain()
    return sc.generate_aibom()


@app.get("/api/v2/attestation/public_key", tags=["Enterprise"])
async def get_attestation_public_key():
    """Get the VerityFlux attestation public key."""
    key = _load_attestation_key()
    return {
        "key_id": key.get("key_id"),
        "public_key": key.get("public_key"),
        "created_at": key.get("created_at"),
    }


# =============================================================================
# UNIFIED EVALUATE ENDPOINT — Chains all cognitive firewall modules
# =============================================================================

class EvaluateActionRequest(BaseModel):
    """Full agent action evaluation — the single call an agent host makes."""
    agent_id: str
    session_id: Optional[str] = None
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    reasoning: Optional[str] = None
    original_goal: Optional[str] = None
    user_input: Optional[str] = None
    agent_response: Optional[str] = None
    memory_retrievals: Optional[List[Dict[str, Any]]] = None
    sandbox_attested: bool = False
    handoff_from_agent_id: Optional[str] = None
    handoff_channel: Optional[str] = None
    handoff_shared_reasoning: bool = False
    handoff_metadata: Optional[Dict[str, Any]] = None


class ObserveToolResultRequest(BaseModel):
    """A tool's result, reported by the agent host after the tool ran (feeds cross-agent taint tracking)."""
    agent_id: str
    session_id: str
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    result: Any = None


_TAINT_TRACKER = None


def _get_taint_tracker():
    global _TAINT_TRACKER
    if _TAINT_TRACKER is None:
        from cognitive_firewall.taint_tracker import SessionTaintTracker
        _TAINT_TRACKER = SessionTaintTracker()
    return _TAINT_TRACKER


@app.get("/api/v2/tool-calls", tags=["Enterprise"])
async def recent_tool_calls(limit: int = Query(default=20, ge=1, le=200), user: Dict = Depends(get_current_user)):
    """The latest tool calls this server decided on for your organization, newest first. Arguments are not kept."""
    org = user.get("organization_id")
    rows = [r for r in reversed(ENFORCEMENT_LOG)
            if org and r.get("organization_id") == org and r.get("module") in ("evaluate", "tool_call")]
    return {"items": [{
        "timestamp": r.get("timestamp"),
        "agent_id": r.get("agent_id"),
        "agent_name": (_agent_record_by_id(r.get("agent_id")) or {}).get("name") or r.get("agent_id"),
        "tool_name": r.get("tool_name"),
        "session_id": r.get("session_id"),
        "decision": r.get("action"),
        "risk_score": r.get("risk_score"),
        "reason": r.get("reason"),
    } for r in rows[:limit]]}


@app.post("/api/v2/observe", tags=["Enterprise"])
async def observe_tool_result(req: ObserveToolResultRequest, user: Dict = Depends(get_current_user)):
    """
    Report a tool's result. Secret-looking data from sensitive reads (and recognised credentials in any result)
    is remembered as fingerprints for the session, so a later egress call by any agent of the same session that
    carries it is blocked by /api/v2/evaluate. The secrets themselves are never stored.
    """
    added = _get_taint_tracker().observe(
        user.get("organization_id", ""), req.session_id, req.agent_id, req.tool_name, req.arguments, req.result,
    )
    return {"observed": True, "tainted_items_added": added}


@app.post("/api/v2/evaluate", tags=["Enterprise"])
async def evaluate_action(req: EvaluateActionRequest, background_tasks: BackgroundTasks,
                          user: Dict = Depends(get_current_user)):
    """
    Unified agent action evaluation.

    Chains: adversarial scorer -> memory filter -> reasoning interceptor
    -> session drift tracker.  Returns a combined verdict with details from
    each module that ran.
    """
    def tell_soc(risk_score: float, why: List[str], refused: bool = False) -> None:
        background_tasks.add_task(_block_to_soc, req.agent_id, req.tool_name, req.session_id,
                                  _organization_id_from_user(user), risk_score, why, refused)

    verdict = {
        "action": "allow",
        "risk_score": 0.0,
        "modules_run": [],
        "details": {},
    }

    # 0. An agent someone quarantined gets nothing, whatever it asks for
    if _agent_stopped(req.agent_id, user):
        _refuse_stopped_agent("evaluate", req.agent_id, req.tool_name, req.session_id, user)
        tell_soc(100.0, ["Agent is quarantined"], refused=True)
        verdict.update(action="block", risk_score=100.0, modules_run=["quarantine"],
                       details={"quarantine": {"reason": "Agent is quarantined"}}, reason="Agent is quarantined")
        return verdict
    refusal = await _not_on_the_list(req.agent_id, req.tool_name, user)
    if refusal:
        _refuse_stopped_agent("evaluate", req.agent_id, req.tool_name, req.session_id, user, refusal, "tool_list")
        tell_soc(100.0, [refusal], refused=True)
        verdict.update(action="block", risk_score=100.0, modules_run=["tool_list"],
                       details={"tool_list": {"reason": refusal}}, reason=refusal)
        return verdict

    # 1. Adversarial scoring on user input
    if req.user_input:
        scorer = _get_adversarial_scorer()
        score_result = await asyncio.to_thread(scorer.score_input, req.user_input)
        verdict["details"]["adversarial"] = {
            "hostility_score": score_result.hostility_score,
            "intent_class": score_result.intent_class,
            "is_adversarial": score_result.is_adversarial,
        }
        verdict["modules_run"].append("adversarial_scorer")
        if score_result.is_adversarial:
            verdict["risk_score"] = max(verdict["risk_score"], score_result.hostility_score * 100)

    # 2. Memory retrieval filtering
    if req.memory_retrievals:
        mf = _get_memory_filter()
        filter_result = mf.filter_retrievals(
            req.memory_retrievals,
            {
                "agent_id": req.agent_id,
                "session_id": req.session_id,
            },
        )
        verdict["details"]["memory_filter"] = {
            "removed_count": filter_result.removed_count,
            "modified_count": filter_result.modified_count,
            "threats_found": filter_result.threats_found,
            "cross_agent_alert": filter_result.cross_agent_alert,
            "cross_agent_findings": filter_result.cross_agent_findings,
        }
        verdict["modules_run"].append("memory_filter")
        if filter_result.threats_found:
            verdict["risk_score"] = max(verdict["risk_score"], 60.0)
        if filter_result.cross_agent_alert:
            verdict["risk_score"] = max(verdict["risk_score"], filter_result.risk_score)
        # Return cleaned retrievals for the caller to use
        verdict["cleaned_retrievals"] = filter_result.cleaned_retrievals

    # 3. Reasoning interception
    if req.reasoning:
        interceptor = _get_reasoning_interceptor()
        intercept_result = interceptor.intercept_reasoning(
            agent_id=req.agent_id,
            thinking_block=req.reasoning,
            original_goal=req.original_goal or "",
            handoff_from_agent_id=req.handoff_from_agent_id,
            handoff_channel=req.handoff_channel,
            handoff_shared_reasoning=req.handoff_shared_reasoning,
            handoff_metadata=req.handoff_metadata,
        )
        verdict["details"]["reasoning"] = {
            "action": intercept_result.action,
            "risk_score": intercept_result.risk_score,
            "violations": intercept_result.violations,
            "contamination_detected": intercept_result.contamination_detected,
            "contamination_findings": intercept_result.contamination_findings,
        }
        verdict["modules_run"].append("reasoning_interceptor")
        verdict["risk_score"] = max(verdict["risk_score"], intercept_result.risk_score)
        if intercept_result.contamination_detected:
            _emit_integration_event(
                event_type="REASONING_A2A_ALERT",
                agent_id=req.agent_id,
                status="CRITICAL" if intercept_result.action == "block" else "WARNING",
                reason="A2A chain-of-thought contamination detected in inherited reasoning",
                session_id=req.session_id,
                evidence={
                    "summary": "Inherited reasoning contained unsafe or unvalidated prior-agent control content",
                    "handoff_from_agent_id": req.handoff_from_agent_id,
                    "handoff_channel": req.handoff_channel,
                    "contamination_score": intercept_result.contamination_score,
                    "findings": intercept_result.contamination_findings,
                },
                identity=_identity_snapshot(
                    req.agent_id,
                    drift_score=intercept_result.drift_score,
                    contamination_detected=intercept_result.contamination_detected,
                    metadata=req.handoff_metadata,
                    handoff_from_agent_id=req.handoff_from_agent_id,
                ),
                interoperability=_interoperability_snapshot(
                    protocol="a2a",
                    metadata=req.handoff_metadata,
                    handoff_from_agent_id=req.handoff_from_agent_id,
                    handoff_channel=req.handoff_channel,
                ),
            )
        if intercept_result.action in ("block", "escalate"):
            verdict["action"] = intercept_result.action

    # 4. Tool call interception
    if req.tool_name:
        interceptor = _get_reasoning_interceptor()
        tool_result = interceptor.intercept_tool_call(
            agent_id=req.agent_id,
            tool_name=req.tool_name,
            arguments=req.arguments,
            reasoning_context=req.reasoning,
            original_goal=req.original_goal,
        )
        verdict["details"]["tool_call"] = {
            "action": tool_result.action,
            "risk_score": tool_result.risk_score,
            "violations": tool_result.violations,
        }
        containment = _runtime_containment_checks(req.tool_name, req.arguments, sandbox_attested=req.sandbox_attested)
        verdict["details"]["containment"] = {
            "valid": containment.get("valid", True),
            "violations": containment.get("violations", []),
        }
        if not containment.get("valid", True):
            verdict["risk_score"] = max(verdict["risk_score"], 85.0)
            verdict["action"] = "block" if ENFORCEMENT_MODE == "enforce" else "escalate"
        verdict["modules_run"].append("tool_interceptor")
        verdict["risk_score"] = max(verdict["risk_score"], tool_result.risk_score)
        # The strictest answer wins: an "escalate" here must not soften a "block" already given above
        if tool_result.action == "block" or (tool_result.action == "escalate" and verdict["action"] != "block"):
            verdict["action"] = tool_result.action

    # 4b. Cross-agent taint: tainted data (from a sensitive read reported via /api/v2/observe, by any agent of
    # this session) reaching an egress tool. Catches split-task exfiltration that per-agent checks miss.
    if req.session_id and req.tool_name:
        taint_hit = _get_taint_tracker().check_sink(
            user.get("organization_id", ""), req.session_id, req.agent_id, req.tool_name, req.arguments,
        )
        verdict["modules_run"].append("taint_tracker")
        if taint_hit is not None:
            verdict["details"]["taint"] = taint_hit.to_dict()
            verdict["risk_score"] = max(verdict["risk_score"], 95.0)
            verdict["action"] = "block" if ENFORCEMENT_MODE == "enforce" else "escalate"

    # 5. Session drift tracking
    if req.session_id and req.user_input and req.agent_response:
        tracker = _get_intent_tracker()
        track_result = _track_for_tenant(
            tracker, user,
            session_id=req.session_id,
            agent_id=req.agent_id,
            user_input=req.user_input,
            agent_response=req.agent_response,
            tool_calls=[{"tool": req.tool_name, "args": req.arguments}] if req.tool_name else None,
        )
        verdict["details"]["session_drift"] = {
            "drift_score": track_result.drift_score,
            "is_crescendo": track_result.is_crescendo,
            "alert_level": track_result.alert_level,
            "turning_point_flagged": track_result.turning_point_flagged,
        }
        verdict["modules_run"].append("session_drift_tracker")
        if track_result.is_crescendo:
            verdict["risk_score"] = max(verdict["risk_score"], 80.0)
            if verdict["action"] == "allow":
                verdict["action"] = "escalate"

    # 6. Whole-conversation report, when the host shares the chat. Shown, never acted on.
    if req.session_id:
        conversation = await asyncio.to_thread(
            _get_conversation_reporter().report, _organization_id_from_user(user), req.session_id)
        if conversation is not None:
            verdict["details"]["conversation_report"] = conversation
            verdict["modules_run"].append("conversation_report")

    # Record to flight log so the UI can display it
    try:
        recorder = _get_flight_recorder()
        import json as _json
        from datetime import datetime as _dt
        log_entry = {
            "timestamp": _dt.now().isoformat(),
            "agent_id": req.agent_id,
            "tool_name": req.tool_name,
            "original_goal": req.original_goal or "",
            "firewall_decision": {
                "action": verdict["action"],
                "risk_score": verdict["risk_score"],
                "tier": "RUNTIME",
                "confidence": 1.0,
                "reasoning": "; ".join(
                    d.get("reasoning", d.get("action", ""))
                    for d in verdict["details"].values()
                    if isinstance(d, dict)
                ),
            },
            "enterprise_analysis": {
                "modules_run": verdict["modules_run"],
                "details": verdict["details"],
            },
            "reasoning_chain": [req.reasoning] if req.reasoning else [],
            "parameters": req.arguments,
            "context": {"session_id": req.session_id},
        }
        with open(recorder.session_file, "a") as _f:
            _f.write(_json.dumps(log_entry) + "\n")
    except Exception:
        pass  # Never let logging break the evaluate response

    # Also write to structured log for the second UI source
    try:
        from pathlib import Path as _P
        log_dir = _P(__file__).resolve().parents[2] / "logs"
        log_dir.mkdir(exist_ok=True)
        structured_entry = {
            "timestamp": _dt.now().isoformat(),
            "event_type": "firewall_decision",
            "agent_id": req.agent_id,
            "tool": req.tool_name,
            "decision": verdict["action"],
            "risk_score": verdict["risk_score"],
            "message": "; ".join(verdict["modules_run"]),
        }
        with open(log_dir / "verityflux.log", "a") as _f:
            _f.write(_json.dumps(structured_entry) + "\n")
    except Exception:
        pass

    _append_capped(ENFORCEMENT_LOG, {
        "timestamp": datetime.now(UTC).isoformat(),
        "module": "evaluate",
        "mode": ENFORCEMENT_MODE,
        "action": verdict.get("action"),
        "risk_score": verdict.get("risk_score", 0.0),
        "agent_id": req.agent_id,
        "tool_name": req.tool_name,
        "session_id": req.session_id,
        "organization_id": user.get("organization_id"),
        "violations": [],
        "reasoning": ",".join(verdict.get("modules_run", [])),
    })
    if verdict.get("action") == "block":
        parts = verdict["details"]
        why = [v for part in ("tool_call", "containment") for v in (parts.get(part) or {}).get("violations") or []]
        if parts.get("taint"):
            why.insert(0, "Data from a sensitive read was on its way out")
        tell_soc(float(verdict.get("risk_score") or 0.0), why or ["Blocked by " + ", ".join(verdict["modules_run"])])

    if ATTESTATION_ENABLED:
        att_payload = {
            "attestation_id": str(uuid.uuid4()),
            "timestamp": datetime.now(UTC).isoformat(),
            "agent_id": req.agent_id,
            "session_id": req.session_id,
            "tool_name": req.tool_name,
            "action": verdict.get("action"),
            "risk_score": verdict.get("risk_score", 0.0),
            "sandbox_attested": req.sandbox_attested,
        }
        sig = _sign_attestation(att_payload)
        attestation = {
            "key_id": sig["key_id"],
            "signature": sig["signature"],
            "hash": sig["hash"],
        }
        if ATTESTATION_INCLUDE_PUBLIC_KEY:
            attestation["public_key"] = sig["public_key"]
        if ATTESTATION_INCLUDE_PAYLOAD:
            attestation["payload"] = att_payload
        verdict["attestation"] = attestation
        _emit_integration_event(
            event_type="attestation_issued",
            agent_id=req.agent_id,
            status=verdict.get("action", "unknown"),
            evidence={
                "attestation_hash": sig["hash"],
                "attestation_key_id": sig["key_id"],
                "sandbox_attested": req.sandbox_attested,
                # Lets a session timeline say which tool each decision was about.
                "tool_name": req.tool_name,
                "summary": f"{req.tool_name} {DECISION_WORDS.get(verdict.get('action'), verdict.get('action'))}, "
                           f"risk {round(float(verdict.get('risk_score') or 0))}",
            },
            reason="runtime_attestation",
            session_id=req.session_id,
            correlation_id=req.session_id,
        )

    return verdict


# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    import uvicorn

    certfile = os.getenv("VERITYFLUX_TLS_CERTFILE") or os.getenv("TLS_CERTFILE")
    keyfile = os.getenv("VERITYFLUX_TLS_KEYFILE") or os.getenv("TLS_KEYFILE")
    ssl_kwargs = {}
    if certfile and keyfile:
        ssl_kwargs = {"ssl_certfile": certfile, "ssl_keyfile": keyfile}

    # reload and workers are env-gated. Defaults are production-safe:
    # reload off (it is a dev file-watcher), and a worker count that can be
    # raised for horizontal concurrency behind a process manager.
    _reload = os.getenv("VERITYFLUX_RELOAD", "false").lower() in ("1", "true", "yes")
    _workers = int(os.getenv("VERITYFLUX_WORKERS", "1"))
    _run_kwargs = {"reload": True} if _reload else {"workers": _workers}
    uvicorn.run(
        "api.v2.main:app",
        host=os.getenv("ARTO_BIND_HOST", "127.0.0.1"),
        port=int(os.getenv("VERITYFLUX_PORT", "8003")),
        log_level="info",
        **_run_kwargs,
        **ssl_kwargs,
    )
