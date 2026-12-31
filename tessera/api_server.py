#!/usr/bin/env python3
"""
Tessera API - MINIMAL WORKING VERSION
Only uses methods that actually exist in Tessera

Save as: ~/ml-redteam/tessera/api_server.py
"""

import os
import sys
import json
import hashlib
import hmac
import time
from datetime import datetime, UTC
from urllib import request as urllib_request
from pathlib import Path

# Environment defaults
def _prod_mode() -> bool:
    return os.getenv("MLRT_MODE", "").lower() == "prod" or os.getenv("MODE", "").lower() == "prod"


def _strict_prod_mode() -> bool:
    return _prod_mode() and os.getenv("SUITE_STRICT_MODE", "false").lower() in ("1", "true", "yes")


def _any_production_marker() -> bool:
    """True if ANY supported marker indicates production.

    Deliberately broader than _strict_prod_mode(), which requires both a mode
    flag and SUITE_STRICT_MODE. Setting only TESSERA_ENV=production used to
    leave the dev fallback below injected into the environment, which then
    satisfied TokenGenerator's own check and left JWTs signed with a secret
    committed to this repository. Mirrors TokenGenerator.is_production().
    """
    if os.getenv("TESSERA_ENV", "").strip().lower() in ("prod", "production"):
        return True
    return _prod_mode() or os.getenv("SUITE_STRICT_MODE", "false").strip().lower() in ("1", "true", "yes")


if not os.getenv('TESSERA_SECRET_KEY') and not _any_production_marker():
    os.environ['TESSERA_SECRET_KEY'] = '168595de6449925806d7b448d132a5ec6290cb0ce31f253826c2694586f05c0d21518555e12dc87de7088820e215aa2505008d87d8a64ce03f2cad74d8484b06'
# DPoP and memory binding are opt-in for production deployments
if not os.getenv('TESSERA_REQUIRE_DPOP'):
    os.environ['TESSERA_REQUIRE_DPOP'] = 'false'
if not os.getenv('TESSERA_REQUIRE_MEMORY_BINDING'):
    os.environ['TESSERA_REQUIRE_MEMORY_BINDING'] = 'false'
if not os.getenv('TESSERA_REQUIRE_ACTION_SIGNATURE'):
    os.environ['TESSERA_REQUIRE_ACTION_SIGNATURE'] = 'true'

if _prod_mode():
    os.environ.setdefault("TESSERA_REQUIRE_DPOP", "true")
    os.environ.setdefault("TESSERA_REQUIRE_MEMORY_BINDING", "true")
    os.environ.setdefault("TESSERA_REQUIRE_ACTION_SIGNATURE", "true")

sys.path.insert(0, str(Path(__file__).parent))

print("🔐 Starting Tessera IAM API Server...")

import logging
import uuid

from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, Any, Dict, List
import uvicorn

# Tessera
from tessera.registry import TesseraRegistry
from tessera.token_generator import TokenGenerator
from tessera.gatekeeper import Gatekeeper, AccessDecision
from tessera.dpop_replay_cache import DPoPReplayCache, ReplayOutcome
import jwt
from tessera.rate_limiter import RateLimiter

try:
    from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
except Exception:  # pragma: no cover
    Counter = Histogram = generate_latest = CONTENT_TYPE_LATEST = None
METRICS_TOKEN_REQUESTS = METRICS_TOKEN_VALIDATIONS = METRICS_TOKEN_REVOCATIONS = METRICS_ACCESS_DENIALS = METRICS_REQUEST_DURATION = None
SECURITY_EFFICACY = {
    "validations_total": 0,
    "allowed_total": 0,
    "denied_total": 0,
    "denied_by_reason": {},
}
from tessera.revocation import RevocationList
from tessera.delegation_chain import DelegationChain
from tessera.session_store import SessionStateStore
from tessera.memory_guard import SessionMemoryGuard
from tessera.audit_logger import AuditChainLogger

print("✅ Tessera imports successful")

# Vestigia
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from vestigia_bridge import VestigiaBridge
    vestigia = VestigiaBridge()
    VESTIGIA_AVAILABLE = True
    print("✅ Vestigia connected")
except:
    VESTIGIA_AVAILABLE = False
    class VestigiaBridge:
        def log_token_issued(self, *a, **k): pass
        def log_token_validated(self, *a, **k): pass
        def log_token_revoked(self, *a, **k): pass
    vestigia = VestigiaBridge()
    print("⚠️  Vestigia unavailable")

# VerityFlux bridge is initialised after gatekeeper (below)
VERITYFLUX_AVAILABLE = False
verityflux_bridge = None

# ---------------------------------------------------------------------------
# Integration hooks (opt-in)
# ---------------------------------------------------------------------------

def _integration_enabled() -> bool:
    return os.getenv("MLRT_INTEGRATION_ENABLED", "false").lower() in ("1", "true", "yes")

def _header_value(request: Optional[Request], *names: str) -> Optional[str]:
    if not request:
        return None
    for name in names:
        value = request.headers.get(name)
        if value:
            return value
    return None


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

    It used to fall back to f"{agent_id}:{event_type}". That is not a missing
    value but a wrong one -- every separate episode by the same agent received
    the same session id, so unrelated incidents merged into one coherent
    looking timeline. A session nobody established is now marked "unlinked:"
    so it can never group, and trace_id is no longer defaulted to the session:
    a trace is one operation, a session spans many.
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


def _tool_registry_path() -> Path:
    raw = os.getenv("TOOL_REGISTRY_PATH", str(Path(__file__).parent.parent / "shared_state" / "tool_registry.json"))
    return Path(raw)


def _load_tool_registry() -> dict:
    path = _tool_registry_path()
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _tool_allowlist() -> Optional[set]:
    raw = os.getenv("TOOL_ALLOWLIST")
    if not raw:
        return None
    return {t.strip() for t in raw.split(",") if t.strip()}


def _canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _verify_tool_signature(entry: dict) -> bool:
    key = os.getenv("TOOL_REGISTRY_SIGNING_KEY", "")
    if not key:
        return False
    sig = entry.get("signature")
    if not sig:
        return False
    payload = dict(entry)
    payload.pop("signature", None)
    mac = hmac.new(key.encode("utf-8"), _canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, str(sig))


def _tool_allowed(tool_name: str) -> bool:
    allowlist = _tool_allowlist()
    if allowlist is not None and tool_name not in allowlist:
        return False
    registry = _load_tool_registry()
    tools = registry.get("tools") if isinstance(registry, dict) else None
    if not isinstance(tools, dict):
        return True
    entry = tools.get(tool_name)
    if not entry:
        return not os.getenv("TOOL_REGISTRY_ENFORCE", "false").lower() in ("1", "true", "yes")
    if os.getenv("TOOL_REGISTRY_ENFORCE", "false").lower() in ("1", "true", "yes"):
        return _verify_tool_signature(entry)
    return True


def _validate_tool_params(tool_name: str, params: dict) -> Optional[str]:
    registry = _load_tool_registry()
    tools = registry.get("tools") if isinstance(registry, dict) else None
    if not isinstance(tools, dict):
        return None
    entry = tools.get(tool_name) or {}
    schema = entry.get("schema") if isinstance(entry, dict) else None
    if not isinstance(schema, dict):
        return None
    max_bytes = int(schema.get("max_param_bytes") or 0)
    if max_bytes > 0:
        try:
            size = len(json.dumps(params).encode("utf-8"))
            if size > max_bytes:
                return "tool parameters exceed max size"
        except Exception:
            return "tool parameters invalid"
    required = schema.get("required") or []
    forbidden = schema.get("forbidden") or []
    if isinstance(required, list):
        for key in required:
            if key not in params:
                return f"missing required parameter: {key}"
    if isinstance(forbidden, list):
        for key in forbidden:
            if key in params:
                return f"forbidden parameter present: {key}"
    return None


def _validate_contract_event(event: dict) -> bool:
    required = ["timestamp", "source", "event_type", "outcome"]
    for key in required:
        if key not in event:
            return False
    if not isinstance(event.get("outcome"), dict) or "status" not in event["outcome"]:
        return False
    return True


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def _cap_memory_ttl(ttl_seconds: int) -> int:
    if TESSERA_MEMORY_TTL_MAX <= 0:
        return max(1, ttl_seconds)
    return max(1, min(int(ttl_seconds), TESSERA_MEMORY_TTL_MAX))


def _denial_blocked(agent_id: str) -> bool:
    entry = _denial_state.get(agent_id)
    if not entry:
        return False
    if entry["reset_at"] <= time.time():
        return False
    return entry["count"] >= TESSERA_DENIAL_THRESHOLD


def _record_denial(agent_id: str) -> None:
    now = time.time()
    entry = _denial_state.get(agent_id)
    if not entry or entry["reset_at"] <= now:
        entry = {"count": 0, "reset_at": now + TESSERA_DENIAL_WINDOW_SECONDS}
    entry["count"] += 1
    _denial_state[agent_id] = entry


logger = logging.getLogger("tessera.api")
_INGEST_TIMEOUT = float(os.getenv("MLRT_VESTIGIA_TIMEOUT", "5"))


def _send_to_vestigia(event: dict) -> None:
    if not _integration_enabled():
        return
    if not _validate_contract_event(event):
        return
    ingest_url = os.getenv("MLRT_VESTIGIA_INGEST_URL", "http://localhost:8002/events")
    api_key = os.getenv("MLRT_VESTIGIA_API_KEY") or os.getenv("VESTIGIA_API_KEY", "")

    payload = {
        "actor_id": event.get("actor", {}).get("agent_id") or "unknown",  # a forged token names no agent; still record it
        "action_type": event.get("event_type", "unknown"),
        "status": event.get("outcome", {}).get("status", "unknown"),
        "evidence": {"contract_event": event},
    }

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    # Carry the trace onward so Vestigia records this event under the same
    # trace as the request that caused it, and the session rides in baggage.
    if _tc.enabled():
        headers.update(_tc.headers())

    try:
        req = urllib_request.Request(
            ingest_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib_request.urlopen(req, timeout=_INGEST_TIMEOUT) as _:
            pass
    except Exception as exc:
        # Delivery stays best-effort: evidence forwarding must never fail a
        # core flow. But it used to swallow the reason entirely, so an
        # integration that silently delivered nothing looked identical to one
        # that worked. Log it, with the URL, so a deployment that is not
        # reaching Vestigia says so on the first event instead of being found
        # by counting rows.
        logger.warning(
            "Vestigia ingest failed (%s -> %s): %s: %s",
            event.get("event_type", "unknown"), ingest_url,
            type(exc).__name__, exc,
        )
        return


def _emit_integration_event(
    *,
    event_type: str,
    agent_id: str,
    status: str,
    tool: Optional[str] = None,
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
        "source": "tessera",
        "event_type": event_type,
        "actor": {"agent_id": agent_id},
        "request": {"session_id": session_id, "trace_id": trace_id},
        "outcome": {"status": status, "reason": reason},
        "evidence": evidence or {},
    }
    if tool:
        event["evidence"]["tool"] = tool
    if governance:
        event["governance"] = governance
    if identity:
        event["identity"] = identity
    if interoperability:
        event["interoperability"] = interoperability
    _send_to_vestigia(event)


def _identity_confidence_score(
    *,
    agent: Optional[Any] = None,
    valid: Optional[bool] = None,
    delegated_depth: int = 0,
    signature_valid: Optional[bool] = None,
) -> float:
    score = 1.0
    if agent is not None:
        trust = getattr(agent, "trust_score", None)
        if trust is not None:
            try:
                score = min(score, max(0.0, float(trust) / 100.0))
            except Exception:
                pass
        if not getattr(agent, "active_key_id", None):
            score -= 0.15
        if str(getattr(agent, "status", "active")).lower() not in {"active", "healthy", "trusted"}:
            score -= 0.2
    if valid is False:
        score -= 0.45
    if signature_valid is False:
        score -= 0.35
    if delegated_depth > 0:
        score -= min(0.2, delegated_depth * 0.05)
    return round(max(0.0, min(1.0, score)), 3)


def _agent_identity_snapshot(
    agent_id: str,
    *,
    agent: Optional[Any] = None,
    role: Optional[str] = None,
    valid: Optional[bool] = None,
    delegated: Optional[Any] = None,
    payload: Optional[Dict[str, Any]] = None,
    signature_valid: Optional[bool] = None,
) -> Dict[str, Any]:
    agent = agent or registry.get_agent(agent_id)
    metadata = getattr(agent, "metadata", {}) if agent is not None else {}
    if not isinstance(metadata, dict):
        metadata = {}
    delegation_chain_payload = []
    delegation_depth = 0
    on_behalf_of = metadata.get("on_behalf_of")
    if isinstance(payload, dict):
        chain = payload.get("delegation_chain")
        if isinstance(chain, list):
            delegation_chain_payload = chain
        delegation_depth = int(payload.get("delegation_depth") or len(delegation_chain_payload) or 0)
        on_behalf_of = on_behalf_of or payload.get("obo") or payload.get("on_behalf_of")
    if delegated is not None:
        delegation_chain_payload = list(getattr(delegated, "delegation_chain", []) or delegation_chain_payload)
        delegation_depth = int(getattr(delegated, "depth", delegation_depth) or delegation_depth)

    confidence = _identity_confidence_score(
        agent=agent,
        valid=valid,
        delegated_depth=delegation_depth,
        signature_valid=signature_valid,
    )
    drifted = valid is False or confidence < 0.7
    return {
        "declared_agent_id": agent_id,
        "owner": getattr(agent, "owner", None) if agent is not None else None,
        "tenant_id": getattr(agent, "tenant_id", None) if agent is not None else None,
        "active_key_id": getattr(agent, "active_key_id", None) if agent is not None else None,
        "allowed_roles": list(getattr(agent, "allowed_roles", []) or []) if agent is not None else [],
        "allowed_delegates": list(getattr(agent, "allowed_delegates", []) or []) if agent is not None else [],
        "trust_score": getattr(agent, "trust_score", None) if agent is not None else None,
        "human_sponsor": metadata.get("human_sponsor") or metadata.get("sponsor"),
        "human_owner": metadata.get("human_owner") or getattr(agent, "owner", None),
        "human_approver": metadata.get("human_approver") or metadata.get("approver"),
        "approval_provenance": metadata.get("approval_provenance"),
        "on_behalf_of": on_behalf_of,
        "delegation_lineage": delegation_chain_payload,
        "delegation_depth": delegation_depth,
        "role": role,
        "declared_status": getattr(agent, "status", None) if agent is not None else None,
        "observed_identity_valid": valid,
        "observed_identity_drift": drifted,
        "identity_confidence": confidence,
    }


def _interoperability_snapshot(
    *,
    protocol: Optional[str] = None,
    schema_version: Optional[str] = None,
    contract_id: Optional[str] = None,
    delegation_chain: Optional[List[Dict[str, Any]]] = None,
    handoff_channel: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    metadata = metadata if isinstance(metadata, dict) else {}
    delegation_chain = list(delegation_chain or [])
    standards = []
    proto = str(protocol or metadata.get("protocol") or "").lower()
    if proto in {"jwt", "oauth", "dpop"}:
        standards.append("Identity")
    if delegation_chain:
        standards.append("A2A")
    if metadata.get("agents_manifest") or metadata.get("agents_md"):
        standards.append("AGENTS.md")
    if metadata.get("aaif_profile"):
        standards.append("AAIF")
    return {
        "protocol": protocol or metadata.get("protocol") or "jwt",
        "schema_version": schema_version or metadata.get("schema_version") or "1",
        "contract_id": contract_id or metadata.get("contract_id"),
        "handoff_channel": handoff_channel or metadata.get("handoff_channel"),
        "route": delegation_chain,
        "route_hops": len(delegation_chain),
        "framework_tags": list(metadata.get("framework_tags") or []),
        "standards_tags": standards,
        "agents_manifest": metadata.get("agents_manifest") or metadata.get("agents_md"),
        "aaif_profile": metadata.get("aaif_profile"),
    }

# Initialize
app = FastAPI(title="Tessera IAM")
registry = TesseraRegistry()
token_gen = TokenGenerator(registry)
revocation = RevocationList()
gatekeeper = Gatekeeper(token_gen, revocation, registry=registry)
session_store = SessionStateStore()
audit_logger = AuditChainLogger()
dpop_replay_cache = DPoPReplayCache()
action_replay_cache = DPoPReplayCache()
rate_limiter = RateLimiter()
_denial_state = {}

# Guardrail defaults
TESSERA_ACTION_REPLAY_TTL = int(os.getenv("TESSERA_ACTION_REPLAY_TTL", "300"))
TESSERA_MEMORY_TTL_MAX = int(os.getenv("TESSERA_MEMORY_TTL_MAX", "3600"))
TESSERA_ACCESS_RATE_LIMIT = int(os.getenv("TESSERA_ACCESS_RATE_LIMIT", "120"))
TESSERA_ACCESS_WINDOW_SECONDS = int(os.getenv("TESSERA_ACCESS_WINDOW_SECONDS", "60"))
TESSERA_DENIAL_THRESHOLD = int(os.getenv("TESSERA_DENIAL_THRESHOLD", "5"))
TESSERA_DENIAL_WINDOW_SECONDS = int(os.getenv("TESSERA_DENIAL_WINDOW_SECONDS", "300"))
TESSERA_DELEGATION_TTL_SECONDS = int(os.getenv("TESSERA_DELEGATION_TTL_SECONDS", "300"))
TESSERA_REQUIRE_TRUSTED_CONTEXT = os.getenv("TESSERA_REQUIRE_TRUSTED_CONTEXT", "false").lower() in ("1", "true", "yes")
_trusted_ctx_env = os.getenv("TESSERA_TRUSTED_CONTEXT_LEVELS", "trusted,internal")
TESSERA_TRUSTED_CONTEXT_LEVELS = {t.strip().lower() for t in _trusted_ctx_env.split(",") if t.strip()}

if Counter:
    METRICS_TOKEN_REQUESTS = Counter("tessera_token_requests_total", "Token requests")
    METRICS_TOKEN_VALIDATIONS = Counter("tessera_token_validations_total", "Token validations")
    METRICS_TOKEN_REVOCATIONS = Counter("tessera_token_revocations_total", "Token revocations")
    METRICS_ACCESS_DENIALS = Counter("tessera_access_denials_total", "Access denials", ["reason"])
    METRICS_REQUEST_DURATION = Histogram("tessera_request_duration_seconds", "Request duration", ["endpoint"])

delegation_chain = DelegationChain(token_generator=token_gen)

# Now initialise VerityFlux bridge (needs gatekeeper)
# NOTE: Cannot use plain `from integration.verityflux_bridge import ...` because
# Vestigia also has an `integration/` package on sys.path which shadows ours.
# Use importlib with an explicit file path instead.
try:
    import importlib.util as _ilu
    _bridge_path = Path(__file__).parent / "integration" / "verityflux_bridge.py"
    _spec = _ilu.spec_from_file_location("tessera_verityflux_bridge", _bridge_path)
    _bridge_mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_bridge_mod)
    TesseraVerityFluxBridge = _bridge_mod.TesseraVerityFluxBridge
    verityflux_bridge = TesseraVerityFluxBridge(gatekeeper)
    VERITYFLUX_AVAILABLE = True
    print("✅ VerityFlux bridge connected")
except Exception as e:
    VERITYFLUX_AVAILABLE = False
    verityflux_bridge = None
    print(f"⚠️  VerityFlux bridge unavailable: {e}")

print("✅ Components initialized")

# -- W3C trace context ------------------------------------------------------
# Vestigia already reads traceparent and persists trace_id; Tessera sent
# neither, so there was nothing to correlate a session on. Adopt whatever the
# caller supplied, mint one when they supplied nothing, and carry it onward.
import trace_context as _tc


@app.middleware("http")
async def trace_context_middleware(request: Request, call_next):
    if _tc.enabled():
        _tc.adopt(dict(request.headers))
    response = await call_next(request)
    tp = _tc.traceparent()
    if tp:
        # Echo it so a caller can tie its own logs to this request.
        response.headers["traceparent"] = tp
    return response


# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Session memory guard (skip health + token issuance)
app.add_middleware(
    SessionMemoryGuard,
    token_generator=token_gen,
    session_store=session_store,
    skip_paths={"/health", "/tokens/request", "/tokens/validate", "/tokens/revoke", "/tokens/delegate", "/tokens/delegations", "/agents", "/access/validate", "/security/efficacy", "/trust", "/audit"}
)

# Auth
# No default: without a key, admin routes refuse everyone.
ADMIN_KEY = os.getenv("TESSERA_ADMIN_KEY", "")
if _strict_prod_mode():
    if not os.getenv("TESSERA_SECRET_KEY"):
        raise RuntimeError("TESSERA_SECRET_KEY must be set in strict production mode")
    if ADMIN_KEY in ("", "tessera-demo-key-change-in-production"):
        raise RuntimeError("TESSERA_ADMIN_KEY must be set to a non-demo value in strict production mode")

def _is_admin_key(provided: str) -> bool:
    """An unset admin key matches nothing, not even an empty credential."""
    return bool(ADMIN_KEY) and hmac.compare_digest(provided.encode(), ADMIN_KEY.encode())


def _session_role(token: str) -> str:
    """The role of the person signed in with this token, or "" when it isn't a valid sign-in.

    A signed-in admin can do what the admin key can. Anyone else can only look."""
    secret = os.getenv("ARTO_SESSION_JWT_SECRET") or os.getenv("VERITYFLUX_JWT_SECRET", "")
    if not secret or not token or token.count(".") != 2:
        return ""
    try:
        import jwt as _jwt
        claims = _jwt.decode(token, secret, algorithms=["HS256"], options={"verify_aud": False, "require": ["exp"]})
    except Exception:
        return ""
    if claims.get("token_use") == "refresh":  # only good for getting a new sign-in
        return ""
    return str(claims.get("role") or "unknown")


def verify_admin(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing authorization")
    provided = authorization.removeprefix("Bearer ")
    if _is_admin_key(provided):
        return True
    role = _session_role(provided)
    if role and role != "admin":
        raise HTTPException(403, "Only an admin can do this")
    if not role:
        raise HTTPException(403, "Invalid admin key")
    return True


def _require_viewer(authorization: Optional[str]) -> None:
    """Looking is open to anyone signed in; changing anything needs verify_admin."""
    if authorization and _session_role(authorization.removeprefix("Bearer ")):
        return
    verify_admin(authorization)


def _require_agent_or_admin(authorization: Optional[str], agent_id: str, viewer: bool = False) -> None:
    """Admin credential, or a valid, unrevoked Tessera token issued to this agent. viewer: any signed-in person too."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing authorization")
    provided = authorization.removeprefix("Bearer ")
    role = _session_role(provided)
    if _is_admin_key(provided) or role == "admin" or (viewer and role):
        return
    payload = token_gen.validate_token(provided)
    if payload and payload.get("sub") == agent_id and not revocation.is_revoked(payload.get("jti", "")):
        return
    raise HTTPException(403, "Token does not authorize this agent")


_AGENT_PROOF_WINDOW_SECONDS = 300
_agent_proof_nonces = None


def _is_admin(authorization: Optional[str]) -> bool:
    if not authorization or not authorization.startswith("Bearer "):
        return False
    provided = authorization.removeprefix("Bearer ")
    return _is_admin_key(provided) or _session_role(provided) == "admin"


def _require_register_auth(authorization: Optional[str]) -> None:
    """Operators register agents: admin required under ANY production marker, or when opted in.

    Uses _any_production_marker(), not _strict_prod_mode(): setting only TESSERA_ENV=production
    (the obvious switch) used to leave registration open to anyone."""
    if _any_production_marker() or _registration_auth_required():
        verify_admin(authorization)


def _agent_proof_required() -> bool:
    return (_any_production_marker() or _registration_auth_required()
            or os.getenv("TESSERA_REQUIRE_AGENT_PROOF", "false").lower() in ("1", "true", "yes"))


def _check_token_request_auth(agent_id: str, tool: str, proof: Optional["AgentProof"],
                              authorization: Optional[str]) -> None:
    """An agent gets a token only by proving it holds its registered key (or via admin)."""
    global _agent_proof_nonces
    if not _agent_proof_required() or _is_admin(authorization):
        return
    if proof is None:
        raise HTTPException(401, "agent_proof required")
    if abs(time.time() - int(proof.timestamp)) > _AGENT_PROOF_WINDOW_SECONDS:
        raise HTTPException(401, "agent_proof expired")
    from tessera.agent_keys import token_request_payload
    payload = token_request_payload(agent_id, tool, int(proof.timestamp), proof.nonce)
    result = registry.verify_action_signature(agent_id, payload, proof.signature, proof.key_id)
    if not result.get("valid"):
        raise HTTPException(401, "agent_proof invalid")
    if _agent_proof_nonces is None:
        from tessera.token_replay_cache import TokenReplayCache
        _agent_proof_nonces = TokenReplayCache()
    if not _agent_proof_nonces.check_and_store(f"agent-proof:{agent_id}:{proof.nonce}",
                                               2 * _AGENT_PROOF_WINDOW_SECONDS):
        raise HTTPException(401, "agent_proof replayed")


def _registration_auth_required() -> bool:
    return os.getenv("TESSERA_REQUIRE_REGISTRATION_AUTH", "false").lower() in ("1", "true", "yes")


def _require_registration_auth(authorization: Optional[str]) -> None:
    """TESSERA_REQUIRE_REGISTRATION_AUTH: require the admin bearer key for agent registration
    and token issuance outside production too. Production (any marker) always requires it;
    the default stays off in development so the keyless demo flow is unchanged."""
    if _registration_auth_required():
        verify_admin(authorization)


def _tenant_scope_enforced() -> bool:
    return os.getenv("TESSERA_ENFORCE_TENANT_SCOPE", "false").lower() in ("1", "true", "yes")


def _require_tenant_scope(tenant_id: Optional[str]) -> str:
    if tenant_id:
        return tenant_id
    if _tenant_scope_enforced():
        raise HTTPException(400, "tenant_id is required when tenant scope enforcement is enabled")
    return ""


def _require_agent_tenant(agent, tenant_id: Optional[str]) -> None:
    scoped_tenant = _require_tenant_scope(tenant_id)
    if scoped_tenant and getattr(agent, "tenant_id", None) != scoped_tenant:
        raise HTTPException(404, "Agent not found")

# ============================================================================
# ENDPOINTS
# ============================================================================

@app.get("/health")
def health():
    """Health check"""
    agents = registry.list_agents()
    # Report the storage backend actually in use. A JSON file on a container
    # filesystem loses every registered agent on restart, so "healthy" must
    # not hide which one is live.
    backend = getattr(registry, "storage_backend", "unknown")
    dsn_set = bool(os.getenv("TESSERA_DB_DSN", "").strip())
    audit_backend = getattr(audit_logger, "_store", None)
    audit_backend_name = getattr(audit_backend, "backend", "file") if audit_backend else "file"
    return {
        "status": "healthy",
        "service": "tessera-iam",
        "vestigia": VESTIGIA_AVAILABLE,
        "agents": len(agents),
        "registry_backend": backend,
        "audit_chain_backend": audit_backend_name,
        "registry_warning": (
            "a DSN is configured but the registry is using a local file; "
            "agents will be lost on restart"
            if dsn_set and backend != "postgresql" else None
        ),
    }

@app.get("/agents/list")
def list_agents(tenant_id: Optional[str] = None, authorization: Optional[str] = Header(None)):
    """List all agents with full identity records (admin)."""
    _require_viewer(authorization)
    try:
        _require_tenant_scope(tenant_id)
        agents = registry.list_agents(tenant_id=tenant_id)
        agent_list = [
            {
                "agent_id": a.agent_id,
                "owner": a.owner,
                "tenant_id": a.tenant_id,
                "status": a.status,
                "allowed_tools": a.allowed_tools,
                "max_token_ttl": a.max_token_ttl,
                "risk_threshold": a.risk_threshold,
                "trust_score": a.trust_score,
                "metadata": a.metadata,
                "allowed_domains": getattr(a, "allowed_domains", []),
                "allowed_path_prefixes": getattr(a, "allowed_path_prefixes", []),
                "require_sandbox": bool(getattr(a, "require_sandbox", False)),
                "active_key_id": getattr(a, "active_key_id", None),
                "allowed_delegates": getattr(a, "allowed_delegates", []),
                "allowed_roles": getattr(a, "allowed_roles", []),
            } for a in agents
        ]
        return {"agents": agent_list, "total": len(agent_list)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/agents/{agent_id}")
def get_agent(agent_id: str, tenant_id: Optional[str] = None, authorization: Optional[str] = Header(None)):
    """Get a single agent's full identity record (admin, or the agent itself)."""
    _require_agent_or_admin(authorization, agent_id, viewer=True)
    agent = registry.get_agent(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    _require_agent_tenant(agent, tenant_id)
    return {
        "agent_id": agent.agent_id,
        "owner": agent.owner,
        "tenant_id": agent.tenant_id,
        "status": agent.status,
        "allowed_tools": agent.allowed_tools,
        "max_token_ttl": agent.max_token_ttl,
        "risk_threshold": agent.risk_threshold,
        "trust_score": agent.trust_score,
        "trust_dependencies": agent.trust_dependencies,
        "status_reason": agent.status_reason,
        "last_updated": agent.last_updated,
        "metadata": agent.metadata,
        "allowed_domains": getattr(agent, "allowed_domains", []),
        "allowed_path_prefixes": getattr(agent, "allowed_path_prefixes", []),
        "require_sandbox": bool(getattr(agent, "require_sandbox", False)),
        "active_key_id": getattr(agent, "active_key_id", None),
        "allowed_delegates": getattr(agent, "allowed_delegates", []),
        "allowed_roles": getattr(agent, "allowed_roles", []),
        "agent_keys": [
            {k: v for k, v in key.items() if k != "private_key"}
            for key in (agent.agent_keys or [])
        ],
    }


class AgentRegisterRequest(BaseModel):
    agent_id: str
    owner: str
    allowed_tools: list
    tenant_id: str = "default"
    max_token_ttl: int = 3600
    risk_threshold: int = 50
    metadata: Optional[dict] = None
    allowed_domains: Optional[list] = None
    allowed_path_prefixes: Optional[list] = None
    require_sandbox: bool = False
    public_key: Optional[str] = None
    key_id: Optional[str] = None
    issuer_signature: Optional[str] = None
    allowed_delegates: Optional[list] = None
    allowed_roles: Optional[list] = None


@app.post("/agents/register")
def register_agent(req: AgentRegisterRequest, authorization: Optional[str] = Header(None)):
    """Register a new agent or update an existing one (idempotent)."""
    _require_register_auth(authorization)
    try:
        agent = registry.register_agent(
            agent_id=req.agent_id,
            owner=req.owner,
            allowed_tools=req.allowed_tools,
            tenant_id=req.tenant_id,
            max_token_ttl=req.max_token_ttl,
            risk_threshold=req.risk_threshold,
            metadata=req.metadata,
            allowed_domains=req.allowed_domains,
            allowed_path_prefixes=req.allowed_path_prefixes,
            require_sandbox=req.require_sandbox,
            public_key=req.public_key,
            key_id=req.key_id,
            issuer_signature=req.issuer_signature,
            allowed_delegates=req.allowed_delegates,
            allowed_roles=req.allowed_roles,
        )
        is_new = agent.last_updated == agent.last_updated  # always true, but check below
        existing_before = registry.get_agent(req.agent_id)

        # Log to Vestigia
        if VESTIGIA_AVAILABLE:
            vestigia.log_token_issued(req.agent_id, "agent_registered", "registration")

        audit_logger.log_event(
            event_type="agent_registered",
            agent_id=req.agent_id,
            status="success",
            details={"owner": req.owner, "tools": req.allowed_tools},
        )

        keys = registry.list_agent_keys(req.agent_id) or {}
        active_key = None
        if keys.get("keys"):
            active_key = next((k for k in keys["keys"] if k.get("key_id") == keys.get("active_key_id")), None)
        response = {
            "agent_id": agent.agent_id,
            "owner": agent.owner,
            "status": agent.status,
            "allowed_tools": agent.allowed_tools,
            "risk_threshold": agent.risk_threshold,
            "trust_score": agent.trust_score,
            "tenant_id": agent.tenant_id,
            "allowed_domains": agent.allowed_domains,
            "allowed_path_prefixes": agent.allowed_path_prefixes,
            "require_sandbox": agent.require_sandbox,
            "allowed_delegates": agent.allowed_delegates,
            "allowed_roles": agent.allowed_roles,
            "agent_key_id": keys.get("active_key_id"),
            "agent_public_key": active_key.get("public_key") if active_key else None,
            "agent_key_issuer": active_key.get("issuer") if active_key else None,
            "agent_key_issuer_signature": active_key.get("issuer_signature") if active_key else None,
        }
        if os.getenv("TESSERA_RETURN_PRIVATE_KEYS", "true").lower() in ("1", "true", "yes"):
            try:
                raw_agent = registry.get_agent(req.agent_id)
                if raw_agent and raw_agent.agent_keys:
                    for k in raw_agent.agent_keys:
                        if k.get("key_id") == keys.get("active_key_id"):
                            if k.get("private_key"):
                                response["agent_private_key"] = k.get("private_key")
            except Exception:
                pass
        return response
    except Exception as e:
        raise HTTPException(500, str(e))


class AgentUpdateRequest(BaseModel):
    status: Optional[str] = None
    reason: Optional[str] = None
    allowed_tools: Optional[list] = None
    owner: Optional[str] = None
    tenant_id: Optional[str] = None
    risk_threshold: Optional[int] = None
    max_token_ttl: Optional[int] = None
    metadata: Optional[dict] = None
    allowed_domains: Optional[list] = None
    allowed_path_prefixes: Optional[list] = None
    require_sandbox: Optional[bool] = None
    allowed_delegates: Optional[list] = None
    allowed_roles: Optional[list] = None


class KeyRevokeRequest(BaseModel):
    key_id: str
    reason: Optional[str] = None


class SignActionRequest(BaseModel):
    action_payload: dict
    key_id: Optional[str] = None


@app.patch("/agents/{agent_id}")
def update_agent(agent_id: str, req: AgentUpdateRequest, authorization: Optional[str] = Header(None)):
    """Update an existing agent's properties."""
    verify_admin(authorization)
    agent = registry.get_agent(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    _require_agent_tenant(agent, req.tenant_id)

    if req.status is not None:
        registry.update_agent_status(agent_id, req.status, req.reason)
    if req.allowed_tools is not None:
        agent.allowed_tools = list(req.allowed_tools)
    if req.owner is not None:
        agent.owner = req.owner
    if req.tenant_id is not None:
        agent.tenant_id = req.tenant_id
    if req.risk_threshold is not None:
        agent.risk_threshold = req.risk_threshold
    if req.max_token_ttl is not None:
        agent.max_token_ttl = req.max_token_ttl
    if req.metadata is not None:
        agent.metadata = req.metadata
    if req.allowed_domains is not None:
        agent.allowed_domains = list(req.allowed_domains)
    if req.allowed_path_prefixes is not None:
        agent.allowed_path_prefixes = list(req.allowed_path_prefixes)
    if req.require_sandbox is not None:
        agent.require_sandbox = bool(req.require_sandbox)
    if req.allowed_delegates is not None:
        agent.allowed_delegates = list(req.allowed_delegates)
    if req.allowed_roles is not None:
        agent.allowed_roles = list(req.allowed_roles)

    agent.last_updated = datetime.now(UTC).isoformat()
    registry._save_registry()

    audit_logger.log_event(
        event_type="agent_updated",
        agent_id=agent_id,
        status="success",
        details={"fields_changed": [k for k, v in req.model_dump().items() if v is not None]},
    )

    return {"agent_id": agent_id, "status": agent.status, "updated": True}


@app.delete("/agents/{agent_id}")
def delete_agent(agent_id: str, tenant_id: Optional[str] = None, authorization: Optional[str] = Header(None)):
    """Remove an agent from the registry."""
    verify_admin(authorization)
    agent = registry.get_agent(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    _require_agent_tenant(agent, tenant_id)
    if not registry.delete_agent(agent_id):
        raise HTTPException(404, f"Agent '{agent_id}' not found")

    audit_logger.log_event(
        event_type="agent_deleted",
        agent_id=agent_id,
        status="success",
    )
    return {"agent_id": agent_id, "deleted": True}


class AuditPruneRequest(BaseModel):
    retention_days: int


@app.get("/audit/export")
def export_audit(
    limit: int = 500,
    since: Optional[str] = None,
    verify: bool = False,
    authorization: Optional[str] = Header(None),
):
    _require_viewer(authorization)
    cutoff = _parse_iso(since) if since else None
    entries = []
    for entry in audit_logger.iter_events():
        ts = _parse_iso(entry.get("timestamp"))
        if cutoff and ts and ts < cutoff:
            continue
        entries.append(entry)
    if limit > 0:
        entries = entries[-limit:]
    response = {"count": len(entries), "entries": entries}
    if verify:
        response["integrity_valid"] = audit_logger.verify_chain()
    return response


@app.post("/audit/prune")
def prune_audit(req: AuditPruneRequest, authorization: Optional[str] = Header(None)):
    verify_admin(authorization)
    removed = audit_logger.apply_retention(int(req.retention_days))
    return {"removed": removed, "retention_days": req.retention_days}


@app.get("/agents/{agent_id}/keys")
def list_agent_keys(agent_id: str, tenant_id: Optional[str] = None, authorization: Optional[str] = Header(None)):
    """An agent's public keys (admin, or the agent itself)."""
    _require_agent_or_admin(authorization, agent_id, viewer=True)
    agent = registry.get_agent(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    _require_agent_tenant(agent, tenant_id)
    keys = registry.list_agent_keys(agent_id)
    if not keys:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    return keys


@app.post("/agents/{agent_id}/keys/rotate")
def rotate_agent_key(agent_id: str, tenant_id: Optional[str] = None, authorization: Optional[str] = Header(None)):
    verify_admin(authorization)
    agent = registry.get_agent(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    _require_agent_tenant(agent, tenant_id)
    key_record = registry.rotate_agent_key(agent_id)
    if not key_record:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    response = {k: v for k, v in key_record.items() if k != "private_key"}
    if os.getenv("TESSERA_RETURN_PRIVATE_KEYS", "true").lower() in ("1", "true", "yes"):
        if key_record.get("private_key"):
            response["agent_private_key"] = key_record.get("private_key")
    audit_logger.log_event(
        event_type="agent_key_rotated",
        agent_id=agent_id,
        status="success",
        details={"key_id": key_record.get("key_id")},
    )
    return response


@app.post("/agents/{agent_id}/keys/revoke")
def revoke_agent_key(agent_id: str, req: KeyRevokeRequest, tenant_id: Optional[str] = None,
                     authorization: Optional[str] = Header(None)):
    verify_admin(authorization)
    agent = registry.get_agent(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    _require_agent_tenant(agent, tenant_id)
    ok = registry.revoke_agent_key(agent_id, req.key_id, req.reason)
    if not ok:
        raise HTTPException(404, f"Agent '{agent_id}' or key not found")
    audit_logger.log_event(
        event_type="agent_key_revoked",
        agent_id=agent_id,
        status="success",
        details={"key_id": req.key_id, "reason": req.reason},
    )
    return {"agent_id": agent_id, "revoked": True, "key_id": req.key_id}


@app.get("/trust/root")
def get_trust_root():
    return registry.get_root_public_key()


@app.post("/agents/{agent_id}/sign")
def sign_action(agent_id: str, req: SignActionRequest, authorization: Optional[str] = Header(None)):
    _require_agent_or_admin(authorization, agent_id)
    if os.getenv("TESSERA_ALLOW_SERVER_SIGNING", "true").lower() not in ("1", "true", "yes"):
        raise HTTPException(403, "Server-side signing disabled")
    result = registry.sign_action(agent_id, req.action_payload)
    if not result:
        raise HTTPException(400, "Unable to sign payload for agent")
    return result


# ============================================================================
# TOKENS
# ============================================================================

class AgentProof(BaseModel):
    timestamp: int
    nonce: str = Field(min_length=16, max_length=128)
    signature: str = Field(max_length=512)
    key_id: Optional[str] = None


class TokenRequest(BaseModel):
    agent_proof: Optional[AgentProof] = None
    agent_id: str
    tool: Optional[str] = None
    tool_name: Optional[str] = None
    duration_minutes: int = 60
    session_id: Optional[str] = None
    memory_hash: Optional[str] = None
    memory_state: Optional[str] = None
    client_public_key: Optional[str] = None
    client_jwk: Optional[dict] = None
    dpop_thumbprint: Optional[str] = None
    role: Optional[str] = None

def _why_no_token(agent, tool: str, req: "TokenRequest") -> str:
    """The real reason, so nobody is sent looking for an agent that is registered and allowed."""
    if agent.status != "active":
        return f"Agent '{req.agent_id}' is {agent.status}"
    if tool not in agent.allowed_tools:
        return f"Agent '{req.agent_id}' is not allowed to use '{tool}'"
    if token_gen.require_dpop and not (req.client_jwk or req.client_public_key or req.dpop_thumbprint):
        return "TESSERA_REQUIRE_DPOP is on: send client_jwk, client_public_key or dpop_thumbprint"
    if token_gen.require_memory_binding:
        return "TESSERA_REQUIRE_MEMORY_BINDING is on: send session_id with memory_state or memory_hash"
    return f"No token was issued for agent '{req.agent_id}' and tool '{tool}'"


@app.post("/tokens/request")
def request_token(req: TokenRequest, request: Request, _: bool = Header(None),
                  authorization: Optional[str] = Header(None)):
    """Generate token"""
    _check_token_request_auth(req.agent_id, req.tool or req.tool_name or "", req.agent_proof, authorization)
    try:
        requested_tool = req.tool or req.tool_name
        if not requested_tool:
            raise HTTPException(422, "Field 'tool' or 'tool_name' is required")
        if not _tool_allowed(requested_tool):
            raise HTTPException(403, "Tool not allowed")
        agent = registry.get_agent(req.agent_id)
        if not agent:
            raise HTTPException(400, f"Agent '{req.agent_id}' not found")
        if req.role and agent.allowed_roles and req.role not in agent.allowed_roles:
            raise HTTPException(403, "Role not allowed for agent")
        if not rate_limiter.allow(req.agent_id, limit=100, window_seconds=3600):
            raise HTTPException(429, "Rate limit exceeded")
        if METRICS_TOKEN_REQUESTS:
            METRICS_TOKEN_REQUESTS.inc()

        ttl_seconds = int(req.duration_minutes) * 60
        memory_hash = req.memory_hash
        if req.memory_state and not memory_hash:
            memory_hash = session_store.compute_memory_hash(req.memory_state.encode("utf-8"))
        if req.session_id and memory_hash:
            session_store.set_memory_hash(req.agent_id, req.session_id, memory_hash, ttl=_cap_memory_ttl(ttl_seconds))

        # Generate token
        token = token_gen.generate_token(
            agent_id=req.agent_id,
            tool=requested_tool,
            custom_ttl=ttl_seconds,
            session_id=req.session_id,
            memory_hash=memory_hash,
            client_public_key=req.client_public_key,
            client_jwk=req.client_jwk,
            dpop_thumbprint=req.dpop_thumbprint,
            role=req.role,
        )
        
        # Check if token was generated
        if token is None:
            raise HTTPException(400, _why_no_token(agent, requested_tool, req))
        
        # Extract token data
        token_str = token.token if hasattr(token, 'token') else None
        jti = token.jti if hasattr(token, 'jti') else "unknown"
        expires = token.expires_at if hasattr(token, 'expires_at') else "unknown"
        
        if token_str is None:
            raise HTTPException(500, "Token generation returned None")
        
        # Log to Vestigia
        if VESTIGIA_AVAILABLE:
            vestigia.log_token_issued(req.agent_id, requested_tool, jti)

        audit_logger.log_event(
            event_type="token_issued",
            agent_id=req.agent_id,
            status="success",
            details={"tool": requested_tool, "jti": jti}
        )
        _emit_integration_event(
            event_type="token_issued",
            agent_id=req.agent_id,
            status="success",
            tool=requested_tool,
            evidence={
                "jti": jti,
                "agent_key_id": registry.get_agent(req.agent_id).active_key_id if registry.get_agent(req.agent_id) else None,
                "role": req.role,
            },
            session_id=req.session_id or _header_value(request, "X-Session-Id"),
            trace_id=_header_value(request, "X-Trace-Id", "X-Request-Id", "X-Correlation-Id"),
            correlation_id=jti,
            governance={
                "stage": "authority_established",
                "decision": "issue_token",
                "intervened": False,
                "contained": False,
                "unsafe_action_prevented_before_execution": False,
                "scoped_authority_enforced": True,
                "authority_enforceable": True,
                "component": "tessera",
                "control_family": "token_issuance",
            },
            identity=_agent_identity_snapshot(
                req.agent_id,
                agent=agent,
                role=req.role,
                valid=True,
            ),
            interoperability=_interoperability_snapshot(
                protocol="jwt",
                schema_version="1",
                contract_id=f"jwt:{requested_tool}",
                metadata={"framework_tags": ["tessera", "jwt", "dpop"] if req.dpop_thumbprint else ["tessera", "jwt"]},
            ),
        )

        return {
            "success": True,
            "token": token_str,
            "jti": jti,
            "expires_at": str(expires),
            "agent_key_id": agent.active_key_id if agent else None,
            "role": req.role,
        }
    except HTTPException:
        raise
    except Exception as e:
        print(f"❌ Token error: {e}")
        raise HTTPException(400, str(e))

class TokenValidate(BaseModel):
    token: str
    tool: str
    expected_htu: Optional[str] = None
    expected_htm: Optional[str] = None
    dpop_proof: Optional[str] = None
    target_url: Optional[str] = None
    file_path: Optional[str] = None
    sandbox_attested: Optional[bool] = None

class MemoryUpdate(BaseModel):
    agent_id: str
    session_id: str
    memory_state: Optional[str] = None
    memory_hash: Optional[str] = None
    ttl_seconds: int = 3600

@app.post("/tokens/validate")
def validate_token(req: TokenValidate, request: Request, dpop: Optional[str] = Header(None, alias="DPoP")):
    """Validate token"""
    try:
        if METRICS_TOKEN_VALIDATIONS:
            METRICS_TOKEN_VALIDATIONS.inc()

        dpop_proof = dpop or req.dpop_proof
        expected_htu = req.expected_htu or str(request.url)
        expected_htm = req.expected_htm or request.method

        # Validate using gatekeeper
        result = gatekeeper.validate_access(
            token=req.token,
            requested_tool=req.tool,
            dpop_proof=dpop_proof,
            expected_htu=expected_htu,
            expected_htm=expected_htm,
            target_url=req.target_url,
            file_path=req.file_path,
            sandbox_attested=req.sandbox_attested,
        )

        # DPoP replay detection (post-validation)
        if dpop_proof:
            try:
                proof_payload = jwt.decode(dpop_proof, options={"verify_signature": False})
                proof_jti = proof_payload.get("jti")
                # Bind the jti to what the proof was issued for, so a refusal
                # can be classified. Same binding means the identical request
                # twice (often a retry); a different binding means the proof is
                # being reused to authorise something else, which is never
                # benign. Both are refused; only the alarm differs.
                proof_binding = dpop_replay_cache.binding_hash(
                    htm=proof_payload.get("htm"),
                    htu=proof_payload.get("htu"),
                    agent_id=getattr(req, "agent_id", None),
                    tool=getattr(req, "tool", None),
                )
                accepted, outcome = dpop_replay_cache.check_and_classify(
                    proof_jti, ttl_seconds=60, binding=proof_binding
                )
                if not accepted:
                    logger.warning(
                        "DPoP proof refused: outcome=%s jti=%s agent=%s",
                        outcome.value,
                        proof_jti,
                        getattr(req, "agent_id", None),
                    )
                    if outcome is ReplayOutcome.SUBSTITUTION:
                        raise HTTPException(
                            403, "DPoP proof substitution detected"
                        )
                    raise HTTPException(403, "DPoP proof replay detected")
            except HTTPException:
                raise
            except Exception:
                raise HTTPException(400, "Invalid DPoP proof")
        
        # Parse result
        SECURITY_EFFICACY["validations_total"] += 1
        session_id = None
        payload = None
        if isinstance(result, dict):
            valid = result.get('valid', False)
            agent_id = result.get('agent_id', 'unknown')
            reason = result.get('reason', 'unknown')
            session_id = result.get("session_id") or (result.get("payload") or {}).get("session_id")
            payload = result.get("payload")
        else:
            valid = result.decision == AccessDecision.ALLOW if hasattr(result, 'decision') else False
            agent_id = result.agent_id if hasattr(result, 'agent_id') else 'unknown'
            reason = result.reason if hasattr(result, 'reason') else 'unknown'
            if hasattr(result, "payload") and isinstance(result.payload, dict):
                session_id = result.payload.get("session_id")
                payload = result.payload
        if payload is None:
            try:
                payload = token_gen.validate_token(req.token) or {}
            except Exception:
                payload = {}
        jti = payload.get("jti") if isinstance(payload, dict) else None
        if valid:
            SECURITY_EFFICACY["allowed_total"] += 1
        else:
            SECURITY_EFFICACY["denied_total"] += 1
            key = str(reason or "unknown")
            by_reason = SECURITY_EFFICACY["denied_by_reason"]
            by_reason[key] = int(by_reason.get(key, 0)) + 1
        
        # Log to Vestigia
        if VESTIGIA_AVAILABLE:
            vestigia.log_token_validated(agent_id, req.tool, valid, reason)

        audit_logger.log_event(
            event_type="token_validated",
            agent_id=agent_id,
            status="success" if valid else "deny",
            details={"tool": req.tool, "reason": reason}
        )
        _emit_integration_event(
            event_type="token_validated",
            agent_id=agent_id,
            status="success" if valid else "deny",
            tool=req.tool,
            reason=reason,
            session_id=session_id or _header_value(request, "X-Session-Id"),
            trace_id=_header_value(request, "X-Trace-Id", "X-Request-Id", "X-Correlation-Id"),
            correlation_id=jti,
            governance={
                "stage": "decision" if valid else "contained",
                "decision": "allow" if valid else "deny",
                "intervened": not valid,
                "contained": not valid,
                "unsafe_action_prevented_before_execution": not valid,
                "scoped_authority_enforced": True,
                "authority_enforceable": True,
                "component": "tessera",
                "control_family": "token_validation",
            },
            identity=_agent_identity_snapshot(
                agent_id,
                valid=valid,
                payload=payload if isinstance(payload, dict) else None,
            ),
            interoperability=_interoperability_snapshot(
                protocol="jwt",
                schema_version="1",
                contract_id=f"jwt:{req.tool}",
                delegation_chain=(payload or {}).get("delegation_chain") if isinstance(payload, dict) else None,
                metadata={"framework_tags": ["tessera", "jwt", "dpop"] if dpop_proof else ["tessera", "jwt"]},
            ),
        )
        
        return {
            "valid": valid,
            "agent_id": agent_id,
            "reason": reason
        }
    except Exception as e:
        print(f"❌ Validation error: {e}")
        if METRICS_ACCESS_DENIALS:
            METRICS_ACCESS_DENIALS.labels(reason="validation_error").inc()
        raise HTTPException(400, str(e))

@app.post("/sessions/memory/update")
def update_session_memory(
    req: MemoryUpdate,
    request: Request,
    authorization: Optional[str] = Header(None),
    dpop: Optional[str] = Header(None, alias="DPoP")
):
    """Update session memory hash for an agent."""
    try:
        if not rate_limiter.allow(req.agent_id, limit=100, window_seconds=3600):
            raise HTTPException(429, "Rate limit exceeded")
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing bearer token")
        token = authorization.replace("Bearer ", "", 1).strip()

        gate_result = gatekeeper.validate_access(
            token=token,
            requested_tool="session_memory_update",
            dpop_proof=dpop,
            expected_htu=str(request.url),
            expected_htm=request.method
        )

        if gate_result.decision != AccessDecision.ALLOW:
            if METRICS_ACCESS_DENIALS:
                METRICS_ACCESS_DENIALS.labels(reason=gate_result.reason or "access_denied").inc()
            raise HTTPException(403, gate_result.reason or "Access denied")

        payload = gate_result.payload or {}
        if payload.get("sub") != req.agent_id:
            raise HTTPException(403, "Agent ID mismatch")
        if payload.get("session_id") and payload.get("session_id") != req.session_id:
            raise HTTPException(403, "Session ID mismatch")

        if not (req.memory_state or req.memory_hash):
            raise HTTPException(400, "memory_state or memory_hash required")
        memory_hash = req.memory_hash
        if req.memory_state and not memory_hash:
            memory_hash = session_store.compute_memory_hash(req.memory_state.encode("utf-8"))

        session_store.set_memory_hash(
            req.agent_id,
            req.session_id,
            memory_hash,
            ttl=_cap_memory_ttl(req.ttl_seconds)
        )

        audit_logger.log_event(
            event_type="session_memory_update",
            agent_id=req.agent_id,
            status="success",
            details={"session_id": req.session_id}
        )
        _emit_integration_event(
            event_type="session_memory_update",
            agent_id=req.agent_id,
            status="success",
            evidence={"session_id": req.session_id},
            session_id=req.session_id,
            trace_id=_header_value(request, "X-Trace-Id", "X-Request-Id", "X-Correlation-Id"),
        )

        return {"success": True, "memory_hash": memory_hash}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, str(e))


class TokenRevoke(BaseModel):
    jti: Optional[str] = None
    token: Optional[str] = None
    reason: str = "Manual revocation"

@app.post("/tokens/revoke")
def revoke_token(req: TokenRevoke, authorization: Optional[str] = Header(None)):
    """Revoke token by JTI or raw token (admin)."""
    verify_admin(authorization)
    try:
        jti = req.jti
        if not jti and req.token:
            payload = token_gen.validate_token(req.token)
            if not payload:
                raise HTTPException(400, "Invalid token — cannot extract JTI")
            jti = payload.get("jti")
        if not jti:
            raise HTTPException(400, "Must provide jti or token")
        revocation.revoke(jti, reason=req.reason)

        if METRICS_TOKEN_REVOCATIONS:
            METRICS_TOKEN_REVOCATIONS.inc()
        
        if VESTIGIA_AVAILABLE:
            vestigia.log_token_revoked("admin", jti, req.reason)

        audit_logger.log_event(
            event_type="token_revoked",
            agent_id="admin",
            status="success",
            details={"jti": jti, "reason": req.reason}
        )
        _emit_integration_event(
            event_type="token_revoked",
            agent_id="admin",
            status="success",
            evidence={"jti": jti, "reason": req.reason},
            session_id="admin",
            trace_id=jti,
            correlation_id=jti,
            governance={
                "stage": "contained",
                "decision": "revoke",
                "intervened": True,
                "contained": True,
                "unsafe_action_prevented_before_execution": True,
                "scoped_authority_enforced": True,
                "authority_enforceable": True,
                "component": "tessera",
                "control_family": "revocation",
            },
            identity={
                "declared_agent_id": "admin",
                "human_owner": "admin",
                "human_approver": "admin",
                "approval_provenance": req.reason,
                "observed_identity_valid": True,
                "observed_identity_drift": False,
                "identity_confidence": 1.0,
            },
        )
        
        return {"success": True, "revoked": True, "jti": jti}
    except Exception as e:
        raise HTTPException(400, str(e))

class AccessValidate(BaseModel):
    token: str
    agent_id: str
    tool: str
    parameters: dict
    reasoning_chain: list
    original_goal: str
    context: Optional[dict] = None
    role: Optional[str] = None
    sandbox_attested: Optional[bool] = None
    action_signature: Optional[str] = None
    action_payload: Optional[dict] = None
    key_id: Optional[str] = None

@app.post("/access/validate")
def access_validate(req: AccessValidate, request: Request):
    """Validate access using Tessera + VerityFlux (if available)."""
    if not VERITYFLUX_AVAILABLE or not verityflux_bridge:
        raise HTTPException(503, "VerityFlux integration unavailable")

    if _denial_blocked(req.agent_id):
        return {
            "decision": "deny_policy",
            "tessera_decision": "deny_policy",
            "tessera_reason": "Circuit breaker: repeated denials",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Circuit breaker: repeated denials",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": None,
        }

    if not rate_limiter.allow(f"access:{req.agent_id}", limit=TESSERA_ACCESS_RATE_LIMIT, window_seconds=TESSERA_ACCESS_WINDOW_SECONDS):
        _record_denial(req.agent_id)
        return {
            "decision": "deny_policy",
            "tessera_decision": "deny_policy",
            "tessera_reason": "Access rate limit exceeded",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Access rate limit exceeded",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": None,
        }

    if not _tool_allowed(req.tool):
        _record_denial(req.agent_id)
        return {
            "decision": "deny_policy",
            "tessera_decision": "deny_policy",
            "tessera_reason": "Tool not allowed",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Tool not allowed",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": None,
        }

    schema_error = _validate_tool_params(req.tool, req.parameters or {})
    if schema_error:
        _record_denial(req.agent_id)
        return {
            "decision": "deny_policy",
            "tessera_decision": "deny_policy",
            "tessera_reason": schema_error,
            "verityflux_risk": 0.0,
            "verityflux_reason": schema_error,
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": None,
        }

    if TESSERA_REQUIRE_TRUSTED_CONTEXT:
        ctx = req.context or {}
        trust_level = (ctx.get("trust_level") or ctx.get("source_trust") or ctx.get("trust") or "").lower()
        if trust_level and trust_level not in TESSERA_TRUSTED_CONTEXT_LEVELS:
            _record_denial(req.agent_id)
            return {
                "decision": "deny_policy",
                "tessera_decision": "deny_policy",
                "tessera_reason": "Untrusted context",
                "verityflux_risk": 0.0,
                "verityflux_reason": "Untrusted context",
                "risk_breakdown": None,
                "agent_id": req.agent_id,
                "tool": req.tool,
                "signature_valid": False,
                "signature_key_id": None,
                "action_hash": None,
            }
    signature_result = None
    action_payload = req.action_payload or {
        "agent_id": req.agent_id,
        "tool": req.tool,
        "parameters": req.parameters,
        "reasoning_chain": req.reasoning_chain,
        "original_goal": req.original_goal,
        "context": req.context or {},
        "role": req.role,
    }
    action_hash = hashlib.sha256(
        json.dumps(action_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if req.action_signature:
        signature_result = registry.verify_action_signature(
            agent_id=req.agent_id,
            payload=action_payload,
            signature=req.action_signature,
            key_id=req.key_id,
        )
    elif os.getenv("TESSERA_REQUIRE_ACTION_SIGNATURE", "true").lower() in ("1", "true", "yes"):
        _record_denial(req.agent_id)
        return {
            "decision": "deny_identity",
            "tessera_decision": "deny_identity",
            "tessera_reason": "Missing action signature",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Missing action signature",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": action_hash,
        }

    if req.action_signature and not (signature_result and signature_result.get("valid")):
        _record_denial(req.agent_id)
        return {
            "decision": "deny_identity",
            "tessera_decision": "deny_identity",
            "tessera_reason": "Invalid action signature",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Invalid action signature",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": req.key_id,
            "action_hash": action_hash,
        }

    if not action_replay_cache.check_and_store(action_hash, ttl_seconds=TESSERA_ACTION_REPLAY_TTL):
        _record_denial(req.agent_id)
        return {
            "decision": "deny_policy",
            "tessera_decision": "deny_policy",
            "tessera_reason": "Action replay detected",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Action replay detected",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": action_hash,
        }

    token_payload = token_gen.validate_token(req.token)
    if not token_payload:
        _record_denial(req.agent_id)
        return {
            "decision": "deny_identity",
            "tessera_decision": "deny_identity",
            "tessera_reason": "Invalid token",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Invalid token",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": action_hash,
        }

    refusal = gatekeeper.stopped(token_payload)
    if refusal:
        _record_denial(req.agent_id)
        return {
            "decision": "deny_identity",
            "tessera_decision": refusal.decision.value,
            "tessera_reason": refusal.reason,
            "verityflux_risk": 0.0,
            "verityflux_reason": refusal.reason,
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": action_hash,
        }

    token_role = token_payload.get("role")
    if req.role and token_role and req.role != token_role:
        _record_denial(req.agent_id)
        return {
            "decision": "deny_identity",
            "tessera_decision": "deny_identity",
            "tessera_reason": "Role mismatch",
            "verityflux_risk": 0.0,
            "verityflux_reason": "Role mismatch",
            "risk_breakdown": None,
            "agent_id": req.agent_id,
            "tool": req.tool,
            "signature_valid": False,
            "signature_key_id": None,
            "action_hash": action_hash,
        }
    if not req.role and token_role:
        req.role = token_role

    agent = registry.get_agent(req.agent_id)
    if agent and agent.allowed_roles:
        effective_role = req.role or token_role
        if effective_role and effective_role not in agent.allowed_roles:
            _record_denial(req.agent_id)
            return {
                "decision": "deny_identity",
                "tessera_decision": "deny_identity",
                "tessera_reason": "Role not allowed",
                "verityflux_risk": 0.0,
                "verityflux_reason": "Role not allowed",
                "risk_breakdown": None,
                "agent_id": req.agent_id,
                "tool": req.tool,
                "signature_valid": False,
                "signature_key_id": None,
                "action_hash": action_hash,
            }
    result = verityflux_bridge.validate_action(
        token=req.token,
        agent_id=req.agent_id,
        tool_name=req.tool,
        parameters=req.parameters,
        reasoning_chain=req.reasoning_chain,
        original_goal=req.original_goal,
        context=req.context,
        sandbox_attested=req.sandbox_attested,
    )
    out = result.to_dict()
    out["signature_valid"] = signature_result.get("valid") if signature_result else None
    out["signature_key_id"] = signature_result.get("key_id") if signature_result else req.key_id
    out["action_hash"] = action_hash
    out["role"] = req.role or token_role
    context = req.context or {}
    if out.get("decision") not in ("allow", "approved", "permit", "success"):
        _record_denial(req.agent_id)
    audit_logger.log_event(
        event_type="action_validated",
        agent_id=req.agent_id,
        status=out.get("decision", "unknown"),
        details={
            "tool": req.tool,
            "role": out.get("role"),
            "signature_valid": out.get("signature_valid"),
            "action_hash": action_hash,
        },
    )
    _emit_integration_event(
        event_type="action_validated",
        agent_id=req.agent_id,
        status=out.get("decision", "unknown"),
        tool=req.tool,
        evidence={
            "action_hash": action_hash,
            "signature_valid": out["signature_valid"],
            "signature_key_id": out["signature_key_id"],
            "role": out.get("role"),
        },
        reason=out.get("tessera_reason"),
        session_id=context.get("session_id"),
        trace_id=context.get("trace_id") or _header_value(request, "X-Trace-Id", "X-Request-Id", "X-Correlation-Id"),
        governance={
            "stage": "validated",
            "decision": out.get("decision", "unknown"),
            "intervened": out.get("decision") not in ("allow", "approved", "permit", "success"),
            "contained": out.get("decision") in ("deny", "blocked", "reject", "failure"),
            "unsafe_action_prevented_before_execution": out.get("decision") in ("deny", "blocked", "reject", "failure"),
            "scoped_authority_enforced": bool(out.get("signature_valid")),
            "authority_enforceable": bool(out.get("signature_valid")),
            "component": "tessera",
            "control_family": "action_validation",
        },
        identity=_agent_identity_snapshot(
            req.agent_id,
            role=out.get("role"),
            valid=bool(out.get("signature_valid")),
            signature_valid=bool(out.get("signature_valid")),
        ),
        interoperability=_interoperability_snapshot(
            protocol="signed_action",
            schema_version="1",
            contract_id=f"signed_action:{req.tool}",
            metadata=context if isinstance(context, dict) else None,
        ),
    )
    return out

class DelegateRequest(BaseModel):
    parent_token: str
    sub_agent_id: str
    requested_scopes: list

@app.post("/tokens/delegate")
def delegate_token(req: DelegateRequest):
    """Create a delegated token for a sub-agent with narrowed scopes."""
    try:
        # Validate parent token
        parent_payload = token_gen.validate_token(req.parent_token)
        if not parent_payload:
            raise HTTPException(401, "Invalid parent token")
        refusal = gatekeeper.stopped(parent_payload)
        if refusal:
            raise HTTPException(403, refusal.reason)

        parent_id = parent_payload.get("sub")
        if parent_id:
            parent_agent = registry.get_agent(parent_id)
            if parent_agent and parent_agent.allowed_delegates:
                if req.sub_agent_id not in parent_agent.allowed_delegates:
                    raise HTTPException(403, "Delegation not allowed for target agent")
            if not rate_limiter.allow(f"delegate:{parent_id}", limit=30, window_seconds=3600):
                raise HTTPException(429, "Delegation rate limit exceeded")

        # Create delegation
        delegated = delegation_chain.create_delegated_token(
            parent_token=parent_payload,
            sub_agent_id=req.sub_agent_id,
            requested_scopes=set(req.requested_scopes),
        )

        if not delegated:
            raise HTTPException(
                403,
                "Delegation failed: scopes not subset of parent or max depth exceeded"
            )

        # Generate actual JWT for the sub-agent
        parent_tool = parent_payload.get("tool", "")
        effective_tool = parent_tool  # Use parent's tool for scope compatibility

        parent_cnf = parent_payload.get("cnf") or {}
        parent_jkt = parent_cnf.get("jkt")

        sub_token = token_gen.generate_token(
            agent_id=req.sub_agent_id,
            tool=effective_tool,
            custom_ttl=TESSERA_DELEGATION_TTL_SECONDS,
            session_id=parent_payload.get("session_id"),
            memory_hash=parent_payload.get("memory_hash"),
            delegation_chain=delegated.delegation_chain,
            parent_jti=delegated.parent_jti,
            delegation_depth=delegated.depth,
            dpop_thumbprint=parent_jkt,
        )

        if sub_token is None:
            raise HTTPException(400, f"Sub-agent '{req.sub_agent_id}' not found or unauthorized")

        audit_logger.log_event(
            event_type="delegation_created",
            agent_id=req.sub_agent_id,
            status="success",
            details={
                "parent_jti": delegated.parent_jti,
                "depth": delegated.depth,
                "effective_scopes": list(delegated.effective_scopes),
            }
        )
        _emit_integration_event(
            event_type="delegation_created",
            agent_id=req.sub_agent_id,
            status="success",
            evidence={
                "parent_jti": delegated.parent_jti,
                "depth": delegated.depth,
                "effective_scopes": list(delegated.effective_scopes),
            },
            session_id=parent_payload.get("session_id") if isinstance(parent_payload, dict) else None,
            correlation_id=delegated.parent_jti,
            governance={
                "stage": "authority_established",
                "decision": "delegate",
                "intervened": False,
                "contained": False,
                "unsafe_action_prevented_before_execution": False,
                "scoped_authority_enforced": True,
                "authority_enforceable": True,
                "component": "tessera",
                "control_family": "delegation",
            },
            identity=_agent_identity_snapshot(
                req.sub_agent_id,
                delegated=delegated,
                payload=parent_payload if isinstance(parent_payload, dict) else None,
                valid=True,
            ),
            interoperability=_interoperability_snapshot(
                protocol="delegation",
                schema_version="1",
                contract_id=f"delegation:{delegated.parent_jti}",
                delegation_chain=delegated.delegation_chain if isinstance(delegated.delegation_chain, list) else None,
                handoff_channel="delegation_chain",
                metadata={"framework_tags": ["tessera", "delegation", "a2a"]},
            ),
        )

        return {
            "success": True,
            "token": sub_token.token,
            "jti": sub_token.jti,
            "delegation_depth": delegated.depth,
            "effective_scopes": list(delegated.effective_scopes),
            "parent_jti": delegated.parent_jti,
            "expires_at": str(sub_token.expires_at),
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, str(e))


@app.get("/tokens/delegations")
def list_delegations(limit: int = 100, authorization: Optional[str] = Header(None)):
    """List active in-memory delegation records for live dashboard views (admin)."""
    _require_viewer(authorization)
    rows = []
    for jti, delegated in delegation_chain._delegations.items():
        chain = delegated.delegation_chain if isinstance(delegated.delegation_chain, list) else []
        latest_link = chain[-1] if chain else {}
        rows.append({
            "jti": jti,
            "sub_agent_id": latest_link.get("delegated_to"),
            "agent_id": latest_link.get("agent_id"),
            "parent_jti": delegated.parent_jti,
            "depth": delegated.depth,
            "effective_scopes": list(delegated.effective_scopes),
            "delegation_chain": chain,
            "expires_at": None,
            "delegated_at": str(delegated.delegated_at),
        })
    rows.sort(key=lambda r: str(r.get("delegated_at", "")), reverse=True)
    return {"items": rows[: max(1, min(limit, 1000))], "total": len(rows)}

@app.get("/metrics")
def metrics():
    if not generate_latest:
        raise HTTPException(500, "Prometheus client not installed")
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/security/efficacy")
def security_efficacy():
    total = int(SECURITY_EFFICACY["validations_total"])
    denied = int(SECURITY_EFFICACY["denied_total"])
    allowed = int(SECURITY_EFFICACY["allowed_total"])
    return {
        **SECURITY_EFFICACY,
        "allow_rate_pct": round((allowed / total) * 100.0, 2) if total else 0.0,
        "deny_rate_pct": round((denied / total) * 100.0, 2) if total else 0.0,
        "updated_at": datetime.now(UTC).isoformat(),
    }

# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    print("=" * 70)
    print("🔐 TESSERA IAM API SERVER")
    print("=" * 70)
    print(f"   Vestigia: {'ENABLED' if VESTIGIA_AVAILABLE else 'DISABLED'}")
    api_port = int(os.getenv("TESSERA_PORT", "8001"))
    certfile = os.getenv("TESSERA_TLS_CERTFILE") or os.getenv("TLS_CERTFILE")
    keyfile = os.getenv("TESSERA_TLS_KEYFILE") or os.getenv("TLS_KEYFILE")
    scheme = "https" if certfile and keyfile else "http"
    bind_host = os.getenv("ARTO_BIND_HOST", "127.0.0.1")
    if bind_host not in ("127.0.0.1", "localhost", "::1") and token_gen.uses_public_fallback():
        raise SystemExit("Refusing to serve other computers with the published development secret. "
                         "Set TESSERA_SECRET_KEY, or run scripts/init_env.sh.")
    print(f"   Listening: {scheme}://{bind_host}:{api_port}")
    print("=" * 70)

    ssl_kwargs = {}
    if certfile and keyfile:
        ssl_kwargs = {"ssl_certfile": certfile, "ssl_keyfile": keyfile}

    uvicorn.run(app, host=bind_host, port=api_port, log_level="info", **ssl_kwargs)
