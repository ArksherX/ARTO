"""
Every Tessera route that changes state must authenticate its caller.

The deployed server (api_server.py) once shipped token revocation, agent
update/delete, key rotation/revocation and server-side signing with no auth
at all -- anyone who could reach Tessera could revoke any token or sign as
any agent. This audit fails CI if a write route appears without a real auth
check, unless it is on CONDITIONAL with a stated reason.
"""

import inspect

import pytest
from fastapi.testclient import TestClient

import api_server
from api_server import app

AUTH_MARKERS = (
    "verify_admin(",
    "_require_agent_or_admin(",
    "validate_token(",
    "gatekeeper.validate_access(",
)

# Write routes whose auth is conditional by design. Each needs a reason.
CONDITIONAL = {
    # Operators register agents: admin required in production mode (or when
    # TESSERA_REQUIRE_REGISTRATION_AUTH is set); open in dev for the demo flow.
    "/agents/register": "_require_register_auth(",
    # An agent proves it holds its registered Ed25519 key (agent_proof), or the
    # caller is admin. Required in production mode / TESSERA_REQUIRE_AGENT_PROOF.
    "/tokens/request": "_check_token_request_auth(",
}

ADMIN_ONLY = [
    ("patch", "/agents/agent-x", {"description": "x"}),
    ("delete", "/agents/agent-x", None),
    ("post", "/agents/agent-x/keys/rotate", None),
    ("post", "/agents/agent-x/keys/revoke", {"key_id": "k-1", "reason": "x"}),
    ("post", "/tokens/revoke", {"jti": "j-1", "reason": "x"}),
    # Reading who the agents are, what they may do and who they delegate to is not public either.
    ("get", "/agents/list", None),
    ("get", "/agents/agent-x", None),
    ("get", "/agents/agent-x/keys", None),
    ("get", "/tokens/delegations", None),
]


def _write_routes():
    for r in app.routes:
        methods = (getattr(r, "methods", None) or set()) & {"POST", "PUT", "PATCH", "DELETE"}
        if methods:
            yield r.path, inspect.getsource(r.endpoint)


def test_every_write_route_authenticates():
    unguarded = []
    for path, src in _write_routes():
        if path in CONDITIONAL:
            assert CONDITIONAL[path] in src, f"{path} lost its conditional auth check"
            continue
        if not any(marker in src for marker in AUTH_MARKERS):
            unguarded.append(path)
    assert not unguarded, (
        f"Write routes with no auth check: {unguarded}. Call verify_admin(authorization) "
        "or _require_agent_or_admin(...), or add the route to CONDITIONAL with a reason."
    )


@pytest.fixture
def client():
    return TestClient(app)


@pytest.mark.parametrize("method,path,body", ADMIN_ONLY)
def test_admin_routes_reject_missing_auth(client, method, path, body):
    resp = getattr(client, method)(path, **({"json": body} if body is not None else {}))
    assert resp.status_code == 401, f"{method.upper()} {path} -> {resp.status_code}"


@pytest.mark.parametrize("method,path,body", ADMIN_ONLY)
def test_admin_routes_reject_wrong_key(client, method, path, body):
    kwargs = {"headers": {"Authorization": "Bearer not-the-admin-key"}}
    if body is not None:
        kwargs["json"] = body
    resp = getattr(client, method)(path, **kwargs)
    assert resp.status_code == 403, f"{method.upper()} {path} -> {resp.status_code}"


def test_admin_key_passes_the_auth_check(client):
    headers = {"Authorization": f"Bearer {api_server.ADMIN_KEY}"}
    resp = client.delete("/agents/agent-does-not-exist", headers=headers)
    assert resp.status_code not in (401, 403)


def test_sign_rejects_missing_auth(client):
    resp = client.post("/agents/agent-a/sign", json={"action_payload": {"a": 1}})
    assert resp.status_code == 401


def test_sign_rejects_another_agents_token(client, monkeypatch):
    monkeypatch.setattr(api_server.token_gen, "validate_token", lambda t: {"sub": "agent-b", "jti": "j-b"})
    resp = client.post("/agents/agent-a/sign", json={"action_payload": {"a": 1}},
                       headers={"Authorization": "Bearer token-of-agent-b"})
    assert resp.status_code == 403


def test_sign_rejects_revoked_own_token(client, monkeypatch):
    monkeypatch.setattr(api_server.token_gen, "validate_token", lambda t: {"sub": "agent-a", "jti": "j-a"})
    monkeypatch.setattr(api_server.revocation, "is_revoked", lambda jti: True)
    resp = client.post("/agents/agent-a/sign", json={"action_payload": {"a": 1}},
                       headers={"Authorization": "Bearer token-of-agent-a"})
    assert resp.status_code == 403


def test_sign_accepts_agents_own_token(client, monkeypatch):
    monkeypatch.setattr(api_server.token_gen, "validate_token", lambda t: {"sub": "agent-a", "jti": "j-a"})
    monkeypatch.setattr(api_server.revocation, "is_revoked", lambda jti: False)
    resp = client.post("/agents/agent-a/sign", json={"action_payload": {"a": 1}},
                       headers={"Authorization": "Bearer token-of-agent-a"})
    assert resp.status_code not in (401, 403)


@pytest.mark.parametrize("provided", ["", " ", "tessera-demo-key-change-in-production"])
def test_no_admin_key_means_nobody_is_admin(client, monkeypatch, provided):
    monkeypatch.setattr(api_server, "ADMIN_KEY", "")
    resp = client.get("/agents/list", headers={"Authorization": f"Bearer {provided}"})
    assert resp.status_code in (401, 403)


def test_public_secret_is_recognised(monkeypatch):
    generator = type(api_server.token_gen)
    monkeypatch.setenv("TESSERA_SECRET_KEY", generator.DEV_FALLBACK_SECRET)
    assert generator.uses_public_fallback()
    monkeypatch.setenv("TESSERA_SECRET_KEY", "b" * 128)
    assert not generator.uses_public_fallback()
