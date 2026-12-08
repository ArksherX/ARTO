"""
/tokens/request authenticates the agent by a signature from its own
registered Ed25519 key, never by sharing the admin key with every agent.
"""

import time

import pytest
from fastapi.testclient import TestClient

import api_server
from api_server import app
from tessera.agent_keys import generate_keypair, sign_token_request, verify_payload

AGENT = "proof-agent"
TOOL = "read_csv"


@pytest.fixture
def keys():
    _, private_pem, public_pem = generate_keypair()
    _, other_private, _ = generate_keypair()
    return private_pem, public_pem, other_private


@pytest.fixture
def client(monkeypatch, keys):
    _, public_pem, _ = keys
    monkeypatch.setenv("TESSERA_REQUIRE_AGENT_PROOF", "true")

    def verify(agent_id, payload, signature, key_id=None):
        if agent_id != AGENT:
            return {"valid": False, "reason": "agent_not_found"}
        return {"valid": verify_payload(public_pem, payload, signature)}

    monkeypatch.setattr(api_server.registry, "verify_action_signature", verify)
    monkeypatch.setattr(api_server, "_agent_proof_nonces", None)
    return TestClient(app)


def _request(client, proof=None, headers=None, agent=AGENT):
    body = {"agent_id": agent, "tool": TOOL}
    if proof is not None:
        body["agent_proof"] = proof
    return client.post("/tokens/request", json=body, headers=headers or {})


def _auth_rejected(resp):
    return resp.status_code == 401


def test_missing_proof_rejected(client):
    assert _auth_rejected(_request(client))


def test_valid_proof_passes_auth(client, keys):
    resp = _request(client, sign_token_request(keys[0], AGENT, TOOL))
    assert not _auth_rejected(resp), resp.text


def test_proof_signed_with_another_key_rejected(client, keys):
    assert _auth_rejected(_request(client, sign_token_request(keys[2], AGENT, TOOL)))


def test_proof_for_a_different_tool_rejected(client, keys):
    proof = sign_token_request(keys[0], AGENT, "delete_all")
    assert _auth_rejected(_request(client, proof))


def test_proof_cannot_be_replayed(client, keys):
    proof = sign_token_request(keys[0], AGENT, TOOL)
    assert not _auth_rejected(_request(client, proof))
    assert _auth_rejected(_request(client, proof))


def test_expired_proof_rejected(client, keys, monkeypatch):
    proof = sign_token_request(keys[0], AGENT, TOOL)
    monkeypatch.setattr(api_server.time, "time", lambda: proof["timestamp"] + 3600)
    assert _auth_rejected(_request(client, proof))


def test_admin_can_request_without_proof(client):
    resp = _request(client, headers={"Authorization": f"Bearer {api_server.ADMIN_KEY}"})
    assert not _auth_rejected(resp)


def test_proof_not_required_in_dev_by_default(monkeypatch):
    monkeypatch.delenv("TESSERA_REQUIRE_AGENT_PROOF", raising=False)
    monkeypatch.delenv("TESSERA_REQUIRE_REGISTRATION_AUTH", raising=False)
    if api_server._strict_prod_mode():
        pytest.skip("suite running in production mode")
    resp = TestClient(app).post("/tokens/request", json={"agent_id": AGENT, "tool": TOOL})
    assert resp.status_code != 401


def test_register_requires_admin_when_enforced(monkeypatch):
    monkeypatch.setenv("TESSERA_REQUIRE_REGISTRATION_AUTH", "true")
    resp = TestClient(app).post("/agents/register", json={"agent_id": "x", "owner": "o", "allowed_tools": ["read_csv"]})
    assert resp.status_code == 401


def test_sdk_attaches_a_verifiable_proof(monkeypatch, keys):
    import tessera_client
    from tessera.agent_keys import token_request_payload

    private_pem, public_pem, _ = keys
    sent = {}

    class Resp:
        status_code = 200
        def json(self):
            return {"token": "t", "expires_at": "2099-01-01T00:00:00"}
        def raise_for_status(self):
            pass

    def fake_post(url, json=None, headers=None, **kw):
        sent["body"] = json
        return Resp()

    monkeypatch.setattr(tessera_client.requests, "post", fake_post)
    client = tessera_client.TesseraClient("http://tessera", "unused", AGENT, agent_private_key_pem=private_pem)
    try:
        client.request_token(TOOL)
    except Exception:
        pass
    proof = sent["body"]["agent_proof"]
    payload = token_request_payload(AGENT, TOOL, proof["timestamp"], proof["nonce"])
    assert verify_payload(public_pem, payload, proof["signature"])


@pytest.mark.parametrize("marker", [("TESSERA_ENV", "production"), ("MLRT_MODE", "prod"), ("SUITE_STRICT_MODE", "true")])
def test_any_production_marker_closes_registration_and_token_minting(monkeypatch, marker):
    """Setting only TESSERA_ENV=production used to leave both open (they keyed off strict mode alone)."""
    for name in ("TESSERA_ENV", "MLRT_MODE", "MODE", "SUITE_STRICT_MODE",
                 "TESSERA_REQUIRE_REGISTRATION_AUTH", "TESSERA_REQUIRE_AGENT_PROOF"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(*marker)
    c = TestClient(app)
    reg = c.post("/agents/register", json={"agent_id": "x", "owner": "o", "allowed_tools": ["read_csv"]})
    assert reg.status_code == 401
    tok = c.post("/tokens/request", json={"agent_id": AGENT, "tool": TOOL})
    assert tok.status_code == 401 and "agent_proof" in tok.text
