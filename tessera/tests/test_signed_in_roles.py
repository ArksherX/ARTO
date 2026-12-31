"""A person signed in to the console: an admin can change things, anyone else can only look."""

import time

import jwt
import pytest
from fastapi.testclient import TestClient

import api_server

SECRET = "signed-in-roles-test-secret-32-bytes-min"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.setenv("TESSERA_REQUIRE_REGISTRATION_AUTH", "true")
    monkeypatch.delenv("ARTO_SESSION_JWT_SECRET", raising=False)
    return TestClient(api_server.app)


def as_(role, secret=SECRET, left=600, **claims):
    body = {"sub": "user-1", "role": role, "exp": int(time.time()) + left, **claims}
    return {"Authorization": "Bearer " + jwt.encode({k: v for k, v in body.items() if v is not None}, secret, algorithm="HS256")}


CHANGES = [
    ("POST", "/agents/register", {"agent_id": "roles-agent", "owner": "o", "allowed_tools": ["read_file"]}),
    ("PATCH", "/agents/nobody", {"status": "suspended"}),
    ("DELETE", "/agents/nobody", None),
    ("POST", "/agents/nobody/keys/rotate", None),
    ("POST", "/tokens/revoke", {"jti": "x", "reason": "r"}),
    ("POST", "/audit/prune", {"retention_days": 9999}),
]


@pytest.mark.parametrize("path", ["/agents/list", "/audit/export", "/tokens/delegations"])
def test_anyone_signed_in_can_look(client, path):
    assert client.get(path, headers=as_("analyst")).status_code == 200
    assert client.get(path, headers=as_("admin")).status_code == 200
    assert client.get(path).status_code == 401


@pytest.mark.parametrize("method,path,body", CHANGES)
def test_only_an_admin_can_change_things(client, method, path, body):
    refused = client.request(method, path, json=body, headers=as_("analyst"))
    assert refused.status_code == 403, refused.text
    assert client.request(method, path, json=body, headers=as_("admin")).status_code not in (401, 403)


def test_an_analyst_cannot_get_a_token_for_an_agent(client):
    assert client.post("/tokens/request", json={"agent_id": "nobody", "tool": "read_file"}, headers=as_("analyst")).status_code == 401


@pytest.mark.parametrize("headers", [
    as_("admin", token_use="refresh"),  # only good for getting a new sign-in
    as_("admin", left=-5),
    as_("admin", exp=None),
    as_("admin", secret="somebody-elses-secret-of-32-bytes-min"),
])
def test_what_is_not_a_sign_in(client, headers):
    assert client.get("/agents/list", headers=headers).status_code == 403
    assert client.delete("/agents/nobody", headers=headers).status_code == 403
