"""
Tests for real JWT issuance from /api/v1/auth/login and /api/v1/auth/refresh.

Previously both endpoints returned the literal string "eyJ..." as the access
token. That string is not a JWT; it only "worked" because get_current_user()
falls back to a permissive branch granting admin to any bearer token outside
strict production mode. The practical effect was that no token carried real
identity or tenant claims, and refresh accepted absolutely anything.

These tests cover both modes:
  - No VERITYFLUX_JWT_SECRET configured -> nobody can sign in. Only with
    VERITYFLUX_DEV_AUTH=true, for tests, is a placeholder returned.
  - Secret configured -> a genuine signed JWT is minted, verified, and
    refresh enforces the signature.

In signed mode login also verifies credentials against core/user_store.py:
a provisioned user gets a token carrying their own id, tenant and role, and
unknown email, wrong password and disabled accounts all get the same 401.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import jwt as pyjwt

# >=32 bytes: below that, PyJWT emits InsecureKeyLengthWarning per RFC 7518 §3.2.
SECRET = "auth-issuance-test-secret-32-bytes-min"
ALGO = "HS256"


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from verityflux_enterprise.api.v2 import app

    return TestClient(app)


EMAIL = "user@example.com"
PASSWORD = "correct-horse-battery"
ORG = "org-acme"


def _user_store():
    from core.doc_store import JsonDocStore
    from core.user_store import user_store_path

    return JsonDocStore(lambda name: user_store_path(), lambda *a: None, lambda name: [])


@pytest.fixture
def signed_mode(monkeypatch, tmp_path):
    from core.user_store import add_user

    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.setenv("VERITYFLUX_JWT_ALGORITHM", ALGO)
    monkeypatch.delenv("VERITYFLUX_JWT_AUDIENCE", raising=False)
    monkeypatch.delenv("VERITYFLUX_JWT_ISSUER", raising=False)
    monkeypatch.delenv("VERITYFLUX_BOOTSTRAP_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("VERITYFLUX_BOOTSTRAP_ADMIN_PASSWORD_HASH", raising=False)
    monkeypatch.setenv("VERITYFLUX_USER_STORE_PATH", str(tmp_path / "users.json"))
    add_user(_user_store(), EMAIL, PASSWORD, ORG, role="admin")
    yield


@pytest.fixture
def unsigned_mode(monkeypatch):
    monkeypatch.delenv("VERITYFLUX_JWT_SECRET", raising=False)
    yield


def _login(client):
    resp = client.post("/api/v1/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_without_a_signing_key_nobody_signs_in(client, unsigned_mode, monkeypatch):
    monkeypatch.delenv("VERITYFLUX_DEV_AUTH", raising=False)
    assert client.post("/api/v1/auth/login", json={"email": EMAIL, "password": PASSWORD}).status_code == 503
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": "anything"}).status_code == 503


def test_a_refresh_token_is_not_a_sign_in_and_the_other_way_round(client, signed_mode, monkeypatch):
    monkeypatch.delenv("VERITYFLUX_DEV_AUTH", raising=False)
    body = _login(client)
    assert client.get("/api/v1/auth/api-keys", headers={"Authorization": f"Bearer {body['refresh_token']}"}).status_code == 401
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": body["access_token"]}).status_code == 401


def test_a_disabled_user_cannot_renew_a_sign_in(client, signed_mode):
    from core.user_store import set_disabled

    body = _login(client)
    set_disabled(_user_store(), EMAIL, True)
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": body["refresh_token"]}).status_code == 401


@pytest.mark.parametrize("claims,role", [
    ({"email": "Boss@acme.io", "email_verified": True}, "admin"),
    ({"email": "boss@acme.io", "email_verified": False}, "analyst"),
    ({"email": "boss@acme.io"}, "analyst"),
    ({"email": "someone@acme.io", "email_verified": True}, "analyst"),
    ({"sub": "auth0|1"}, "analyst"),
])
def test_company_sign_in_makes_an_admin_only_of_named_people(client, signed_mode, monkeypatch, claims, role):
    import io
    import json
    from api.v2 import main

    for name in ("ISSUER", "CLIENT_ID", "CLIENT_SECRET"):
        monkeypatch.setenv(f"OIDC_{name}", "login.example.com")
    monkeypatch.setenv("OIDC_ADMIN_EMAILS", "boss@acme.io, other@acme.io")
    monkeypatch.setattr(main.urllib_request, "urlopen", lambda *a, **k: io.BytesIO(json.dumps({"id_token": "t"}).encode()))
    monkeypatch.setattr(main.jwt, "PyJWKClient", lambda url: type("K", (), {"get_signing_key_from_jwt": lambda s, t: type("S", (), {"key": "k"})})())
    real = main.jwt.decode
    monkeypatch.setattr(main.jwt, "decode", lambda token, *a, **k: claims if token == "t" else real(token, *a, **k))
    body = client.post("/api/v1/auth/oidc/exchange", json={"code": "c", "redirect_uri": "r"})
    assert body.status_code == 200, body.text
    assert body.json()["role"] == role
    # Taken off the list: the next renewal is no longer an admin's.
    monkeypatch.setenv("OIDC_ADMIN_EMAILS", "")
    renewed = client.post("/api/v1/auth/refresh", json={"refresh_token": body.json()["refresh_token"]})
    assert renewed.json()["role"] == "analyst"


def test_placeholder_token_only_with_dev_auth(client, unsigned_mode, monkeypatch):
    monkeypatch.setenv("VERITYFLUX_DEV_AUTH", "true")
    body = _login(client)
    assert body["access_token"] == "eyJ..."
    assert body["refresh_token"] == "eyJ..."


def test_login_mints_a_real_signed_jwt(client, signed_mode):
    body = _login(client)
    token = body["access_token"]
    assert token != "eyJ...", "still returning the placeholder instead of a real token"

    claims = pyjwt.decode(token, SECRET, algorithms=[ALGO], options={"verify_aud": False})
    assert claims["sub"] == body["user_id"]
    assert claims["org_id"] == body["organization_id"]
    assert claims["role"] == body["role"]
    assert claims["token_use"] == "access"
    # Expiry and a unique id are what make the token revocable/auditable.
    assert "exp" in claims
    assert "jti" in claims


def test_access_and_refresh_tokens_are_distinguishable(client, signed_mode):
    body = _login(client)
    access = pyjwt.decode(body["access_token"], SECRET, algorithms=[ALGO], options={"verify_aud": False})
    refresh = pyjwt.decode(body["refresh_token"], SECRET, algorithms=[ALGO], options={"verify_aud": False})
    assert access["token_use"] == "access"
    assert refresh["token_use"] == "refresh"
    assert refresh["exp"] > access["exp"], "refresh token should outlive the access token"


def test_minted_token_authenticates_on_a_protected_endpoint(client, signed_mode):
    """The token must actually work, not merely decode."""
    token = _login(client)["access_token"]
    resp = client.get("/api/v1/auth/api-keys", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200, f"minted token rejected: {resp.status_code} {resp.text}"


def test_refresh_preserves_identity_and_tenant(client, signed_mode):
    body = _login(client)
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": body["refresh_token"]})
    assert resp.status_code == 200
    refreshed = resp.json()
    assert refreshed["user_id"] == body["user_id"]
    assert refreshed["organization_id"] == body["organization_id"]
    assert refreshed["role"] == body["role"]


def test_refresh_rejects_garbage_token(client, signed_mode):
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": "not-a-token"})
    assert resp.status_code == 401


def test_refresh_rejects_token_signed_with_wrong_key(client, signed_mode):
    """Signature enforcement: a forged token claiming another tenant must fail.

    Before this change refresh accepted any input and always returned an
    admin token for org-123, so a forged token was indistinguishable from
    a real one.
    """
    forged = pyjwt.encode(
        {"sub": "attacker", "org_id": "org-victim", "role": "admin"},
        "attacker-controlled-key-32-bytes-minimum",
        algorithm=ALGO,
    )
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": forged})
    assert resp.status_code == 401, "forged token was accepted"


def test_login_token_carries_the_users_own_tenant(client, signed_mode):
    body = _login(client)
    claims = pyjwt.decode(body["access_token"], SECRET, algorithms=[ALGO], options={"verify_aud": False})
    assert claims["org_id"] == ORG
    assert body["organization_id"] == ORG
    assert body["user_id"].startswith("user-") and body["user_id"] != "user-123"


@pytest.mark.parametrize("email,password", [
    (EMAIL, "wrong-password-entirely"),
    ("nobody@example.com", PASSWORD),
    (EMAIL, ""),
])
def test_login_rejects_bad_credentials_with_one_message(client, signed_mode, email, password):
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 401
    assert resp.json()["error"] == "Invalid credentials"


def test_login_email_is_case_insensitive(client, signed_mode):
    resp = client.post("/api/v1/auth/login", json={"email": EMAIL.upper(), "password": PASSWORD})
    assert resp.status_code == 200


def test_disabled_user_cannot_log_in(client, signed_mode):
    from core.user_store import set_disabled

    set_disabled(_user_store(), EMAIL, True)
    resp = client.post("/api/v1/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert resp.status_code == 401
    assert resp.json()["error"] == "Invalid credentials"


def test_login_fails_closed_with_no_users(client, monkeypatch, tmp_path):
    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.delenv("VERITYFLUX_BOOTSTRAP_ADMIN_EMAIL", raising=False)
    monkeypatch.setenv("VERITYFLUX_USER_STORE_PATH", str(tmp_path / "empty.json"))
    resp = client.post("/api/v1/auth/login", json={"email": "admin@verityflux.local", "password": "demo"})
    assert resp.status_code == 401


def test_bootstrap_admin_seeds_from_hash_only(client, monkeypatch, tmp_path):
    from core.user_store import hash_password

    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.setenv("VERITYFLUX_USER_STORE_PATH", str(tmp_path / "boot.json"))
    monkeypatch.setenv("VERITYFLUX_BOOTSTRAP_ADMIN_EMAIL", "root@acme.io")
    monkeypatch.setenv("VERITYFLUX_BOOTSTRAP_ADMIN_PASSWORD_HASH", hash_password("bootstrap-pass-123"))
    monkeypatch.setenv("VERITYFLUX_BOOTSTRAP_ADMIN_ORG", "acme")
    ok = client.post("/api/v1/auth/login", json={"email": "root@acme.io", "password": "bootstrap-pass-123"})
    assert ok.status_code == 200 and ok.json()["role"] == "admin" and ok.json()["organization_id"] == "acme"
    bad = client.post("/api/v1/auth/login", json={"email": "root@acme.io", "password": "guess"})
    assert bad.status_code == 401
    assert "bootstrap-pass-123" not in (tmp_path / "boot.json").read_text()


def test_bootstrap_rejects_plaintext_in_hash_var(client, monkeypatch, tmp_path):
    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.setenv("VERITYFLUX_USER_STORE_PATH", str(tmp_path / "plain.json"))
    monkeypatch.setenv("VERITYFLUX_BOOTSTRAP_ADMIN_EMAIL", "root@acme.io")
    monkeypatch.setenv("VERITYFLUX_BOOTSTRAP_ADMIN_PASSWORD_HASH", "plaintext-password")
    resp = client.post("/api/v1/auth/login", json={"email": "root@acme.io", "password": "plaintext-password"})
    assert resp.status_code == 401
