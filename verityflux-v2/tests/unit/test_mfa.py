"""TOTP second factor for console login (core/mfa.py, core/user_store.py, /api/v1/auth/login)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core import mfa, user_store  # noqa: E402
from core.doc_store import JsonDocStore  # noqa: E402

EMAIL, PASSWORD = "ops@example.com", "correct horse battery"


def test_matches_rfc6238_reference_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32 of "12345678901234567890"
    assert mfa.code_at(secret, 59 // 30) == "287082"          # RFC 6238 SHA1 T=59 -> 94287082
    assert mfa.code_at(secret, 1111111109 // 30) == "081804"  # T=1111111109 -> 07081804


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.delenv("VERITYFLUX_REQUIRE_MFA", raising=False)
    for name in ("MLRT_MODE", "MODE", "VERITYFLUX_ENV"):
        monkeypatch.delenv(name, raising=False)
    st = JsonDocStore(global_path_fn=lambda name: tmp_path / name, tenant_path_fn=lambda *a: tmp_path / "t",
                      iter_tenant_paths_fn=lambda name: [])
    user_store.add_user(st, EMAIL, PASSWORD, "acme", role="admin")
    return st


def _enrol(store):
    secret = mfa.new_secret()
    codes = user_store.enroll_mfa(store, EMAIL, secret, mfa.code_at(secret, mfa.current_step() - 1))
    return secret, codes


def test_enrolment_needs_a_code_from_the_app(store):
    with pytest.raises(ValueError):
        user_store.enroll_mfa(store, EMAIL, mfa.new_secret(), "000000")
    assert not user_store.list_users(store)[0]["mfa_enabled"]


def test_enrolled_account_needs_a_fresh_code(store):
    secret, _ = _enrol(store)
    with pytest.raises(user_store.MfaRequired):
        user_store.verify_credentials(store, EMAIL, PASSWORD)
    assert user_store.verify_credentials(store, EMAIL, PASSWORD, "000000") is None
    good = mfa.code_at(secret, mfa.current_step())
    assert user_store.verify_credentials(store, EMAIL, PASSWORD, good)["email"] == EMAIL
    assert user_store.verify_credentials(store, EMAIL, PASSWORD, good) is None, "a code must not work twice"


def test_wrong_password_never_reveals_mfa_state(store):
    _enrol(store)
    assert user_store.verify_credentials(store, EMAIL, "wrong password!!") is None


def test_recovery_codes_work_once(store):
    _, codes = _enrol(store)
    assert user_store.verify_credentials(store, EMAIL, PASSWORD, codes[0].upper())["email"] == EMAIL
    assert user_store.verify_credentials(store, EMAIL, PASSWORD, codes[0]) is None


def test_secrets_never_leave_the_store(store):
    _enrol(store)
    record = user_store.list_users(store)[0]
    assert record["mfa_enabled"] and not set(record) & {"mfa_secret", "mfa_recovery_hashes", "password_hash"}


def test_policy_admins_blocks_unenrolled_admins_only(store, monkeypatch):
    user_store.add_user(store, "analyst@example.com", PASSWORD, "acme", role="analyst")
    monkeypatch.setenv("VERITYFLUX_REQUIRE_MFA", "admins")
    with pytest.raises(user_store.MfaEnrollmentRequired):
        user_store.verify_credentials(store, EMAIL, PASSWORD)
    assert user_store.verify_credentials(store, "analyst@example.com", PASSWORD) is not None


def test_policy_defaults(monkeypatch):
    for name in ("VERITYFLUX_REQUIRE_MFA", "MLRT_MODE", "MODE", "VERITYFLUX_ENV"):
        monkeypatch.delenv(name, raising=False)
    assert user_store.mfa_policy() == "off"
    monkeypatch.setenv("VERITYFLUX_ENV", "production")
    assert user_store.mfa_policy() == "admins"


def test_reset_removes_mfa(store):
    _enrol(store)
    user_store.reset_mfa(store, EMAIL)
    assert user_store.verify_credentials(store, EMAIL, PASSWORD)["email"] == EMAIL


def test_login_endpoint_asks_for_the_code(store, monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    import api.v2.main as main
    secret, _ = _enrol(store)
    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", "x" * 48)
    monkeypatch.setattr(main, "_doc_store", lambda: store)
    c = TestClient(main.app)
    r = c.post("/api/v1/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 401 and r.json()["error"] == "mfa_required"
    r = c.post("/api/v1/auth/login", json={"email": EMAIL, "password": PASSWORD,
                                           "mfa_code": mfa.code_at(secret, mfa.current_step())})
    assert r.status_code == 200 and r.json()["access_token"]
