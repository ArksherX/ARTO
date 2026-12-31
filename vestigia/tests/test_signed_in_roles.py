"""A person signed in to the console: anyone can read the record, only an admin can add to it."""

import time

import jwt
import pytest
from fastapi.testclient import TestClient

import api_server

SECRET = "signed-in-roles-test-secret-32-bytes-min"
KEY = "suite-key-for-this-test"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.delenv("ARTO_SESSION_JWT_SECRET", raising=False)
    monkeypatch.setattr(api_server, "API_KEY", KEY)
    monkeypatch.setattr(api_server, "MULTI_TENANT", False)
    return TestClient(api_server.app, raise_server_exceptions=False)


def as_(role, left=600, **claims):
    body = {"sub": "user-1", "role": role, "exp": int(time.time()) + left, **claims}
    return {"Authorization": "Bearer " + jwt.encode(body, SECRET, algorithm="HS256")}


def code(client, method, path, headers, body=None):
    return client.request(method, path, json=body, headers=headers).status_code


@pytest.mark.parametrize("path", ["/events", "/statistics"])
def test_anyone_signed_in_can_read(client, path):
    for role in ("admin", "analyst"):
        assert code(client, "GET", path, as_(role)) not in (401, 403)
    assert code(client, "GET", path, {}) == 401


@pytest.mark.parametrize("path", ["/events", "/events/batch", "/webhooks/siem", "/anomalies/feedback", "/playbooks/execute"])
def test_only_an_admin_or_the_suite_adds_to_the_record(client, path):
    # An empty body: past the sign-in check it is refused as incomplete, and nothing is written.
    assert code(client, "POST", path, as_("analyst"), {}) == 403
    assert code(client, "POST", path, as_("unheard-of"), {}) == 403
    assert code(client, "POST", path, as_("admin"), {}) not in (401, 403)
    assert code(client, "POST", path, {"Authorization": f"Bearer {KEY}"}, {}) not in (401, 403)


@pytest.mark.parametrize("path", ["/verify/attestation", "/anomalies/score", "/nl/query"])
def test_questions_asked_with_post_stay_open_to_everyone(client, path):
    assert code(client, "POST", path, as_("analyst"), {}) not in (401, 403)


def test_what_is_not_a_sign_in(client):
    for headers in (as_("admin", token_use="refresh"), as_("admin", left=-5), {"Authorization": "Bearer "}, {"Authorization": "Basic x"}):
        assert code(client, "GET", "/events", headers) == 401
