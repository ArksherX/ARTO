"""People who sign in and the suite's own keys work in the same organization, so people see what the suite files."""

import time

import jwt
import pytest
from fastapi.testclient import TestClient

import api.v2.main as main

SECRET = "one-organization-test-secret-32-bytes-min"
KEY = "vf-one-organization-key"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.setenv("VERITYFLUX_API_KEY", KEY)
    monkeypatch.setenv("MLRT_INTEGRATION_ENABLED", "false")
    for name in ("VERITYFLUX_JWT_AUDIENCE", "VERITYFLUX_JWT_ISSUER", "VERITYFLUX_TENANT_SCOPED_STORAGE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(main, "AGENT_STORE", {})
    monkeypatch.setattr(main, "_save_agent_store", lambda: None)
    return TestClient(main.app)


def person(org):
    token = jwt.encode({"sub": "u", "org_id": org, "role": "admin", "exp": int(time.time()) + 600}, SECRET, algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


def test_a_person_sees_and_stops_the_agent_the_suite_filed(client):
    key = {"X-API-Key": KEY}
    agent = client.post("/api/v1/soc/agents", json={"name": "helper", "agent_type": "x"}, headers=key).json()["id"]
    seen = client.get("/api/v1/soc/agents", headers=person("default")).json()["items"]
    assert [a["id"] for a in seen] == [agent]
    stopped = client.post(f"/api/v1/soc/agents/{agent}/quarantine", json={"reason": "x"}, headers=person("default"))
    assert stopped.status_code == 200, stopped.text
    call = {"agent_id": agent, "tool_name": "read_file", "arguments": {}}
    assert client.post("/api/v2/intercept/tool-call", json=call, headers=key).json()["action"] == "block"


def test_another_organization_still_sees_nothing(client):
    client.post("/api/v1/soc/agents", json={"name": "helper", "agent_type": "x"}, headers={"X-API-Key": KEY})
    assert client.get("/api/v1/soc/agents", headers=person("acme")).json()["total"] == 0


def test_with_storage_per_tenant_default_is_a_tenant_like_any_other(monkeypatch):
    assert main._home_organization("default") == main._home_organization("") == "org-123"
    monkeypatch.setenv("VERITYFLUX_TENANT_SCOPED_STORAGE", "true")
    assert main._home_organization("default") == "default"
    assert main._home_organization("acme") == "acme"


def test_what_was_saved_under_default_is_kept_and_found(monkeypatch):
    monkeypatch.delenv("VERITYFLUX_TENANT_SCOPED_STORAGE", raising=False)
    store = {"a": {"id": "a", "organization_id": "default", "status": "quarantined"}, "b": {"id": "b", "organization_id": "acme"}}
    monkeypatch.setattr(main, "AGENT_STORE", store)
    main._adopt_default_records()
    assert store["a"] == {"id": "a", "organization_id": "org-123", "status": "quarantined"}
    assert store["b"]["organization_id"] == "acme"
