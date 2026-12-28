"""Quarantine must stop an agent, not only relabel it."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import api.v2.main as main  # noqa: E402

ORG_A = {"user_id": "a", "organization_id": "org-a", "role": "admin"}
ORG_B = {"user_id": "b", "organization_id": "org-b", "role": "admin"}


@pytest.fixture
def api(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(main, "_save_agent_store", lambda: None)
    monkeypatch.setattr(main, "AGENT_STORE", {})
    state = {"user": ORG_A}
    main.app.dependency_overrides[main.get_current_user] = lambda: state["user"]
    client = TestClient(main.app, headers={"Authorization": "Bearer test-token"})

    def as_user(user):
        state["user"] = user
        return client

    yield as_user
    main.app.dependency_overrides.pop(main.get_current_user, None)


def _register(client, name="billing-bot"):
    return client.post("/api/v1/soc/agents", json={"name": name, "agent_type": "custom"}).json()["id"]


def _calls(client, agent):
    body = {"agent_id": agent, "tool_name": "read_file", "arguments": {"path": "notes.txt"}}
    return [client.post(p, json=body).json()["action"] for p in ("/api/v2/evaluate", "/api/v2/intercept/tool-call")]


@pytest.mark.parametrize("mode", ["enforce", "observe"])
def test_quarantine_stops_calls_and_release_restores_them(api, monkeypatch, mode):
    monkeypatch.setattr(main, "ENFORCEMENT_MODE", mode)
    c = api(ORG_A)
    agent = _register(c)
    assert _calls(c, agent) == ["allow", "allow"]
    assert c.post(f"/api/v1/soc/agents/{agent}/quarantine", json={"reason": "test"}).status_code == 200
    assert _calls(c, agent) == ["block", "block"]
    assert _calls(c, " Billing-Bot ") == ["block", "block"]
    assert c.post(f"/api/v1/soc/agents/{agent}/release", json={"reason": "checked"}).status_code == 200
    assert _calls(c, agent) == ["allow", "allow"]


def test_an_agent_cannot_clear_its_own_quarantine(api):
    c = api(ORG_A)
    agent = _register(c)
    c.post(f"/api/v1/soc/agents/{agent}/quarantine", json={"reason": "test"})
    assert _register(c) == agent
    c.post(f"/api/v1/soc/agents/{agent}/heartbeat", json={"blocked": False})
    assert _calls(c, agent) == ["block", "block"]


def test_quarantine_stays_inside_one_organisation(api):
    agent = _register(api(ORG_A))
    api(ORG_A).post(f"/api/v1/soc/agents/{agent}/quarantine", json={"reason": "test"})
    c = api(ORG_B)
    assert _calls(c, "billing-bot") == ["allow", "allow"]
    assert c.post(f"/api/v1/soc/agents/{agent}/release", json={"reason": "x"}).status_code == 404


def test_release_needs_a_quarantined_agent(api):
    c = api(ORG_A)
    assert c.post(f"/api/v1/soc/agents/{_register(c)}/release", json={"reason": "x"}).status_code == 409
