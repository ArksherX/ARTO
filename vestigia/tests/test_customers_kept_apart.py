"""With several customers in one Vestigia, no reading route may show one customer another's events."""
import re

import pytest
from fastapi.testclient import TestClient

import api_server
from core.tenant_manager import TenantStore

SECRET = "ACME-ONLY-DETAIL"
FILL = {"session_id": "acme-session", "agent_id": "acme-agent"}


@pytest.fixture
def two_customers(monkeypatch, tmp_path, tmp_ledger_path):
    monkeypatch.setenv("VESTIGIA_LEDGER_PATH", tmp_ledger_path)
    monkeypatch.setattr(api_server, "LEDGER_PATH", tmp_ledger_path)
    monkeypatch.setattr(api_server, "_ledger", None)
    monkeypatch.setattr(api_server, "MULTI_TENANT", True)
    monkeypatch.setattr(api_server, "PLATFORM_ADMIN_KEY", "platform-admin-key")
    monkeypatch.setattr(api_server, "_tenant_store", TenantStore(str(tmp_path / "tenants.json")))
    monkeypatch.setattr(api_server.rate_limiter, "allow", lambda *_: True)
    client = TestClient(api_server.app, raise_server_exceptions=False)

    def customer(name):
        made = client.post("/tenants", headers={"X-Platform-Admin": "platform-admin-key"},
                           json={"name": name, "plan": "enterprise", "admin_email": f"{name}@example.com"})
        assert made.status_code == 200, made.text
        return {"Authorization": f"Bearer {made.json()['api_key']}"}

    acme, beta = customer("acme"), customer("beta")
    sent = client.post("/events", headers=acme, json={"actor_id": "acme-agent", "action_type": "TOOL_EXECUTION", "status": "SUCCESS",
                                                     "evidence": {"summary": SECRET, "metadata": {"session_id": "acme-session"}}})
    assert sent.status_code < 300, sent.text
    return client, acme, beta, sent.json()["event_id"]


def test_no_reading_route_shows_another_customers_events(two_customers):
    client, acme, beta, event_id = two_customers
    seen_by_owner, leaks = [], []
    for route in api_server.app.routes:
        if "GET" not in (getattr(route, "methods", None) or ()):
            continue
        url = re.sub(r"\{(\w+)[^}]*\}", lambda m: {**FILL, "event_id": event_id}.get(m[1], "x"), route.path)
        if SECRET in client.get(url, headers=acme).text:
            seen_by_owner.append(route.path)
        if SECRET in client.get(url, headers=beta).text:
            leaks.append(route.path)
    asked = client.post("/nl/query", headers=beta, json={"query": "show all events"})
    assert asked.status_code == 200 and SECRET not in asked.text
    assert not leaks
    # The owner must see it on these, or the test above proves nothing about them.
    assert {"/events", "/events/{event_id}", "/correlate/agent/{agent_id}", "/correlate/session/{session_id}"} <= set(seen_by_owner)
