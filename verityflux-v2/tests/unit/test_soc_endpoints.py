"""SOC events, alerts and incidents run on the real engine and are tenant-isolated.

These endpoints were stubs: ingest never stored or correlated anything, lists were always empty, and
create_incident returned a hard-coded INC-2026-00001. The engine's item lookups are not tenant-scoped, so the
API must refuse another organization's alert or incident (404), not just filter lists.
"""

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import api.v2.main as main  # noqa: E402
from core.soc.soc_command_center import SecurityEvent, SOCCommandCenter  # noqa: E402

ORG_A = {"user_id": "alice", "organization_id": "org-a", "role": "admin"}
ORG_B = {"user_id": "bob", "organization_id": "org-b", "role": "admin"}


@pytest.fixture
def api(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(main, "_SOC_CENTER", None)
    monkeypatch.setenv("VERITYFLUX_SOC_STATE_PATH", str(tmp_path / "soc_state.json"))
    monkeypatch.setenv("VERITYFLUX_SOC_STORE_PATH", str(tmp_path / "soc_store.json"))
    monkeypatch.delenv("VERITYFLUX_DB_DSN", raising=False)
    state = {"user": ORG_A}
    main.app.dependency_overrides[main.get_current_user] = lambda: state["user"]
    # The global auth middleware requires a credential header; the overridden dependency decides who it is.
    client = TestClient(main.app, headers={"Authorization": "Bearer test-token"})

    def as_user(user):
        state["user"] = user
        return client

    yield as_user
    main.app.dependency_overrides.pop(main.get_current_user, None)


def _event(severity="critical", agent="agent-1", **extra):
    return {"agent_id": agent, "agent_name": agent, "event_type": "tool_call", "severity": severity,
            "tool_name": "send_email", "decision": "block", "risk_score": 95.0,
            "violations": ["data exfiltration"], **extra}


def test_ingest_correlates_into_an_alert_visible_only_to_its_tenant(api):
    r = api(ORG_A).post("/api/v1/soc/events", json=_event())
    body = r.json()
    assert r.status_code == 200 and body["processed"] and body["alert_created"]
    alert_id = body["alert_id"]

    alerts = api(ORG_A).get("/api/v1/soc/alerts").json()
    assert alerts["total"] == 1 and alerts["items"][0]["id"] == alert_id
    assert api(ORG_B).get("/api/v1/soc/alerts").json()["total"] == 0
    assert api(ORG_A).get(f"/api/v1/soc/alerts/{alert_id}").status_code == 200


def test_other_tenant_cannot_read_ack_or_escalate_an_alert(api):
    alert_id = api(ORG_A).post("/api/v1/soc/events", json=_event()).json()["alert_id"]
    before = api(ORG_A).get(f"/api/v1/soc/alerts/{alert_id}").json()
    client = api(ORG_B)
    assert client.get(f"/api/v1/soc/alerts/{alert_id}").status_code == 404
    assert client.post(f"/api/v1/soc/alerts/{alert_id}/acknowledge").status_code == 404
    assert client.post(f"/api/v1/soc/alerts/{alert_id}/escalate").status_code == 404
    after = api(ORG_A).get(f"/api/v1/soc/alerts/{alert_id}").json()
    assert after == before  # org B's attempts changed nothing
    assert main._SOC_CENTER.get_alert(alert_id).acknowledged_by == ""


def test_critical_alert_opens_an_incident_for_its_tenant_only(api):
    api(ORG_A).post("/api/v1/soc/events", json=_event())
    incidents = api(ORG_A).get("/api/v1/soc/incidents").json()
    assert incidents["total"] == 1
    incident_id = incidents["items"][0]["id"]
    assert api(ORG_B).get("/api/v1/soc/incidents").json()["total"] == 0
    assert api(ORG_B).get(f"/api/v1/soc/incidents/{incident_id}").status_code == 404
    assert api(ORG_B).post(f"/api/v1/soc/incidents/{incident_id}/resolve",
                           json={"root_cause": "x", "resolution_summary": "y"}).status_code == 404


def test_events_list_filters_by_tenant_and_severity_and_paginates(api):
    for sev in ("low", "medium", "critical"):
        api(ORG_A).post("/api/v1/soc/events", json=_event(severity=sev))
    api(ORG_B).post("/api/v1/soc/events", json=_event(agent="b-agent"))
    a = api(ORG_A)
    assert a.get("/api/v1/soc/events").json()["total"] == 3
    assert a.get("/api/v1/soc/events?severity=critical").json()["total"] == 1
    page = a.get("/api/v1/soc/events?limit=2").json()
    assert len(page["items"]) == 2 and page["has_more"] is True
    assert a.get("/api/v1/soc/events?severity=bogus").status_code == 200  # filter value, no match
    assert a.get("/api/v1/soc/events?severity=bogus").json()["total"] == 0
    assert a.post("/api/v1/soc/events", json=_event(severity="bogus")).status_code == 422


def test_manual_incident_lifecycle(api):
    a = api(ORG_A)
    created = a.post("/api/v1/soc/incidents", json={
        "title": "Suspicious tool use", "description": "manual", "incident_type": "tool_misuse",
        "priority": "p2_high"}).json()
    second = a.post("/api/v1/soc/incidents", json={
        "title": "Another", "description": "manual", "incident_type": "other"}).json()
    assert created["number"] != second["number"]  # not a hard-coded number
    iid = created["id"]
    assert a.post(f"/api/v1/soc/incidents/{iid}/acknowledge").status_code == 200
    assert a.post(f"/api/v1/soc/incidents/{iid}/assign", json={"assignee": "carol"}).status_code == 200
    assert a.post(f"/api/v1/soc/incidents/{iid}/comments", json={"content": "looking"}).status_code == 200
    assert a.post(f"/api/v1/soc/incidents/{iid}/resolve",
                  json={"root_cause": "misconfig", "resolution_summary": "fixed"}).status_code == 200
    incident = a.get(f"/api/v1/soc/incidents/{iid}").json()
    assert incident["status"] == "resolved" and incident["assigned_to"] == "carol"
    timeline = a.get(f"/api/v1/soc/incidents/{iid}/timeline").json()
    assert len(timeline["timeline"]) >= 3 and timeline["comments"]


def test_incident_cannot_link_another_tenants_alert(api):
    alert_id = api(ORG_A).post("/api/v1/soc/events", json=_event()).json()["alert_id"]
    r = api(ORG_B).post("/api/v1/soc/incidents", json={
        "title": "t", "description": "d", "incident_type": "other", "related_alerts": [alert_id]})
    assert r.status_code == 404


def test_invalid_incident_type_is_rejected(api):
    r = api(ORG_A).post("/api/v1/soc/incidents", json={"title": "t", "description": "d", "incident_type": "nope"})
    assert r.status_code == 422


def test_event_store_is_bounded():
    soc = SOCCommandCenter(max_events=3)
    for i in range(10):
        asyncio.run(soc.process_event(SecurityEvent(organization_id="o", agent_id=f"a{i}")))
    assert len(soc._events) == 3 and soc._events[-1].agent_id == "a9"


def test_alerts_and_incidents_survive_a_restart(api, monkeypatch):
    """SOC state was in memory only: a container restart lost every alert and incident."""
    a = api(ORG_A)
    ingested = a.post("/api/v1/soc/events", json=_event()).json()
    assert ingested["alert_created"]
    created = a.post("/api/v1/soc/incidents", json={
        "title": "Exfil attempt", "description": "split-task", "incident_type": "data_exfiltration",
        "priority": "p2_high"}).json()
    a.post(f"/api/v1/soc/incidents/{created['id']}/comments", json={"content": "triaging"})

    monkeypatch.setattr(main, "_SOC_CENTER", None)  # simulate a restart: the engine is rebuilt from the store

    alerts = a.get("/api/v1/soc/alerts").json()
    assert ingested["alert_id"] in [x["id"] for x in alerts["items"]]
    incident = a.get(f"/api/v1/soc/incidents/{created['id']}").json()
    assert incident["number"] == created["number"]
    timeline = a.get(f"/api/v1/soc/incidents/{created['id']}/timeline").json()
    assert any(c["content"] == "triaging" for c in timeline["comments"])
    assert api(ORG_B).get(f"/api/v1/soc/incidents/{created['id']}").status_code == 404  # still tenant-isolated
    assert len(main._soc()._events) == 1


def test_corrupt_state_does_not_break_startup(api, tmp_path):
    (tmp_path / "soc_state.json").write_text('{"alerts": {"x": {"severity": "not-a-level", "id": "x"}}, "incidents": 7}')
    a = api(ORG_A)
    assert a.get("/api/v1/soc/alerts").status_code == 200


def _agents(monkeypatch, *rows):
    monkeypatch.setattr(main, "AGENT_STORE", {str(i): {"id": str(i), "organization_id": org, "status": status}
                                              for i, (org, status) in enumerate(rows)})


def test_the_figures_are_counted_not_made_up(api, monkeypatch):
    _agents(monkeypatch, ("org-a", "healthy"), ("org-a", "quarantined"), ("org-b", "healthy"))
    calm = api(ORG_B).get("/api/v1/soc/metrics").json()
    assert calm["threat_level"] == "green" and calm["events"]["total"] == 0 and calm["agents"]["total"] == 1

    for _ in range(3):
        assert api(ORG_A).post("/api/v1/soc/events", json=_event()).status_code == 200
    seen = api(ORG_A).get("/api/v1/soc/metrics").json()
    assert seen["events"]["total"] == 3 and seen["events"]["blocked"] == 3
    assert seen["alerts"]["total"] >= 1 and seen["incidents"]["open"] >= 1
    assert seen["agents"] == {"total": 2, "healthy": 1, "unhealthy": 0, "quarantined": 1}
    assert seen["threat_level"] != "green"
    assert api(ORG_A).get("/api/v1/soc/threat-level").json()["threat_level"] == seen["threat_level"]
    # Another organization's trouble does not show.
    assert api(ORG_B).get("/api/v1/soc/metrics").json()["events"]["total"] == 0
    assert api(ORG_B).get("/api/v1/soc/threat-level").json()["threat_level"] == "green"


def test_a_missed_deadline_and_more_than_a_hundred_incidents_count(api, monkeypatch):
    from datetime import timedelta

    from core.soc.soc_command_center import datetime as clock

    _agents(monkeypatch)
    for n in range(105):
        r = api(ORG_A).post("/api/v1/soc/incidents", json={"title": f"i{n}", "description": "d", "incident_type": "policy_violation", "priority": "p4_low"})
        assert r.status_code == 200, r.text
    first = next(iter(main._soc().incident_manager._incidents.values()))
    first.response_due_at = clock.utcnow() - timedelta(minutes=1)
    figures = api(ORG_A).get("/api/v1/soc/metrics").json()
    assert figures["incidents"]["total"] == 105
    assert figures["sla"]["breaches"] == 1 and figures["sla"]["compliance_rate"] < 100


def test_an_unknown_period_is_refused(api):
    assert api(ORG_A).get("/api/v1/soc/metrics?period=forever").status_code == 422
