"""A tool call VerityFlux blocks shows up in the SOC, about the right agent, without holding up the verdict."""

import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

import api.v2.main as main
from core.soc.soc_command_center import EventSeverity, IncidentStatus, SecurityEvent, SOCCommandCenter

ORG_A = {"user_id": "alice", "organization_id": "org-a", "role": "admin"}
ORG_B = {"user_id": "bob", "organization_id": "org-b", "role": "admin"}


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "_SOC_CENTER", None)
    monkeypatch.setenv("VERITYFLUX_SOC_STATE_PATH", str(tmp_path / "soc_state.json"))
    monkeypatch.setenv("VERITYFLUX_SOC_STORE_PATH", str(tmp_path / "soc_store.json"))
    monkeypatch.delenv("VERITYFLUX_DB_DSN", raising=False)
    monkeypatch.setenv("MLRT_INTEGRATION_ENABLED", "false")
    monkeypatch.setattr(main, "AGENT_STORE", {})
    monkeypatch.setattr(main, "_agent_stopped", lambda agent, user: agent == "stopped")

    async def listed(agent, tool, user):
        return "send_email is not on this agent's list" if tool == "send_email" else None

    monkeypatch.setattr(main, "_not_on_the_list", listed)
    state = {"user": ORG_A}
    main.app.dependency_overrides[main.get_current_user] = lambda: state["user"]
    client = TestClient(main.app, headers={"Authorization": "Bearer test-token"})

    def as_user(user):
        state["user"] = user
        return client

    yield as_user
    main.app.dependency_overrides.pop(main.get_current_user, None)


def call(client, agent="stopped", tool="read_file", route="intercept/tool-call", **arguments):
    answer = client.post(f"/api/v2/{route}", json={"agent_id": agent, "tool_name": tool, "arguments": arguments, "session_id": "s1"})
    assert answer.status_code == 200, answer.text
    return answer.json()


def figures(client):
    return client.get("/api/v1/soc/metrics").json()


@pytest.mark.parametrize("route", ["intercept/tool-call", "evaluate"])
def test_a_blocked_call_is_counted_for_its_organization(api, route):
    assert call(api(ORG_A), route=route, note="my-password-123")["action"] == "block"
    seen = figures(api(ORG_A))
    assert seen["events"]["blocked"] == 1 and seen["alerts"]["total"] == 1
    assert figures(api(ORG_B))["events"]["total"] == 0
    event = api(ORG_A).get("/api/v1/soc/events").json()["items"][0]
    assert event["agent_id"] == "stopped" and event["tool_name"] == "read_file"
    # What the agent wanted to send stays out.
    assert "my-password-123" not in str([vars(e) for e in main._soc()._events])


def test_an_allowed_call_is_not_sent(api):
    assert call(api(ORG_A), agent="calm", path="notes.txt")["action"] == "allow"
    assert figures(api(ORG_A))["events"]["total"] == 0


def test_one_refusal_is_no_incident_but_three_are_one(api):
    call(api(ORG_A), agent="helper", tool="send_email")
    assert figures(api(ORG_A))["incidents"]["total"] == 0
    for _ in range(9):
        call(api(ORG_A), agent="helper", tool="send_email")
    seen = figures(api(ORG_A))
    assert (seen["events"]["blocked"], seen["alerts"]["total"], seen["incidents"]["total"]) == (10, 1, 1)


def test_the_verdict_stands_when_the_soc_is_broken(api, monkeypatch):
    def broken():
        raise RuntimeError("no database")

    monkeypatch.setattr(main, "_soc", broken)
    assert call(api(ORG_A))["action"] == "block"


def test_a_failed_save_is_made_up_for_by_the_next(api, monkeypatch):
    center = main._soc()
    write = center.write_changes

    def fail(changes):
        raise OSError("disk full")

    monkeypatch.setattr(center, "write_changes", fail)
    assert call(api(ORG_A))["action"] == "block"
    monkeypatch.setattr(center, "write_changes", write)
    assert call(api(ORG_A))["action"] == "block"
    fresh = SOCCommandCenter()
    fresh.attach_store(center._store)
    fresh.sync_from_store()
    assert len(fresh._events) == 2 and next(iter(fresh._alerts.values())).event_count == 2


def test_many_blocks_at_once_are_all_kept(api):
    client = api(ORG_A)
    with client:
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda n: call(client, agent="stopped"), range(40)))
        deadline = time.time() + 10
        while main._SOC_SAVE["running"] and time.time() < deadline:
            time.sleep(0.05)
    fresh = SOCCommandCenter()
    fresh.attach_store(main._soc()._store)
    fresh.sync_from_store()
    assert len(fresh._events) == 40
    assert next(iter(fresh._alerts.values())).event_count == 40


def event(org="a", agent="x", severity="medium", kind="tool_call_blocked"):
    return SecurityEvent(organization_id=org, agent_id=agent, agent_name=agent, event_type=kind,
                         decision="block", severity=EventSeverity(severity))


@pytest.mark.asyncio
async def test_an_alert_is_about_one_agent_of_one_organization():
    soc = SOCCommandCenter()
    alerts = [await soc.process_event(event(org, agent)) for org, agent in (("a", "x"), ("a", "y"), ("b", "x"))]
    assert [(a.organization_id, a.agent_id) for a in alerts] == [("a", "x"), ("a", "y"), ("b", "x")]
    # A third agent of the same organization with the same trouble: that alert starts one step higher.
    assert (await soc.process_event(event("a", "z"))).severity == EventSeverity.HIGH


@pytest.mark.asyncio
@pytest.mark.parametrize("finished", [IncidentStatus.RESOLVED, IncidentStatus.CLOSED, IncidentStatus.FALSE_POSITIVE])
async def test_a_new_incident_only_after_the_last_one_was_closed(finished):
    soc = SOCCommandCenter()
    for _ in range(20):
        await soc.process_event(event(severity="critical"))
    incidents = soc.incident_manager._incidents
    assert len(incidents) == 1
    next(iter(incidents.values())).status = finished
    await soc.process_event(event(severity="critical"))
    await soc.process_event(event(severity="critical"))
    assert len(incidents) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("first", ["tool_call_refused", "tool_call_blocked"])
async def test_an_attack_after_something_harmless_opens_an_incident_at_once(first):
    soc = SOCCommandCenter()
    await soc.process_event(event(kind=first))
    assert not soc.incident_manager._incidents
    alert = await soc.process_event(event(severity="critical"))
    assert alert.severity == EventSeverity.CRITICAL and alert.title.startswith("CRITICAL: ")
    assert [i.priority.value for i in soc.incident_manager._incidents.values()] == ["p1_critical"]


@pytest.mark.asyncio
async def test_an_open_incident_is_raised_when_it_gets_worse():
    soc = SOCCommandCenter()
    await soc.process_event(event(severity="high"))
    incident = next(iter(soc.incident_manager._incidents.values()))
    due = incident.response_due_at
    await soc.process_event(event(severity="critical"))
    assert len(soc.incident_manager._incidents) == 1
    assert incident.priority.value == "p1_critical" and incident.response_due_at < due
    assert incident.title.startswith("CRITICAL: ")
    read_back = SOCCommandCenter()
    read_back.restore(soc.snapshot())
    copy = next(iter(read_back.incident_manager._incidents.values()))
    assert copy.priority == incident.priority and copy.response_due_at == incident.response_due_at


@pytest.mark.asyncio
async def test_a_tool_nobody_listed_stays_a_small_matter():
    soc = SOCCommandCenter()
    for agent in ("x", "y", "z", "z"):  # several agents, never three times the same one
        await soc.process_event(event(agent=agent, kind="tool_call_refused"))
    assert not soc.incident_manager._incidents
    for _ in range(30):
        alert = await soc.process_event(event(agent="z", kind="tool_call_refused"))
    assert alert.severity == EventSeverity.HIGH and alert.title.startswith("HIGH: ")
    assert [i.priority.value for i in soc.incident_manager._incidents.values()] == ["p2_high"]


@pytest.mark.parametrize("how", ["solved", "false alarm"])
def test_an_incident_closed_in_time_misses_no_deadline(api, how):
    from datetime import timedelta

    for _ in range(3):
        call(api(ORG_A), agent="helper", tool="send_email")
    found = api(ORG_A).get("/api/v1/soc/incidents").json()["items"][0]
    assert found["title"] == "HIGH: Tool calls refused on helper"
    path = f"/api/v1/soc/incidents/{found['id']}"
    if how == "solved":
        answer = api(ORG_A).post(f"{path}/resolve", json={"root_cause": "x", "resolution_summary": "listed it"})
    else:
        answer = api(ORG_A).patch(path, json={"status": "false_positive", "resolution_summary": "a test"})
    assert answer.status_code == 200, answer.text
    incident = main._soc().incident_manager.get_incident(found["id"])
    incident.response_due_at -= timedelta(days=9)
    incident.resolution_due_at -= timedelta(days=9)
    seen = figures(api(ORG_A))
    assert seen["incidents"]["open"] == 0 and seen["sla"]["breaches"] == 0
