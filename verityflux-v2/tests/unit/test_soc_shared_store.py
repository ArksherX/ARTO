"""Several API instances share SOC state through row-level storage.

Before: each instance saved its whole SOC state as one document, so instances overwrote each other and never saw each
other's alerts. Now alerts and incidents are rows with revisions: instances pull what others changed and write only
what they changed. Runs on the JSON store always, and on PostgreSQL when VERITYFLUX_TEST_PG_DSN is set.
"""

import asyncio
import os
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.soc.soc_command_center import (  # noqa: E402
    AlertStatus, EventSeverity, IncidentPriority, IncidentType, SecurityEvent, SOCCommandCenter,
)
from core.soc.soc_store import JsonSocStore  # noqa: E402

PG_DSN = os.getenv("VERITYFLUX_TEST_PG_DSN")


def _stores(tmp_path):
    yield "json", JsonSocStore(tmp_path / "soc_store.json")
    if PG_DSN:
        import psycopg2
        from core.soc.soc_store import PostgresSocStore
        with psycopg2.connect(PG_DSN) as conn, conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS verityflux_soc_items, verityflux_soc_events; "
                        "DROP SEQUENCE IF EXISTS verityflux_soc_rev")
        yield "postgres", PostgresSocStore(PG_DSN)


@pytest.fixture(params=["json", "postgres"])
def store(request, tmp_path):
    for name, st in _stores(tmp_path):
        if name == request.param:
            yield st
            if hasattr(st, "close"):
                st.close()
            return
    pytest.skip("set VERITYFLUX_TEST_PG_DSN to run against PostgreSQL")


def _instance(store):
    center = SOCCommandCenter()
    center.attach_store(store)
    return center


def _ingest(center, org="org-a", agent="agent-1"):
    event = SecurityEvent(organization_id=org, agent_id=agent, event_type="tool_misuse",
                          severity=EventSeverity.HIGH, decision="block", risk_score=80.0)
    alert = asyncio.run(center.process_event(event))
    center.flush_to_store()
    return event, alert


def test_an_alert_raised_on_one_instance_is_visible_on_another(store):
    a, b = _instance(store), _instance(store)
    event, alert = _ingest(a)
    b.sync_from_store()
    assert alert.id in b._alerts
    assert [e.id for e in b._events] == [event.id]


def test_changes_to_different_items_do_not_overwrite_each_other(store):
    a, b = _instance(store), _instance(store)
    _, alert = _ingest(a)
    b.sync_from_store()
    inc = a.incident_manager.create_incident("Manual", "made on A", IncidentType.TOOL_MISUSE,
                                             IncidentPriority.P3_MEDIUM, "org-a")
    b.acknowledge_alert(alert.id, "bob")      # B changes the alert ...
    b.flush_to_store()
    a.flush_to_store()                        # ... A writes its new incident, after B
    for inst in (a, b):
        inst.sync_from_store()
        assert inst._alerts[alert.id].status == AlertStatus.ACKNOWLEDGED, "A's flush must not undo B's change"
        assert inc.id in inst.incident_manager._incidents


def test_correlation_continues_across_instances(store):
    a, b = _instance(store), _instance(store)
    _, first = _ingest(a)
    b.sync_from_store()
    _, second = _ingest(b)                    # same agent and event type: deduplicated into A's alert
    assert second.id == first.id and second.event_count == 2
    a.sync_from_store()
    assert a._alerts[first.id].event_count == 2


def test_unchanged_items_are_not_rewritten(store):
    a = _instance(store)
    _ingest(a)
    assert a.flush_to_store() == 0
    a.sync_from_store()
    assert a.flush_to_store() == 0


def test_events_are_capped(store):
    a = _instance(store)
    a._event_keep = 3
    for i in range(6):
        _ingest(a, agent=f"agent-{i}")
    fresh = _instance(store)
    fresh.sync_from_store()
    assert len(fresh._events) == 3


def test_sync_rereads_below_the_last_revision(store):
    """A write that commits after a later-numbered one is still picked up (overlap window)."""
    a, b = _instance(store), _instance(store)
    _ingest(a)
    b.sync_from_store()
    late = SOCCommandCenter()
    late.attach_store(store)
    inc = late.incident_manager.create_incident("Late", "late commit", IncidentType.OTHER,
                                                IncidentPriority.P4_LOW, "org-a")
    late.flush_to_store()
    b._item_rev += 3                          # pretend B already saw revisions just past this write
    b.sync_from_store()
    assert inc.id in b.incident_manager._incidents
