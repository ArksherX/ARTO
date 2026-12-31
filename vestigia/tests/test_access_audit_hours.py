from datetime import UTC, datetime

import pytest

from core.access_audit import AccessAuditLogger


def at(hour):
    return datetime(2027, 1, 4, hour, 30, tzinfo=UTC)


def test_reading_the_record_at_any_hour_is_ordinary(monkeypatch):
    monkeypatch.delenv("VESTIGIA_CLOSED_HOURS_UTC", raising=False)
    assert not any(AccessAuditLogger.is_suspicious(25, at(h)) for h in range(24))


def test_a_very_large_read_is_suspicious_at_any_hour(monkeypatch):
    monkeypatch.delenv("VESTIGIA_CLOSED_HOURS_UTC", raising=False)
    assert all(AccessAuditLogger.is_suspicious(1001, at(h)) for h in range(24))


@pytest.mark.parametrize("hours,closed", [("23-6", {23, 0, 1, 2, 3, 4, 5}), ("1-4", {1, 2, 3}), ("nonsense", set())])
def test_closed_hours_can_be_named(monkeypatch, hours, closed):
    monkeypatch.setenv("VESTIGIA_CLOSED_HOURS_UTC", hours)
    assert {h for h in range(24) if AccessAuditLogger.is_suspicious(1, at(h))} == closed
