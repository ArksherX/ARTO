"""Tests for Stage 2 — acknowledge-required escalation contracts."""
import time
from datetime import datetime, timedelta, timezone

import pytest
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from escalation_contract.acknowledge_required import (
    AcknowledgeRequiredLedger,
    UnacknowledgedFinding,
    make_acknowledge_required_store,
)
from escalation_contract.contract import ContractStatus


def test_open_and_acknowledge():
    store, ledger = make_acknowledge_required_store()
    contract = store.open(agent_id="agent-1", reason="test", window_seconds=60)
    assert ledger.opened == 1
    assert contract.status == ContractStatus.PENDING

    store.acknowledge(contract.contract_id, acknowledged_by="operator-1")
    assert ledger.acknowledged == 1
    assert ledger.lapsed == 0


def test_lapsed_contract_produces_finding():
    store, ledger = make_acknowledge_required_store()
    contract = store.open(agent_id="agent-1", reason="deceptive intent", window_seconds=0.01)
    time.sleep(0.05)
    expired = store.sweep_expired()

    assert len(expired) == 1
    assert expired[0].status == ContractStatus.EXPIRED
    assert ledger.lapsed == 1
    assert len(ledger.unacknowledged_findings) == 1

    finding = ledger.unacknowledged_findings[0]
    assert finding.contract_id == contract.contract_id
    assert finding.agent_id == "agent-1"
    assert finding.reason == "deceptive intent"
    assert finding.requires_review is True


def test_finding_blocks_queue_clearance():
    store, ledger = make_acknowledge_required_store()
    store.open(agent_id="agent-1", reason="test", window_seconds=0.01)
    time.sleep(0.05)
    store.sweep_expired()

    assert len(ledger.pending_review) == 1

    ledger.mark_reviewed(ledger.unacknowledged_findings[0].contract_id, reviewed_by="lead-1")
    assert len(ledger.pending_review) == 0


def test_mark_reviewed_returns_false_for_unknown():
    ledger = AcknowledgeRequiredLedger()
    assert ledger.mark_reviewed("nonexistent", reviewed_by="someone") is False


def test_summary_includes_stage():
    store, ledger = make_acknowledge_required_store()
    store.open(agent_id="agent-1", reason="test", window_seconds=60)
    summary = ledger.summary()
    assert summary["stage"] == 2
    assert summary["contracts_opened"] == 1
    assert summary["findings_pending_review"] == 0


def test_acknowledgement_rate_tracks_correctly():
    store, ledger = make_acknowledge_required_store()

    c1 = store.open(agent_id="agent-1", reason="ok", window_seconds=60)
    store.acknowledge(c1.contract_id, acknowledged_by="op-1")

    store.open(agent_id="agent-2", reason="missed", window_seconds=0.01)
    time.sleep(0.05)
    store.sweep_expired()

    summary = ledger.summary()
    assert summary["contracts_acknowledged"] == 1
    assert summary["contracts_lapsed"] == 1
    assert summary["acknowledgement_rate"] == 0.5


def test_multiple_findings_all_need_review():
    store, ledger = make_acknowledge_required_store()
    for i in range(3):
        store.open(agent_id=f"agent-{i}", reason=f"issue-{i}", window_seconds=0.01)
    time.sleep(0.05)
    store.sweep_expired()

    assert len(ledger.pending_review) == 3
    assert ledger.lapsed == 3

    ledger.mark_reviewed(ledger.unacknowledged_findings[0].contract_id, reviewed_by="lead")
    assert len(ledger.pending_review) == 2
