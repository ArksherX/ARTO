"""Acknowledge-required escalation store — Stage 2 of the enforcement rollout.

Stage 1 (report_only) answers how often contracts lapse unacknowledged.
Stage 2 answers the follow-up: is anyone actually reading the queue?

Contracts must be acknowledged. A lapsed contract is still not revoked,
but it IS surfaced as a mandatory review finding — an operator cannot
clear their queue without explaining each unacknowledged contract. The
difference from Stage 1 is that Stage 1 silently records; Stage 2
actively blocks queue clearance, making a non-response visible to the
operator and their lead.

This is the stage most likely to reveal the real problem: a deadline that
nobody reads. If the acknowledgement rate under Stage 2 is still low, that
means the queue itself is broken, not just quiet — and enabling Stage 3
(revocation) on top of a broken queue would cause outages without improving
safety.

Per-tenant setting, defaulting to Stage 1. Nothing ever defaults to cutting
access.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from .contract import EscalationContract, EscalationContractStore

logger = logging.getLogger(__name__)


@dataclass
class UnacknowledgedFinding:
    """A contract that lapsed without acknowledgement under Stage 2.

    Unlike Stage 1's WouldHaveRevoked, this is surfaced as an active finding
    that blocks queue clearance — the operator must address it.
    """
    contract_id: str
    agent_id: str
    reason: str
    subject_token: Optional[str]
    opened_at: datetime
    deadline: datetime
    observed_at: datetime
    requires_review: bool = True


@dataclass
class AcknowledgeRequiredLedger:
    """Tracks Stage 2 operational state.

    Extends the Stage 1 pattern with an active finding queue that must be
    cleared before the operator can mark their review as complete.
    """
    opened: int = 0
    acknowledged: int = 0
    unacknowledged_findings: List[UnacknowledgedFinding] = field(default_factory=list)

    @property
    def lapsed(self) -> int:
        return len(self.unacknowledged_findings)

    @property
    def pending_review(self) -> List[UnacknowledgedFinding]:
        return [f for f in self.unacknowledged_findings if f.requires_review]

    def mark_reviewed(self, contract_id: str, reviewed_by: str) -> bool:
        """Mark an unacknowledged finding as reviewed (not acknowledged — that
        window closed). Returns True if found."""
        for finding in self.unacknowledged_findings:
            if finding.contract_id == contract_id:
                finding.requires_review = False
                logger.info(
                    "[escalation:ack-required] finding reviewed post-lapse by=%s contract=%s",
                    reviewed_by, contract_id,
                )
                return True
        return False

    def summary(self) -> dict:
        resolved = self.acknowledged + self.lapsed
        return {
            "contracts_opened": self.opened,
            "contracts_acknowledged": self.acknowledged,
            "contracts_lapsed": self.lapsed,
            "findings_pending_review": len(self.pending_review),
            "acknowledgement_rate": (self.acknowledged / resolved) if resolved else None,
            "stage": 2,
        }


def make_acknowledge_required_store(
    ledger: Optional[AcknowledgeRequiredLedger] = None,
):
    """Build a Stage 2 store.

    Returns (store, ledger). Like Stage 1, contracts open with real
    deadlines and acknowledgement works. Unlike Stage 1, a lapsed contract
    produces an active finding that blocks queue clearance — it's not just
    logged, it demands attention.

    Still no revocation. That is Stage 3.
    """
    ledger = ledger if ledger is not None else AcknowledgeRequiredLedger()

    def on_expire(contract: EscalationContract) -> None:
        finding = UnacknowledgedFinding(
            contract_id=contract.contract_id,
            agent_id=contract.agent_id,
            reason=contract.reason,
            subject_token=contract.subject_token,
            opened_at=contract.opened_at,
            deadline=contract.deadline,
            observed_at=datetime.now(timezone.utc),
        )
        ledger.unacknowledged_findings.append(finding)
        logger.warning(
            "[escalation:ack-required] UNACKNOWLEDGED contract lapsed — "
            "finding queued for mandatory review. agent=%s contract=%s "
            "reason=%r deadline=%s",
            contract.agent_id,
            contract.contract_id,
            contract.reason,
            contract.deadline.isoformat(),
        )

    store = EscalationContractStore(on_expire=on_expire)

    real_open = store.open
    real_ack = store.acknowledge

    def counting_open(**kwargs):
        contract = real_open(**kwargs)
        ledger.opened += 1
        logger.info(
            "[escalation:ack-required] contract opened agent=%s deadline=%s",
            contract.agent_id,
            contract.deadline.isoformat(),
        )
        return contract

    def counting_acknowledge(contract_id: str, **kwargs):
        contract = real_ack(contract_id, **kwargs)
        ledger.acknowledged += 1
        return contract

    store.open = counting_open
    store.acknowledge = counting_acknowledge
    return store, ledger
