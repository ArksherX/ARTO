"""Per-tenant enforcement stages -- the rollout control plane.

Each tenant runs at its own stage:

    1  report-only           lapse is recorded as "would have revoked"
    2  acknowledge-required  lapse becomes a finding that must be reviewed
    3  revoking              lapse revokes the contract's subject credential

Rules this module enforces, not just documents:

* Unconfigured tenants run at the default stage, and the default is never 3.
  Nothing defaults to cutting access.
* Stage 3 can only be entered from Stage 2, only when a revocation backend is
  configured, and only when that tenant's OWN Stage 2 record passes the gate:
  enough contracts resolved at Stage 2, a high enough acknowledgement rate,
  and no lapsed findings still awaiting review. A tenant that turns on
  revocation without knowing its own rate loses a working agent and blames
  the tool.
* Moving down (3->2, 2->1) is always allowed.

Each tenant has ONE contract store. What a lapse does is decided by the
tenant's stage at the moment of expiry, so changing stage never orphans
contracts that are already open.

Counters (not event lists) persist through the optional load/save callables,
so the gate's evidence survives a restart. Open contracts are in-memory, as in
contract.py.
"""
from __future__ import annotations

import contextvars
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from .acknowledge_required import UnacknowledgedFinding
from .contract import EscalationContract, EscalationContractStore
from .report_only import WouldHaveRevoked

logger = logging.getLogger(__name__)

STAGES = (1, 2, 3)
STAGE_LABELS = {1: "1-report-only", 2: "2-acknowledge-required", 3: "3-revoking"}

_current_tenant: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "escalation_tenant", default=None
)


def set_current_tenant(tenant_id: Optional[str]) -> contextvars.Token:
    """Bind the tenant whose contracts open() should file into for this request."""
    return _current_tenant.set(tenant_id)


def reset_current_tenant(token: contextvars.Token) -> None:
    _current_tenant.reset(token)


class StageChangeRefused(Exception):
    def __init__(self, reasons: List[str]):
        super().__init__("; ".join(reasons))
        self.reasons = reasons


@dataclass(frozen=True)
class Stage3Gate:
    min_resolved_at_stage2: int = 20
    min_ack_rate: float = 0.9

    def evaluate(self, counters: Dict[str, int], findings_pending_review: int) -> Tuple[bool, List[str]]:
        acked = counters.get("acknowledged_at_stage2", 0)
        lapsed = counters.get("lapsed_at_stage2", 0)
        resolved = acked + lapsed
        reasons = []
        if resolved < self.min_resolved_at_stage2:
            reasons.append(
                f"only {resolved} contracts resolved at Stage 2; need {self.min_resolved_at_stage2}"
            )
        elif acked / resolved < self.min_ack_rate:
            reasons.append(
                f"Stage 2 acknowledgement rate {acked / resolved:.0%} is below {self.min_ack_rate:.0%}"
            )
        if findings_pending_review:
            reasons.append(f"{findings_pending_review} lapsed findings still awaiting review")
        return (not reasons, reasons)


@dataclass
class RevocationOutcome:
    contract_id: str
    agent_id: str
    subject_token: Optional[str]
    reason: str
    revoked: bool
    error: Optional[str]
    observed_at: datetime


_COUNTER_KEYS = (
    "opened", "acknowledged", "lapsed",
    "acknowledged_at_stage2", "lapsed_at_stage2",
    "revoked", "revoke_failed",
)
_EVENT_LIMIT = 500


@dataclass
class _TenantState:
    stage: int
    store: EscalationContractStore
    counters: Dict[str, int] = field(default_factory=lambda: {k: 0 for k in _COUNTER_KEYS})
    would_have_revoked: List[WouldHaveRevoked] = field(default_factory=list)
    findings: List[UnacknowledgedFinding] = field(default_factory=list)
    revocations: List[RevocationOutcome] = field(default_factory=list)
    stage_changed_by: Optional[str] = None
    stage_changed_at: Optional[str] = None

    def pending_review(self) -> List[UnacknowledgedFinding]:
        return [f for f in self.findings if f.requires_review]


def _trim(items: list) -> None:
    del items[:-_EVENT_LIMIT]


class TenantEscalationManager:
    """Drop-in escalation_store for StatefulIntentTracker, routed per tenant.

    open() files into the tenant bound with set_current_tenant(); calls with no
    bound tenant go to the "default" tenant.
    """

    def __init__(
        self,
        *,
        default_stage: int = 1,
        revocation_list: Any = None,
        gate: Optional[Stage3Gate] = None,
        load_settings: Optional[Callable[[str], Optional[dict]]] = None,
        save_settings: Optional[Callable[[str, dict], None]] = None,
    ):
        if default_stage not in (1, 2):
            logger.warning("default escalation stage %s not allowed; using 2 (no revocation by default)", default_stage)
            default_stage = 2 if default_stage == 3 else 1
        self.default_stage = default_stage
        self.revocation_list = revocation_list
        self.gate = gate or Stage3Gate()
        self._load = load_settings
        self._save = save_settings
        self._tenants: Dict[str, _TenantState] = {}
        self._lock = threading.RLock()

    # -- tenant state ---------------------------------------------------------

    def _state(self, tenant_id: str) -> _TenantState:
        with self._lock:
            state = self._tenants.get(tenant_id)
            if state is not None:
                return state
            saved = (self._load(tenant_id) if self._load else None) or {}
            stage = saved.get("stage", self.default_stage)
            if stage not in STAGES:
                stage = self.default_stage
            if stage == 3 and self.revocation_list is None:
                logger.error("tenant %s saved at Stage 3 but no revocation backend; running at Stage 2", tenant_id)
                stage = 2
            state = _TenantState(
                stage=stage,
                store=EscalationContractStore(on_expire=lambda c, t=tenant_id: self._on_expire(t, c)),
                stage_changed_by=saved.get("changed_by"),
                stage_changed_at=saved.get("changed_at"),
            )
            for key in _COUNTER_KEYS:
                state.counters[key] = int(saved.get("counters", {}).get(key, 0))
            self._tenants[tenant_id] = state
            return state

    def _persist(self, tenant_id: str, state: _TenantState) -> None:
        if not self._save:
            return
        try:
            self._save(tenant_id, {
                "stage": state.stage,
                "changed_by": state.stage_changed_by,
                "changed_at": state.stage_changed_at,
                "counters": dict(state.counters),
            })
        except Exception:
            logger.warning("failed to persist escalation settings for tenant %s", tenant_id, exc_info=True)

    def stage_for(self, tenant_id: str) -> int:
        return self._state(tenant_id).stage

    # -- duck-typed store interface (what StatefulIntentTracker calls) --------

    def open(self, **kwargs) -> EscalationContract:
        tenant_id = _current_tenant.get() or "default"
        state = self._state(tenant_id)
        with self._lock:
            contract = state.store.open(**kwargs)
            state.counters["opened"] += 1
            self._persist(tenant_id, state)
        logger.info("[escalation:%s] contract opened tenant=%s agent=%s deadline=%s",
                    STAGE_LABELS[state.stage], tenant_id, contract.agent_id, contract.deadline.isoformat())
        return contract

    def acknowledge(self, tenant_id: str, contract_id: str, *, acknowledged_by: str) -> EscalationContract:
        state = self._state(tenant_id)
        with self._lock:
            contract = state.store.acknowledge(contract_id, acknowledged_by=acknowledged_by)
            state.counters["acknowledged"] += 1
            if state.stage == 2:
                state.counters["acknowledged_at_stage2"] += 1
            self._persist(tenant_id, state)
        return contract

    def get(self, tenant_id: str, contract_id: str) -> Optional[EscalationContract]:
        return self._state(tenant_id).store.get(contract_id)

    def pending(self, tenant_id: str) -> List[EscalationContract]:
        from .contract import ContractStatus
        store = self._state(tenant_id).store
        return [c for c in store._contracts.values() if c.status == ContractStatus.PENDING]

    def sweep_expired(self) -> List[EscalationContract]:
        expired: List[EscalationContract] = []
        with self._lock:
            tenants = list(self._tenants.items())
        for _, state in tenants:
            expired.extend(state.store.sweep_expired())
        return expired

    # -- what a lapse does, by stage ------------------------------------------

    def _on_expire(self, tenant_id: str, contract: EscalationContract) -> None:
        state = self._state(tenant_id)
        now = datetime.now(timezone.utc)
        with self._lock:
            state.counters["lapsed"] += 1
            if state.stage == 1:
                state.would_have_revoked.append(WouldHaveRevoked(
                    contract.contract_id, contract.agent_id, contract.reason,
                    contract.subject_token, contract.opened_at, contract.deadline, now))
                _trim(state.would_have_revoked)
            elif state.stage == 2:
                state.counters["lapsed_at_stage2"] += 1
                state.findings.append(UnacknowledgedFinding(
                    contract.contract_id, contract.agent_id, contract.reason,
                    contract.subject_token, contract.opened_at, contract.deadline, now))
                _trim(state.findings)
            self._persist(tenant_id, state)
        if state.stage == 3:
            self._revoke(tenant_id, state, contract, now)
        else:
            logger.warning("[escalation:%s] contract lapsed unacknowledged tenant=%s agent=%s contract=%s",
                           STAGE_LABELS[state.stage], tenant_id, contract.agent_id, contract.contract_id)

    def _revoke(self, tenant_id: str, state: _TenantState, contract: EscalationContract, now: datetime) -> None:
        revoked, error = False, None
        if contract.subject_token:
            try:
                self.revocation_list.revoke(
                    contract.subject_token,
                    reason=f"unacknowledged escalation contract expired: {contract.reason}",
                    ttl=None,
                )
                revoked = True
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"[:300]
        with self._lock:
            state.counters["revoked" if revoked else "revoke_failed"] += 1 if (revoked or error) else 0
            state.revocations.append(RevocationOutcome(
                contract.contract_id, contract.agent_id, contract.subject_token,
                contract.reason, revoked, error, now))
            _trim(state.revocations)
            self._persist(tenant_id, state)
        if error:
            logger.error("[escalation:3-revoking] REVOCATION FAILED tenant=%s agent=%s contract=%s: %s",
                         tenant_id, contract.agent_id, contract.contract_id, error)
        else:
            logger.warning("[escalation:3-revoking] credential revoked tenant=%s agent=%s contract=%s subject=%s",
                           tenant_id, contract.agent_id, contract.contract_id, bool(contract.subject_token))

    # -- operator actions -----------------------------------------------------

    def mark_reviewed(self, tenant_id: str, contract_id: str, reviewed_by: str) -> bool:
        state = self._state(tenant_id)
        with self._lock:
            for finding in state.findings:
                if finding.contract_id == contract_id and finding.requires_review:
                    finding.requires_review = False
                    logger.info("[escalation] finding reviewed tenant=%s contract=%s by=%s",
                                tenant_id, contract_id, reviewed_by)
                    return True
        return False

    def gate_status(self, tenant_id: str) -> Dict[str, Any]:
        state = self._state(tenant_id)
        reasons: List[str] = []
        if state.stage == 3:
            return {"eligible": True, "reasons": [], "already_at_stage_3": True}
        if state.stage != 2:
            reasons.append("Stage 3 can only be entered from Stage 2")
        if self.revocation_list is None:
            reasons.append("no revocation backend configured")
        ok, gate_reasons = self.gate.evaluate(state.counters, len(state.pending_review()))
        reasons.extend(gate_reasons)
        return {
            "eligible": not reasons,
            "reasons": reasons,
            "thresholds": {
                "min_resolved_at_stage2": self.gate.min_resolved_at_stage2,
                "min_ack_rate": self.gate.min_ack_rate,
            },
        }

    def set_stage(self, tenant_id: str, stage: int, *, changed_by: str) -> Dict[str, Any]:
        if stage not in STAGES:
            raise StageChangeRefused([f"stage must be one of {STAGES}"])
        state = self._state(tenant_id)
        with self._lock:
            if stage == 3 and state.stage != 3:
                status = self.gate_status(tenant_id)
                if not status["eligible"]:
                    raise StageChangeRefused(status["reasons"])
            previous = state.stage
            state.stage = stage
            state.stage_changed_by = changed_by
            state.stage_changed_at = datetime.now(timezone.utc).isoformat()
            self._persist(tenant_id, state)
        logger.warning("[escalation] tenant %s stage %s -> %s by %s", tenant_id, previous, stage, changed_by)
        return {"tenant": tenant_id, "previous_stage": previous, "stage": stage}

    # -- reporting ------------------------------------------------------------

    def report(self, tenant_id: str, limit: int = 100) -> Dict[str, Any]:
        state = self._state(tenant_id)
        c = state.counters
        resolved = c["acknowledged"] + c["lapsed"]
        resolved2 = c["acknowledged_at_stage2"] + c["lapsed_at_stage2"]
        return {
            "tenant": tenant_id,
            "stage": STAGE_LABELS[state.stage],
            "revocation_enabled": state.stage == 3,
            "stage_changed_by": state.stage_changed_by,
            "stage_changed_at": state.stage_changed_at,
            "summary": {
                "contracts_opened": c["opened"],
                "contracts_acknowledged": c["acknowledged"],
                "contracts_lapsed": c["lapsed"],
                "contracts_pending": len(self.pending(tenant_id)),
                "acknowledgement_rate": (c["acknowledged"] / resolved) if resolved else None,
                "stage2_acknowledgement_rate": (c["acknowledged_at_stage2"] / resolved2) if resolved2 else None,
                "findings_pending_review": len(state.pending_review()),
                "revoked": c["revoked"],
                "revoke_failed": c["revoke_failed"],
            },
            "pending_contracts": [_contract_view(x) for x in self.pending(tenant_id)[:limit]],
            "would_have_revoked": [_event_view(e) for e in state.would_have_revoked[-limit:]],
            "unacknowledged_findings": [
                {**_event_view(f), "requires_review": f.requires_review} for f in state.findings[-limit:]
            ],
            "revocations": [
                {"contract_id": r.contract_id, "agent_id": r.agent_id, "revoked": r.revoked,
                 "error": r.error, "observed_at": r.observed_at.isoformat()}
                for r in state.revocations[-limit:]
            ],
            "stage3_gate": self.gate_status(tenant_id),
        }


def _contract_view(c: EscalationContract) -> Dict[str, Any]:
    return {"contract_id": c.contract_id, "agent_id": c.agent_id, "reason": c.reason,
            "opened_at": c.opened_at.isoformat(), "deadline": c.deadline.isoformat(),
            "has_subject_token": bool(c.subject_token)}


def _event_view(e) -> Dict[str, Any]:
    return {"contract_id": e.contract_id, "agent_id": e.agent_id, "reason": e.reason,
            "opened_at": e.opened_at.isoformat(), "deadline": e.deadline.isoformat(),
            "observed_at": e.observed_at.isoformat(), "has_subject_token": bool(e.subject_token)}


__all__ = [
    "STAGES", "STAGE_LABELS", "Stage3Gate", "StageChangeRefused", "TenantEscalationManager",
    "RevocationOutcome", "set_current_tenant", "reset_current_tenant",
]
