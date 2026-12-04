import time

import pytest

from escalation_contract import (
    Stage3Gate,
    StageChangeRefused,
    TenantEscalationManager,
    reset_current_tenant,
    set_current_tenant,
)
from escalation_contract.contract import ContractExpiredError


class FakeRevocationList:
    def __init__(self, fail=False):
        self.revoked = []
        self.fail = fail

    def revoke(self, jti, reason=None, ttl=None):
        if self.fail:
            raise RuntimeError("tessera unreachable")
        self.revoked.append(jti)


def _open(mgr, tenant, window=60.0, token="jti-1", agent="agent-1"):
    t = set_current_tenant(tenant)
    try:
        return mgr.open(agent_id=agent, reason="turning point", window_seconds=window, subject_token=token)
    finally:
        reset_current_tenant(t)


def _lapse(mgr, tenant, token="jti-1"):
    _open(mgr, tenant, window=0.0, token=token)
    time.sleep(0.01)
    mgr.sweep_expired()


def _to_stage2_with_history(mgr, tenant, acked, lapsed, reviewer="ops"):
    mgr.set_stage(tenant, 2, changed_by=reviewer)
    for _ in range(acked):
        c = _open(mgr, tenant)
        mgr.acknowledge(tenant, c.contract_id, acknowledged_by=reviewer)
    for _ in range(lapsed):
        _lapse(mgr, tenant)
    for f in mgr.report(tenant)["unacknowledged_findings"]:
        mgr.mark_reviewed(tenant, f["contract_id"], reviewer)


def test_unconfigured_tenant_runs_at_stage_1():
    assert TenantEscalationManager().stage_for("acme") == 1


def test_default_stage_can_never_be_revoking():
    mgr = TenantEscalationManager(default_stage=3, revocation_list=FakeRevocationList())
    assert mgr.stage_for("acme") == 2


def test_contracts_are_filed_per_tenant():
    mgr = TenantEscalationManager()
    _open(mgr, "acme")
    _open(mgr, "acme")
    _open(mgr, "globex")
    assert mgr.report("acme")["summary"]["contracts_opened"] == 2
    assert mgr.report("globex")["summary"]["contracts_opened"] == 1
    assert mgr.pending("globex")[0].contract_id not in {c.contract_id for c in mgr.pending("acme")}


def test_one_tenant_cannot_acknowledge_anothers_contract():
    mgr = TenantEscalationManager()
    c = _open(mgr, "acme")
    with pytest.raises(Exception):
        mgr.acknowledge("globex", c.contract_id, acknowledged_by="intruder")
    assert mgr.report("acme")["summary"]["contracts_pending"] == 1


def test_stage1_lapse_is_recorded_not_acted_on():
    rl = FakeRevocationList()
    mgr = TenantEscalationManager(revocation_list=rl)
    _lapse(mgr, "acme")
    r = mgr.report("acme")
    assert r["summary"]["contracts_lapsed"] == 1
    assert len(r["would_have_revoked"]) == 1
    assert rl.revoked == []


def test_stage2_lapse_becomes_finding_until_reviewed():
    mgr = TenantEscalationManager(revocation_list=FakeRevocationList())
    mgr.set_stage("acme", 2, changed_by="ops")
    _lapse(mgr, "acme")
    r = mgr.report("acme")
    assert r["summary"]["findings_pending_review"] == 1
    cid = r["unacknowledged_findings"][0]["contract_id"]
    assert mgr.mark_reviewed("acme", cid, "ops")
    assert mgr.report("acme")["summary"]["findings_pending_review"] == 0


def test_stage3_refused_from_stage1():
    mgr = TenantEscalationManager(revocation_list=FakeRevocationList())
    with pytest.raises(StageChangeRefused) as exc:
        mgr.set_stage("acme", 3, changed_by="ops")
    assert any("from Stage 2" in r for r in exc.value.reasons)


def test_stage3_refused_without_revocation_backend():
    mgr = TenantEscalationManager(gate=Stage3Gate(min_resolved_at_stage2=1))
    _to_stage2_with_history(mgr, "acme", acked=5, lapsed=0)
    with pytest.raises(StageChangeRefused) as exc:
        mgr.set_stage("acme", 3, changed_by="ops")
    assert any("revocation backend" in r for r in exc.value.reasons)


def test_stage3_refused_on_too_little_evidence():
    mgr = TenantEscalationManager(revocation_list=FakeRevocationList(), gate=Stage3Gate(min_resolved_at_stage2=10))
    _to_stage2_with_history(mgr, "acme", acked=3, lapsed=0)
    with pytest.raises(StageChangeRefused) as exc:
        mgr.set_stage("acme", 3, changed_by="ops")
    assert any("only 3 contracts" in r for r in exc.value.reasons)


def test_stage3_refused_on_low_ack_rate():
    mgr = TenantEscalationManager(revocation_list=FakeRevocationList(),
                                  gate=Stage3Gate(min_resolved_at_stage2=4, min_ack_rate=0.9))
    _to_stage2_with_history(mgr, "acme", acked=3, lapsed=1)
    with pytest.raises(StageChangeRefused) as exc:
        mgr.set_stage("acme", 3, changed_by="ops")
    assert any("acknowledgement rate" in r for r in exc.value.reasons)


def test_stage3_refused_while_findings_unreviewed():
    mgr = TenantEscalationManager(revocation_list=FakeRevocationList(),
                                  gate=Stage3Gate(min_resolved_at_stage2=2, min_ack_rate=0.5))
    mgr.set_stage("acme", 2, changed_by="ops")
    for _ in range(3):
        c = _open(mgr, "acme")
        mgr.acknowledge("acme", c.contract_id, acknowledged_by="ops")
    _lapse(mgr, "acme")
    with pytest.raises(StageChangeRefused) as exc:
        mgr.set_stage("acme", 3, changed_by="ops")
    assert any("awaiting review" in r for r in exc.value.reasons)


def test_stage3_allowed_on_tenants_own_good_record_and_revokes():
    rl = FakeRevocationList()
    mgr = TenantEscalationManager(revocation_list=rl, gate=Stage3Gate(min_resolved_at_stage2=5))
    _to_stage2_with_history(mgr, "acme", acked=5, lapsed=0)
    mgr.set_stage("acme", 3, changed_by="ops")
    _lapse(mgr, "acme", token="jti-bad")
    assert rl.revoked == ["jti-bad"]
    assert mgr.report("acme")["summary"]["revoked"] == 1


def test_gate_uses_only_that_tenants_record():
    rl = FakeRevocationList()
    mgr = TenantEscalationManager(revocation_list=rl, gate=Stage3Gate(min_resolved_at_stage2=5))
    _to_stage2_with_history(mgr, "acme", acked=5, lapsed=0)
    mgr.set_stage("globex", 2, changed_by="ops")
    with pytest.raises(StageChangeRefused):
        mgr.set_stage("globex", 3, changed_by="ops")


def test_failed_revocation_is_recorded_not_hidden():
    rl = FakeRevocationList()
    mgr = TenantEscalationManager(revocation_list=rl, gate=Stage3Gate(min_resolved_at_stage2=1))
    _to_stage2_with_history(mgr, "acme", acked=1, lapsed=0)
    mgr.set_stage("acme", 3, changed_by="ops")
    rl.fail = True
    _lapse(mgr, "acme")
    r = mgr.report("acme")
    assert r["summary"]["revoke_failed"] == 1
    assert r["revocations"][-1]["revoked"] is False and "unreachable" in r["revocations"][-1]["error"]


def test_moving_down_is_always_allowed():
    mgr = TenantEscalationManager(revocation_list=FakeRevocationList(), gate=Stage3Gate(min_resolved_at_stage2=1))
    _to_stage2_with_history(mgr, "acme", acked=1, lapsed=0)
    mgr.set_stage("acme", 3, changed_by="ops")
    mgr.set_stage("acme", 1, changed_by="ops")
    assert mgr.stage_for("acme") == 1


def test_open_contract_follows_stage_at_expiry():
    rl = FakeRevocationList()
    mgr = TenantEscalationManager(revocation_list=rl, gate=Stage3Gate(min_resolved_at_stage2=1))
    _to_stage2_with_history(mgr, "acme", acked=1, lapsed=0)
    mgr.set_stage("acme", 3, changed_by="ops")
    _open(mgr, "acme", window=0.05, token="jti-open")
    mgr.set_stage("acme", 1, changed_by="ops")
    time.sleep(0.06)
    mgr.sweep_expired()
    assert rl.revoked == []
    assert len(mgr.report("acme")["would_have_revoked"]) == 1


def test_counters_and_stage_survive_restart():
    saved = {}
    load, save = saved.get, saved.__setitem__
    mgr = TenantEscalationManager(revocation_list=FakeRevocationList(), load_settings=load, save_settings=save,
                                  gate=Stage3Gate(min_resolved_at_stage2=3))
    _to_stage2_with_history(mgr, "acme", acked=3, lapsed=0)
    restarted = TenantEscalationManager(revocation_list=FakeRevocationList(), load_settings=load, save_settings=save,
                                        gate=Stage3Gate(min_resolved_at_stage2=3))
    assert restarted.stage_for("acme") == 2
    restarted.set_stage("acme", 3, changed_by="ops")


def test_saved_stage3_without_backend_runs_at_stage2():
    saved = {"acme": {"stage": 3, "counters": {}}}
    mgr = TenantEscalationManager(load_settings=saved.get)
    assert mgr.stage_for("acme") == 2


def test_late_acknowledgement_is_refused():
    mgr = TenantEscalationManager()
    c = _open(mgr, "acme", window=0.0)
    time.sleep(0.01)
    with pytest.raises(ContractExpiredError):
        mgr.acknowledge("acme", c.contract_id, acknowledged_by="ops")
