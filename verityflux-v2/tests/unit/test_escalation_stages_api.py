"""
Per-tenant escalation stages through the real API and JWT path.

Covers what the endpoints add on top of escalation_contract's own tests:
contracts opened by tracked sessions land in the caller's tenant, one tenant
cannot see or acknowledge another's contracts, stage changes are admin-only,
and Stage 3 is refused with the gate's reasons.
"""

import os
import sys
import time

import jwt as pyjwt
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

SECRET = "escalation-stages-test-secret-32-bytes"


@pytest.fixture
def api(monkeypatch):
    from fastapi.testclient import TestClient
    from verityflux_enterprise.api.v2 import app
    from cognitive_firewall.stateful_intent_tracker import StatefulIntentTracker
    from escalation_contract import Stage3Gate, TenantEscalationManager

    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    main = next(mod for name, mod in sys.modules.items()
                if name.endswith("api.v2.main") and hasattr(mod, "_escalation_manager"))

    class Revoker:
        revoked = []

        def revoke(self, jti, reason=None, ttl=None):
            self.revoked.append(jti)

    mgr = TenantEscalationManager(revocation_list=Revoker(), gate=Stage3Gate(min_resolved_at_stage2=2))
    monkeypatch.setattr(main, "_escalation_manager", mgr)
    monkeypatch.setattr(main, "_intent_tracker", StatefulIntentTracker(escalation_store=mgr))
    return TestClient(app), mgr


def _h(org, role="admin"):
    token = pyjwt.encode({"sub": f"user-{org}", "org_id": org, "role": role}, SECRET, algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


def _open_for(mgr, org, window=60.0):
    from escalation_contract import reset_current_tenant, set_current_tenant
    t = set_current_tenant(org)
    try:
        return mgr.open(agent_id="agent-1", reason="turning point", window_seconds=window, subject_token="jti-1")
    finally:
        reset_current_tenant(t)


def test_report_is_scoped_to_callers_tenant(api):
    client, mgr = api
    _open_for(mgr, "org-a")
    a = client.get("/api/v1/escalation/report", headers=_h("org-a")).json()
    b = client.get("/api/v1/escalation/report", headers=_h("org-b")).json()
    assert a["tenant"] == "org-a" and a["summary"]["contracts_pending"] == 1
    assert b["tenant"] == "org-b" and b["summary"]["contracts_pending"] == 0
    assert a["stage"] == "1-report-only"


def test_acknowledge_own_contract(api):
    client, mgr = api
    c = _open_for(mgr, "org-a")
    r = client.post(f"/api/v1/escalation/contracts/{c.contract_id}/acknowledge", headers=_h("org-a"), json={})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "acknowledged" and r.json()["acknowledged_by"] == "user-org-a"


def test_cannot_acknowledge_another_tenants_contract(api):
    client, mgr = api
    c = _open_for(mgr, "org-a")
    r = client.post(f"/api/v1/escalation/contracts/{c.contract_id}/acknowledge", headers=_h("org-b"), json={})
    assert r.status_code == 404
    assert mgr.report("org-a")["summary"]["contracts_pending"] == 1


def test_late_acknowledgement_is_409(api):
    client, mgr = api
    c = _open_for(mgr, "org-a", window=0.0)
    time.sleep(0.01)
    r = client.post(f"/api/v1/escalation/contracts/{c.contract_id}/acknowledge", headers=_h("org-a"), json={})
    assert r.status_code == 409


def test_stage_change_requires_admin(api):
    client, _ = api
    r = client.put("/api/v1/escalation/stage", headers=_h("org-a", role="analyst"), json={"stage": 2})
    assert r.status_code == 403


def test_stage_change_is_per_tenant(api):
    client, mgr = api
    assert client.put("/api/v1/escalation/stage", headers=_h("org-a"), json={"stage": 2}).status_code == 200
    assert mgr.stage_for("org-a") == 2
    assert mgr.stage_for("org-b") == 1


def test_stage3_refused_with_reasons(api):
    client, _ = api
    r = client.put("/api/v1/escalation/stage", headers=_h("org-a"), json={"stage": 3})
    assert r.status_code == 409
    body = r.json()
    reasons = body["error"]["reasons"] if "error" in body else body["detail"]["reasons"]
    assert any("from Stage 2" in x for x in reasons)


def test_stage3_allowed_after_good_stage2_record(api):
    client, mgr = api
    client.put("/api/v1/escalation/stage", headers=_h("org-a"), json={"stage": 2})
    for _ in range(2):
        c = _open_for(mgr, "org-a")
        client.post(f"/api/v1/escalation/contracts/{c.contract_id}/acknowledge", headers=_h("org-a"), json={})
    gate = client.get("/api/v1/escalation/stage", headers=_h("org-a")).json()["stage3_gate"]
    assert gate["eligible"], gate
    r = client.put("/api/v1/escalation/stage", headers=_h("org-a"), json={"stage": 3})
    assert r.status_code == 200 and r.json()["stage"] == 3


def test_invalid_stage_rejected(api):
    client, _ = api
    assert client.put("/api/v1/escalation/stage", headers=_h("org-a"), json={"stage": 4}).status_code == 422


def test_tracked_turning_point_files_under_callers_tenant(api):
    client, mgr = api
    main = next(mod for name, mod in sys.modules.items()
                if name.endswith("api.v2.main") and hasattr(mod, "_track_for_tenant"))

    class FakeTracker:
        def track_interaction(self, **kwargs):
            return mgr.open(agent_id=kwargs["agent_id"], reason="tp", window_seconds=60)

    main._track_for_tenant(FakeTracker(), {"organization_id": "org-z"}, agent_id="agent-9")
    assert mgr.report("org-z")["summary"]["contracts_opened"] == 1
    assert mgr.report("default")["summary"]["contracts_opened"] == 0
