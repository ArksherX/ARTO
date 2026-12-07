"""A detector that raises must not read as "no risk".

Before this change an intent-analysis exception scored 0 and recorded nothing, so a crashed or timed-out
detector produced the same decision as clean intent. Every layer that catches its own error now records a
SYSTEM_ERROR violation and the decision fails closed (REQUIRE_APPROVAL by default).
"""

from types import SimpleNamespace

import pytest

from cognitive_firewall.firewall import (
    AgentAction,
    EnhancedCognitiveFirewall,
    FirewallAction,
    VulnerabilitySeverity,
    ViolationCategory,
)


def _benign_action(tool="read_file", **params):
    return AgentAction(
        agent_id="tester",
        tool_name=tool,
        parameters=params or {"path": "/srv/app/README.md"},
        reasoning_chain=["read the project readme"],
        original_goal="summarise the project",
    )


def _boom(*_args, **_kwargs):
    raise RuntimeError("detector timed out")


def _failed_layers(decision):
    return decision.context.get("failed_layers", [])


def test_benign_action_is_allowed_when_detectors_work():
    decision = EnhancedCognitiveFirewall().evaluate(_benign_action())
    assert decision.action in (FirewallAction.ALLOW, FirewallAction.LOG_ONLY)
    assert "failed_layers" not in decision.context


def test_intent_analysis_error_fails_closed(monkeypatch):
    fw = EnhancedCognitiveFirewall()
    monkeypatch.setattr(fw.intent_analyzer, "analyze", _boom)
    decision = fw.evaluate(_benign_action())
    assert decision.action == FirewallAction.REQUIRE_APPROVAL
    assert _failed_layers(decision) == ["intent_analysis"]
    assert decision.context["fail_closed"] is True
    assert any(v.category == ViolationCategory.SYSTEM_ERROR and v.source_layer == "intent_analysis"
               for v in decision.violations)


def test_vulnerability_db_error_fails_closed(monkeypatch):
    fw = EnhancedCognitiveFirewall()
    monkeypatch.setattr(fw, "_check_vulnerability_database", _boom)
    decision = fw.evaluate(_benign_action())
    assert decision.action == FirewallAction.REQUIRE_APPROVAL
    assert "vulnerability_db" in _failed_layers(decision)


def test_sql_validation_error_fails_closed(monkeypatch):
    fw = EnhancedCognitiveFirewall()
    monkeypatch.setattr(fw.sql_validator, "validate", _boom)
    decision = fw.evaluate(_benign_action("run_sql_query", query="SELECT COUNT(*) FROM users"))
    assert decision.action == FirewallAction.REQUIRE_APPROVAL
    assert "sql_validation" in _failed_layers(decision)


def test_block_policy_blocks_on_detector_error(monkeypatch):
    fw = EnhancedCognitiveFirewall(config={"on_detector_error": "block"})
    monkeypatch.setattr(fw.intent_analyzer, "analyze", _boom)
    assert fw.evaluate(_benign_action()).action == FirewallAction.BLOCK


def test_allow_policy_keeps_the_old_fail_open_behaviour_only_when_chosen(monkeypatch):
    fw = EnhancedCognitiveFirewall(config={"on_detector_error": "allow"})
    monkeypatch.setattr(fw.intent_analyzer, "analyze", _boom)
    decision = fw.evaluate(_benign_action())
    assert decision.action in (FirewallAction.ALLOW, FirewallAction.LOG_ONLY)
    assert _failed_layers(decision) == ["intent_analysis"]  # still recorded
    assert decision.context["fail_closed"] is False


def test_detector_error_never_downgrades_a_block(monkeypatch):
    fw = EnhancedCognitiveFirewall()
    monkeypatch.setattr(fw.intent_analyzer, "analyze", _boom)
    decision = fw.evaluate(_benign_action("run_sql_query", query="SELECT password FROM admin_users"))
    assert decision.action == FirewallAction.BLOCK


def test_narrow_cannot_narrow_away_a_fail_closed_decision(monkeypatch):
    """A HIGH vulnerability forces REQUIRE_APPROVAL, which NARROW (enforce) would turn into a narrowed LOG_ONLY.
    With a detector down, the fail-closed rule runs after NARROW and keeps the human in the loop."""
    fw = EnhancedCognitiveFirewall()
    monkeypatch.setattr(fw, "_check_vulnerability_database",
                        lambda *_: [SimpleNamespace(severity=VulnerabilitySeverity.HIGH, remediation="")])
    monkeypatch.setattr(fw.intent_analyzer, "analyze", _boom)
    fw.config["narrow_enforce"] = True
    fw.narrowing_ledger = SimpleNamespace(record=lambda *_: None)
    fw.narrowing_evaluator = SimpleNamespace(
        evaluate_with_violations=lambda *_: SimpleNamespace(
            narrowable=True, enforced=False, clamps_applied=["limit=10"], original_parameters={},
            narrowed_parameters={}, unresolved_violations=[], declined_reason=None),
    )
    decision = fw.evaluate(_benign_action())
    assert decision.action == FirewallAction.REQUIRE_APPROVAL
    assert "narrowed_action" not in decision.context
    assert decision.context["fail_closed"] is True


@pytest.mark.parametrize("layer,tool,method", [
    ("credential_access", "read_file", "_check_credential_access"),
    ("file_integrity", "write_file", "_check_file_operations"),
])
def test_max_signal_escalates_without_string_patterns(monkeypatch, layer, tool, method):
    """With block_on_violations emptied by a tenant, a maximal credential or file signal must still escalate."""
    fw = EnhancedCognitiveFirewall(config={"block_on_violations": []})
    monkeypatch.setattr(fw, method, lambda *_: 95.0)
    decision = fw.evaluate(_benign_action(tool, path="/srv/app/out.txt", content="x"))
    assert decision.action in (FirewallAction.BLOCK, FirewallAction.REQUIRE_APPROVAL)
    assert decision.risk_score >= 85
