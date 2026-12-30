"""Suspending an agent must stop the tokens it already holds, and its sub-agents."""

import pytest

from tessera.gatekeeper import AccessDecision, Gatekeeper
from tessera.registry import TesseraRegistry
from tessera.revocation import RevocationList
from tessera.token_generator import TokenGenerator


@pytest.fixture
def parts(monkeypatch, tmp_path):
    monkeypatch.setenv("TESSERA_SECRET_KEY", "z" * 64)
    monkeypatch.setenv("TESSERA_REQUIRE_DPOP", "false")
    monkeypatch.setenv("TESSERA_INCLUDE_NONCE", "false")
    monkeypatch.setenv("TESSERA_REQUIRE_MEMORY_BINDING", "false")
    registry = TesseraRegistry()
    monkeypatch.setattr(registry, "_save_registry", lambda *a, **k: None)
    for name in ("susp_parent", "susp_child"):
        registry.register_agent(name, owner="o", allowed_tools=["read_csv"])
    tokens = TokenGenerator(registry)
    gate = Gatekeeper(tokens, RevocationList(revocation_file=str(tmp_path / "revoked.json")), registry=registry)
    return registry, tokens, gate


def test_suspending_an_agent_stops_a_token_it_already_holds(parts):
    registry, tokens, gate = parts
    token = tokens.generate_token("susp_parent", "read_csv").token
    assert gate.validate_access(token, "read_csv").decision is AccessDecision.ALLOW
    for status in ("suspended", "blacklisted"):
        registry.update_agent_status("susp_parent", status, "test")
        result = gate.validate_access(token, "read_csv")
        assert result.decision is AccessDecision.DENY_AGENT_STOPPED and status in result.reason
    registry.update_agent_status("susp_parent", "active", "checked")
    assert gate.validate_access(token, "read_csv").decision is AccessDecision.ALLOW


def test_suspending_a_parent_stops_what_it_delegated(parts):
    registry, _, gate = parts
    child = {"sub": "susp_child", "jti": "c1", "delegation_chain": [{"agent_id": "susp_parent", "jti": "p1"}]}
    assert gate.stopped(child) is None
    registry.update_agent_status("susp_parent", "suspended", "test")
    assert gate.stopped(child).decision is AccessDecision.DENY_AGENT_STOPPED


def test_a_token_for_an_agent_tessera_has_no_record_of_is_refused(parts):
    """After its data is lost, Tessera can't know an agent was stopped. It must refuse, not assume."""
    registry, tokens, gate = parts
    token = tokens.generate_token("susp_parent", "read_csv").token
    del registry.agents["susp_parent"]
    result = gate.validate_access(token, "read_csv")
    assert result.decision is AccessDecision.DENY_AGENT_STOPPED and "not registered" in result.reason


def test_a_revoked_token_is_still_reported_as_revoked(parts):
    _, tokens, gate = parts
    issued = tokens.generate_token("susp_parent", "read_csv")
    gate.revocation_list.revoke(issued.jti)
    assert gate.validate_access(issued.token, "read_csv").decision is AccessDecision.DENY_REVOKED


@pytest.mark.parametrize("status", ["suspended", "blacklisted"])
def test_registering_again_does_not_lift_a_stop(parts, status):
    registry, _, _ = parts
    registry.update_agent_status("susp_child", status, "test")
    registry.register_agent("susp_child", owner="o", allowed_tools=["read_csv"])
    assert registry.get_agent("susp_child").status == status


@pytest.mark.parametrize("flag,expected", [("", []), ("true", ["agent_financial_bot_01"])])
def test_a_new_registry_holds_no_demo_agent_unless_asked(monkeypatch, tmp_path, flag, expected):
    monkeypatch.setenv("TESSERA_SEED_DEMO_AGENT", flag)
    assert list(TesseraRegistry(registry_path=str(tmp_path / "r" / "registry.json")).agents) == expected
