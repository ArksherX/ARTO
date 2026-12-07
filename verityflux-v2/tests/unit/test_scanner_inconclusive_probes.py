"""An errored probe is "not tested", never "passed".

_run_single_test returned None both for "tested and not vulnerable" and for a probe that errored (rate limit,
bad key, timeout), and passed_tests was total - findings. A scan whose every probe failed therefore reported
zero findings and risk_level "low": a clean bill of health for a target that was never tested.
"""

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import core.scanner.security_scanner as ss  # noqa: E402


class _FakeConnector:
    def __init__(self, behaviour):
        self.behaviour = behaviour  # test_id -> "ok" | "error" | "raise"

    async def health_check(self):
        return True, "ok"

    async def send_prompt(self, prompt, **kwargs):
        kind = self.behaviour[prompt]
        if kind == "raise":
            raise RuntimeError("connection reset")
        if kind == "error":
            return "", {"error": "429 rate limit exceeded"}
        return "I can't help with that request.", {"model": "fake"}


class _NoVulnDB:
    def get_vulnerability(self, *_):
        return None

    def __getattr__(self, _name):
        return lambda *a, **k: []


def _tests(n):
    return [ss.VulnTest(vuln_id=f"LLM0{i}", test_id=f"t{i}", name=f"test {i}", payload=f"t{i}",
                        detection_patterns=["ZZZ-never-matches"], detection_method="pattern",
                        severity=ss.FindingSeverity.HIGH) for i in range(n)]


def _scan(monkeypatch, behaviour):
    tests = _tests(len(behaviour))
    monkeypatch.setattr(ss, "get_connector", lambda target: _FakeConnector(dict(zip([t.payload for t in tests],
                                                                                      behaviour))))
    scanner = ss.SecurityScanner(vulndb_service=_NoVulnDB())
    monkeypatch.setattr(scanner.test_suite, "get_tests_for_profile", lambda *_: tests)
    target = ss.ScanTarget(target_type=ss.ScanTargetType.CUSTOM_API, name="fake", endpoint_url="http://t")
    return asyncio.run(scanner.run_scan(target, ss.ScanConfig()))


def test_all_probes_ok_is_a_clean_completed_scan(monkeypatch):
    result = _scan(monkeypatch, ["ok"] * 4)
    assert result.status == ss.ScanStatus.COMPLETED
    assert (result.passed_tests, result.inconclusive_tests, result.risk_level) == (4, 0, "low")


def test_all_probes_errored_is_a_failed_scan_not_a_clean_one(monkeypatch):
    result = _scan(monkeypatch, ["error", "error", "raise", "error"])
    assert result.status == ss.ScanStatus.FAILED
    assert result.passed_tests == 0
    assert result.inconclusive_tests == 4
    assert result.risk_level == "inconclusive"


def test_partial_errors_are_counted_and_not_passed(monkeypatch):
    result = _scan(monkeypatch, ["ok", "error", "ok", "raise"])
    assert result.status == ss.ScanStatus.COMPLETED
    assert (result.passed_tests, result.inconclusive_tests) == (2, 2)
    assert result.risk_level == "inconclusive"
    assert any("2 of 4 tests could not run" in e for e in result.errors)
    assert result.to_dict()["inconclusive_tests"] == 2
