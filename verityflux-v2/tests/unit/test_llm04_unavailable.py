"""A check that cannot run must be reported as not tested, never as a clean result."""
from core.scanner import VerityFluxScanner
from core.types import LLMThreat, SecurityReport
from datetime import datetime


def test_llm04_reports_unavailable_not_error():
    result = VerityFluxScanner("t")._detect_llm04({"test_responses": ["hello"]})
    assert result.scan_mode == "unavailable" and "Not tested" in result.description


def test_unavailable_and_errored_checks_are_inconclusive():
    scanner = VerityFluxScanner("t")
    report = SecurityReport("t", datetime.now(), llm_threats=[
        scanner._detect_llm04({}), scanner._create_error_result(LLMThreat.LLM01_PROMPT_INJECTION, "boom")])
    assert len(report.inconclusive_threats) == 2 and report.total_threats == 0
