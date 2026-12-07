"""Missing or unreadable identity signals must not raise identity confidence."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api.v2.main import _identity_confidence_score  # noqa: E402


def test_explicitly_valid_identity_keeps_full_confidence():
    assert _identity_confidence_score(identity_result={"valid": True, "has_sender_binding": True}) == 1.0


def test_identity_result_without_validity_flag_is_not_treated_as_valid():
    assert _identity_confidence_score(identity_result={"reason": "malformed"}) <= 0.45


def test_unreadable_drift_gets_the_full_penalty():
    clean = _identity_confidence_score(drift_score=0.0)
    unreadable = _identity_confidence_score(drift_score="not-a-number")
    assert unreadable == round(clean - 0.35, 3)


def test_readable_drift_unchanged():
    assert _identity_confidence_score(drift_score=20.0) == 0.8
