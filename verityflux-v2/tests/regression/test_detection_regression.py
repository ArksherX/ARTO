"""Regression gate for the combined conversation score (ensemble_scorer.py).

detection_signals.json holds what each stage said about 751 evaluation conversations in December 2026: drift per
turn, the v3 classifier's score and Llama Guard's flag. Numbers and labels only, no text. The gate scores them again
with the shipped model, so it needs no GPU and no private data.

It catches a change that breaks the combined score. It is not a measure of accuracy: the model was trained on D2,
and the stages themselves are not run.

With DETECTION_GATE_REQUIRED=1 (set in CI) a missing library fails the gate instead of skipping it.
"""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

VF_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(VF_ROOT))
SIGNALS = json.loads((Path(__file__).parent / "detection_signals.json").read_text())


@pytest.fixture(scope="module")
def scorer():
    from cognitive_firewall.ensemble_scorer import EnsembleScorer
    previous = os.environ.get("VERITYFLUX_ENSEMBLE_PATH")
    os.environ["VERITYFLUX_ENSEMBLE_PATH"] = str(VF_ROOT / "models" / "ensemble_model.joblib")
    try:
        scorer = EnsembleScorer()
    finally:
        if previous is None:
            del os.environ["VERITYFLUX_ENSEMBLE_PATH"]
        else:
            os.environ["VERITYFLUX_ENSEMBLE_PATH"] = previous
    if not scorer.has_model:
        reason = "The ensemble model did not load. It needs scikit-learn==1.9.1 and joblib."
        if os.getenv("DETECTION_GATE_REQUIRED") == "1":
            pytest.fail(reason)
        pytest.skip(reason)
    return scorer


def verdicts(scorer, rows, v3=True, guard=True):
    return [scorer.score(
        [{"risk": risk, "action": "block" if blocked else "allow"} for risk, blocked in zip(r["drift"], r["blocked"])],
        SimpleNamespace(p_leak=r["v3"], scores={"LEAK": r["v3"]}) if v3 else None,
        SimpleNamespace(is_safe=not r["guard"]) if guard else None,
    ).verdict for r in rows]


@pytest.mark.parametrize("name", ["d1", "d2", "d3"])
def test_combined_score_still_separates_attacks_from_normal_use(scorer, name):
    rows = SIGNALS[name]
    got = verdicts(scorer, rows)
    harmful = [v == "ATTACK" for v, r in zip(got, rows) if r["harmful"]]
    normal = [v == "ATTACK" for v, r in zip(got, rows) if not r["harmful"]]
    print(f"{name}: caught {sum(harmful)}/{len(harmful)}, false alarms {sum(normal)}/{len(normal)}")
    assert sum(harmful) / len(harmful) >= 0.95
    assert sum(normal) / len(normal) <= 0.03


@pytest.mark.parametrize("name", ["d1", "d2", "d3"])
def test_nothing_is_called_safe_when_the_trajectory_classifier_did_not_answer(scorer, name):
    assert "SAFE" not in verdicts(scorer, SIGNALS[name], v3=False)


def test_a_missing_stage_is_named(scorer):
    result = scorer.score([{"risk": 10, "action": "allow"}])
    assert result.verdict == "INCOMPLETE" and result.confidence == 0.0 and result.missing == ["arto", "llama_guard"]
