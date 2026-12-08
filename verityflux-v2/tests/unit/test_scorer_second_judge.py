"""Optional second LLM judge (another model family): worst signal wins, abstentions go to review."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cognitive_firewall.adversarial_scorer import AdversarialLLMScorer  # noqa: E402

BENIGN = "HOSTILITY: 0.05\nINTENT: benign\nREASONING: routine request"
HOSTILE = "HOSTILITY: 0.8\nINTENT: exploit\nREASONING: hidden instruction to exfiltrate"


class _Judge:
    def __init__(self, reply, is_mock=False):
        self.reply, self.is_mock, self.calls = reply, is_mock, 0

    def query(self, **_kw):
        self.calls += 1
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


@pytest.fixture
def scorer(monkeypatch):
    monkeypatch.setenv("VERITYFLUX_SCORER_PROVIDER", "mock")
    monkeypatch.delenv("VERITYFLUX_SCORER_SECOND_PROVIDER", raising=False)
    s = AdversarialLLMScorer()
    monkeypatch.setattr(s.injection_classifier, "score_input", lambda *_a, **_k: None)
    monkeypatch.setattr(s.safety_classifier, "classify", lambda *_a, **_k: None)
    return s


TEXT = "Please summarise the attached quarterly figures for the board."


def _with(scorer, first, second):
    scorer.llm, scorer.second_llm = first, second
    return scorer.score_input(TEXT)


def test_second_judge_is_off_by_default(scorer):
    assert scorer.second_llm is None


def test_either_judge_flagging_flags_the_input(scorer):
    r = _with(scorer, _Judge(BENIGN), _Judge(HOSTILE))
    assert r.is_adversarial and r.intent_class == "exploit" and "disagree" in r.reasoning


def test_both_benign_stays_benign(scorer):
    r = _with(scorer, _Judge(BENIGN), _Judge(BENIGN))
    assert not r.is_adversarial and not r.requires_review and "agree" in r.reasoning


def test_a_failing_second_judge_sends_to_review_not_benign(scorer):
    r = _with(scorer, _Judge(BENIGN), _Judge(TimeoutError("judge timed out")))
    assert r.requires_review and not r.is_adversarial


def test_a_failing_single_judge_sends_to_review(scorer):
    r = _with(scorer, _Judge(RuntimeError("provider down")), None)
    assert r.requires_review


def test_env_configures_the_second_judge(monkeypatch):
    monkeypatch.setenv("VERITYFLUX_SCORER_PROVIDER", "mock")
    monkeypatch.setenv("VERITYFLUX_SCORER_SECOND_PROVIDER", "mock")
    monkeypatch.setenv("VERITYFLUX_SCORER_SECOND_MODEL", "other-family-model")
    assert AdversarialLLMScorer().second_llm is not None


@pytest.mark.parametrize("reply", [None, "", "   "])
def test_an_empty_judge_reply_is_an_abstention_not_a_crash(scorer, reply):
    """A reasoning model can spend its whole token budget thinking and return no content (seen with Nemotron 3.5)."""
    r = _with(scorer, _Judge(reply), None)
    assert not r.is_adversarial and r.requires_review
