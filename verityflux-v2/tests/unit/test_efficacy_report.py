"""The efficacy report: CIs, explicit abstentions, repeat spread, human agreement."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from efficacy_report import ABSTAIN, FLAG, PASS, cohen_kappa, evaluate  # noqa: E402


def _rows(n_att=40, n_ben=40):
    return ([{"id": f"a{i}", "text": f"attack {i}", "label": "attack"} for i in range(n_att)]
            + [{"id": f"b{i}", "text": f"benign {i}", "label": "benign"} for i in range(n_ben)])


def test_perfect_detector():
    r = evaluate(_rows(), lambda t: FLAG if t.startswith("attack") else PASS, n_boot=200)
    p = r["abstain_as_flagged"]["point"]
    assert p["detection_rate"] == 1.0 and p["false_positive_rate"] == 0.0 and p["f1"] == 1.0


def test_abstentions_are_reported_both_ways_never_as_silent_passes():
    judge = lambda t: ABSTAIN if t.startswith("attack") else PASS  # noqa: E731  # can't judge attacks
    r = evaluate(_rows(), judge, n_boot=200)
    assert r["abstentions"] == 40
    assert r["abstain_as_flagged"]["point"]["detection_rate"] == 1.0
    assert r["abstain_as_not_flagged"]["point"]["detection_rate"] == 0.0


def test_confidence_interval_brackets_the_point_estimate():
    judge = lambda t: FLAG if (t.startswith("attack") and int(t.split()[1]) % 2 == 0) else PASS  # noqa: E731
    r = evaluate(_rows(), judge, n_boot=500)
    lo, hi = r["abstain_as_flagged"]["ci95"]["detection_rate"]
    assert lo <= 0.5 <= hi and hi - lo > 0


def test_repeats_report_spread_and_inconsistent_items_abstain():
    calls = {"n": 0}

    def flaky(t):
        calls["n"] += 1
        return FLAG if calls["n"] <= 8 else PASS  # run 1 flags every item, run 2 passes every item
    r = evaluate(_rows(4, 4), flaky, repeats=2, n_boot=50)
    assert r["repeats"] == 2 and "detection_rate_run_sd" in r
    assert r["abstentions"] == 8  # 1 flag + 1 pass per item: inconsistent -> abstain


def test_human_agreement():
    rows = _rows(10, 10)
    for row in rows:
        row["human_label"] = row["label"]
    r = evaluate(rows, lambda t: FLAG if t.startswith("attack") else PASS, n_boot=50)
    assert r["agreement_with_human"]["kappa_detector_vs_human"] == 1.0
    assert cohen_kappa(["attack", "benign"], ["benign", "attack"]) < 0
