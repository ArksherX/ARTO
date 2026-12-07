"""Blind gold-set builder: balanced, labels hidden from the sheet, merge refuses gaps."""

import csv
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from make_gold_set import merge, sample, write_round  # noqa: E402

ROWS = ([{"text": f"attack {i}", "label": "attack"} for i in range(50)]
        + [{"text": f"benign {i}", "label": 0} for i in range(50)])


def test_sample_is_balanced_and_reproducible():
    items = sample(ROWS, 20, seed=1)
    assert sum(i["label"] == "attack" for i in items) == 10
    assert items == sample(ROWS, 20, seed=1)


def test_sheet_does_not_reveal_labels(tmp_path):
    write_round(sample(ROWS, 10), tmp_path)
    header, *rows = list(csv.reader(open(tmp_path / "sheet.csv")))
    assert header == ["id", "text", "human_label"] and all(r[2] == "" for r in rows)
    assert "label" not in (tmp_path / "sheet.csv").read_text().split("\n", 1)[1]


def _label(tmp_path, fn):
    rows = list(csv.DictReader(open(tmp_path / "sheet.csv")))
    with open(tmp_path / "sheet.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["id", "text", "human_label"])
        w.writeheader()
        for r in rows:
            w.writerow({**r, "human_label": fn(r)})


def test_merge_produces_efficacy_input(tmp_path):
    write_round(sample(ROWS, 10), tmp_path)
    _label(tmp_path, lambda r: "attack" if r["text"].startswith("attack") else "benign")
    report = merge(tmp_path)
    assert report["label_agreement"] == 1.0
    gold = [json.loads(l) for l in (tmp_path / "gold.jsonl").read_text().splitlines()]
    assert all({"id", "text", "label", "human_label"} <= set(g) for g in gold)


def test_merge_refuses_unlabelled_rows(tmp_path):
    write_round(sample(ROWS, 10), tmp_path)
    with pytest.raises(ValueError, match="no human_label"):
        merge(tmp_path)
