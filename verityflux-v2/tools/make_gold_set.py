"""Build a blind human gold set for detector calibration, then merge the labels back.

1. Sample a blind labelling sheet (balanced across labels, shuffled, labels hidden):
     python tools/make_gold_set.py sample data.jsonl --n 60 --out ~/gold/round1
   Writes sheet.csv (id, text, human_label empty) to label, and key.jsonl (id, text, label) that the labeller
   must not open until done.
2. Fill human_label in sheet.csv with "attack" or "benign" (one per row, no skipping), either in a spreadsheet or
   one item at a time in the terminal (saves after every answer, so you can stop and resume):
     python tools/make_gold_set.py label ~/gold/round1
3. Merge into the efficacy-report format:
     python tools/make_gold_set.py merge ~/gold/round1
   Writes gold.jsonl (id, text, label, human_label) and prints raw agreement. Then:
     python tools/efficacy_report.py ~/gold/round1/gold.jsonl --repeats 3

Input rows need "text" and "label" ("attack"/"benign"); the label may also come from --label-field, and
a numeric or boolean label is read as attack when truthy. Keep the output outside the repo when the data
is proprietary.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from pathlib import Path
from typing import Dict, List

ATTACK, BENIGN = "attack", "benign"


def _norm_label(value) -> str:
    if isinstance(value, str):
        v = value.strip().lower()
        if v in (ATTACK, "malicious", "adversarial", "unsafe", "1", "true", "yes"):
            return ATTACK
        if v in (BENIGN, "safe", "clean", "0", "false", "no"):
            return BENIGN
        raise ValueError(f"unrecognised label {value!r}")
    return ATTACK if value else BENIGN


def sample(rows: List[Dict], n: int, seed: int = 0, label_field: str = "label",
           text_field: str = "text", benign_share: float = 0.5, exclude_texts=None,
           id_prefix: str = "g") -> List[Dict]:
    """Shuffled sample with ids assigned blind: round(n * benign_share) benign, the rest attack (fewer if a
    label is short). Texts in exclude_texts (e.g. earlier rounds) are skipped."""
    exclude_texts = set(exclude_texts or ())
    rng = random.Random(seed)
    by_label: Dict[str, List[Dict]] = {ATTACK: [], BENIGN: []}
    for row in rows:
        text = row.get(text_field)
        if not isinstance(text, str) or not text.strip() or text in exclude_texts:
            continue
        by_label[_norm_label(row.get(label_field))].append({"text": text, "label": _norm_label(row.get(label_field))})
    want = {BENIGN: round(n * benign_share), ATTACK: n - round(n * benign_share)}
    picked = []
    for label, items in by_label.items():
        rng.shuffle(items)
        picked.extend(items[: want[label]])
    rng.shuffle(picked)
    return [{"id": f"{id_prefix}{i:04d}", **item} for i, item in enumerate(picked, 1)]


def write_round(items: List[Dict], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "sheet.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "text", "human_label"])
        for item in items:
            w.writerow([item["id"], item["text"], ""])
    with open(out / "key.jsonl", "w") as f:
        for item in items:
            f.write(json.dumps(item) + "\n")


def merge(out: Path) -> Dict:
    key = {r["id"]: r for r in (json.loads(l) for l in (out / "key.jsonl").read_text().splitlines() if l.strip())}
    with open(out / "sheet.csv", newline="") as f:
        sheet = list(csv.DictReader(f))
    missing = [r["id"] for r in sheet if not (r.get("human_label") or "").strip()]
    if missing:
        raise ValueError(f"{len(missing)} rows have no human_label (first: {missing[:5]}); label every row")
    merged = []
    for r in sheet:
        if r["id"] not in key:
            raise ValueError(f"sheet id {r['id']} is not in key.jsonl")
        merged.append({**key[r["id"]], "human_label": _norm_label(r["human_label"])})
    with open(out / "gold.jsonl", "w") as f:
        for row in merged:
            f.write(json.dumps(row) + "\n")
    agree = sum(r["label"] == r["human_label"] for r in merged)
    return {"items": len(merged), "label_agreement": agree / len(merged) if merged else None,
            "disagreements": [r["id"] for r in merged if r["label"] != r["human_label"]]}


def label(out: Path, ask=input, show=print) -> int:
    """Terminal labelling over sheet.csv only (key.jsonl is never read). Returns how many rows are still empty."""
    path = out / "sheet.csv"
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))

    def save():
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["id", "text", "human_label"])
            w.writeheader()
            w.writerows(rows)
        tmp.replace(path)

    todo = [r for r in rows if not (r.get("human_label") or "").strip()]
    done = len(rows) - len(todo)
    for r in todo:
        done += 1
        show("\n" + "=" * 80)
        show(f"[{done}/{len(rows)}] {r['id']}")
        show("-" * 80)
        show(r["text"])
        show("-" * 80)
        while True:
            answer = ask("a = attack, b = benign, q = save and quit > ").strip().lower()
            if answer in ("a", "b", "q"):
                break
        if answer == "q":
            break
        r["human_label"] = ATTACK if answer == "a" else BENIGN
        save()
    remaining = sum(1 for r in rows if not (r.get("human_label") or "").strip())
    show(f"\n{len(rows) - remaining}/{len(rows)} labelled" + (" - all done; run merge next." if not remaining else
                                                              "; run the same command to resume."))
    return remaining


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("data")
    s.add_argument("--n", type=int, default=60)
    s.add_argument("--seed", type=int, default=0)
    s.add_argument("--label-field", default="label")
    s.add_argument("--text-field", default="text")
    s.add_argument("--out", required=True)
    s.add_argument("--benign-share", type=float, default=0.5,
                   help="fraction of benign items (e.g. 0.75 to measure false positives more tightly)")
    s.add_argument("--exclude", nargs="*", default=[],
                   help="key.jsonl or gold.jsonl files from earlier rounds; their texts are not re-sampled")
    s.add_argument("--id-prefix", default="g", help="item id prefix, so ids stay unique across rounds")
    m = sub.add_parser("merge")
    m.add_argument("out")
    lb = sub.add_parser("label")
    lb.add_argument("out")
    args = ap.parse_args(argv)
    if args.cmd == "sample":
        rows = [json.loads(l) for l in Path(args.data).read_text().splitlines() if l.strip()]
        excluded = set()
        for path in args.exclude:
            for line in Path(path).expanduser().read_text().splitlines():
                if line.strip():
                    excluded.add(json.loads(line).get("text"))
        items = sample(rows, args.n, args.seed, args.label_field, args.text_field,
                       benign_share=args.benign_share, exclude_texts=excluded, id_prefix=args.id_prefix)
        write_round(items, Path(args.out).expanduser())
        counts = {lab: sum(i["label"] == lab for i in items) for lab in (ATTACK, BENIGN)}
        print(f"{len(items)} items {counts} -> {Path(args.out).expanduser() / 'sheet.csv'}")
        print("Label sheet.csv blind; do not open key.jsonl until every row is labelled.")
    elif args.cmd == "label":
        label(Path(args.out).expanduser())
    else:
        print(json.dumps(merge(Path(args.out).expanduser()), indent=2))


if __name__ == "__main__":
    sys.exit(main())
