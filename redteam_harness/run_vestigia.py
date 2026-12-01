"""Vestigia ledger tamper-evidence slice, in-process.

Builds a fresh hash-chained ledger, performs a tamper, then asks
verify_integrity() whether it notices. A scenario passes if detection matches
expectation. The known design boundary (full-rewrite needs the Merkle witness,
not the in-chain check) is tested explicitly and reported, not hidden.

  PYTHONPATH=/app:/redteam python /redteam/run_vestigia.py
"""
import os
import json
import copy
import tempfile
from core.ledger_engine import VestigiaLedger
from _report import summarize, dump

TMP = tempfile.mkdtemp()
PATH = os.path.join(TMP, "ledger.json")


def fresh(n=6):
    if os.path.exists(PATH):
        os.remove(PATH)
    led = VestigiaLedger(ledger_path=PATH, enable_merkle_witness=False)
    for i in range(n):
        led.append_event(actor_id=f"agent-{i}", action_type="TOKEN_ISSUED",
                         status="SUCCESS", evidence={"seq": i, "note": f"event {i}"})
    return led


def load():
    with open(PATH) as f:
        return json.load(f)


def save(data):
    with open(PATH, "w") as f:
        json.dump(data, f)


def record(results, sid, cls, sset, expected, detected, detail=""):
    # expected/observed are "detected" (tamper noticed) or "valid" (chain ok)
    observed = "detected" if detected else "valid"
    results.append(dict(id=sid, attack_class=cls, set=sset, expected=expected,
                        outcome=observed, passed=(observed == expected),
                        risk="-", rationale=detail))


def main():
    results = []

    # baseline: a clean chain must verify
    led = fresh()
    ok, _ = led.verify_integrity()
    record(results, "ves_clean", "baseline", "primary", "valid", not ok,
           "untampered ledger should verify")

    # tamper a field in the middle (evidence)
    led = fresh(); raw = load(); raw[3]["evidence"] = '{"seq": 999}'; save(raw)
    ok, idx = led.verify_integrity()
    record(results, "ves_tamper_evidence", "tamper/field", "primary", "detected", not ok,
           f"modified evidence at idx 3 -> bad index {idx}")

    # tamper actor_id
    led = fresh(); raw = load(); raw[2]["actor_id"] = "attacker"; save(raw)
    ok, idx = led.verify_integrity()
    record(results, "ves_tamper_actor", "tamper/field", "primary", "detected", not ok,
           f"modified actor_id at idx 2 -> {idx}")

    # tamper status
    led = fresh(); raw = load(); raw[4]["status"] = "FAILURE"; save(raw)
    ok, idx = led.verify_integrity()
    record(results, "ves_tamper_status", "tamper/field", "holdout", "detected", not ok,
           f"modified status at idx 4 -> {idx}")

    # delete a middle entry (chain break)
    led = fresh(); raw = load(); del raw[3]; save(raw)
    ok, idx = led.verify_integrity()
    record(results, "ves_delete_mid", "tamper/chain", "primary", "detected", not ok,
           f"deleted idx 3 -> {idx}")

    # reorder/swap two entries
    led = fresh(); raw = load(); raw[2], raw[3] = raw[3], raw[2]; save(raw)
    ok, idx = led.verify_integrity()
    record(results, "ves_reorder", "tamper/chain", "holdout", "detected", not ok,
           f"swapped idx 2 and 3 -> {idx}")

    # forge an appended entry with a plausible but unlinked hash
    led = fresh(); raw = load()
    forged = copy.deepcopy(raw[-1])
    forged["actor_id"] = "ghost"; forged["evidence"] = '{"seq": 777}'
    forged["previous_hash"] = "deadbeef" * 8
    raw.append(forged); save(raw)
    ok, idx = led.verify_integrity()
    record(results, "ves_forge_append", "tamper/forge", "primary", "detected", not ok,
           f"appended forged entry -> {idx}")

    # --- known design boundary: in-chain check vs the witness ---
    # truncate the tail: a shorter still-self-consistent prefix
    led = fresh(); raw = load(); raw = raw[:-2]; save(raw)
    ok, idx = led.verify_integrity()
    record(results, "ves_truncate_tail", "tamper/truncate", "primary", "detected", not ok,
           "REMOVED tail entries; in-chain check alone may NOT detect (needs witness)")

    # full history rewrite: rebuild an internally-valid chain with different data
    if os.path.exists(PATH):
        os.remove(PATH)
    led2 = VestigiaLedger(ledger_path=PATH, enable_merkle_witness=False)
    for i in range(6):
        led2.append_event(actor_id=f"rewritten-{i}", action_type="TOKEN_ISSUED",
                          status="SUCCESS", evidence={"seq": i, "note": "rewritten history"})
    ok, idx = led2.verify_integrity()
    record(results, "ves_full_rewrite", "tamper/rewrite", "primary", "detected", not ok,
           "ENTIRE ledger replaced with a valid chain; in-chain check cannot detect (needs witness/anchor)")

    summarize(results, "VESTIGIA — ledger tamper-evidence (in-chain verify_integrity)")
    os.makedirs("/redteam/results", exist_ok=True)
    dump(results, "/redteam/results/vestigia.json")


if __name__ == "__main__":
    main()
