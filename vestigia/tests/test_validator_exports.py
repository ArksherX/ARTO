"""An auditor can recompute a compliance export instead of trusting a status field.

The validator previously accepted only a raw ledger list; given an export ({"ledger": [...], ...}) it reported
EMPTY_LEDGER, so an export could not be checked independently.
"""

import json

from validator import VestigiaValidator


def _export(ledger, tmp_path, name="export.json"):
    for i in range(3):
        ledger.append_event("agent-1", "TOKEN_ISSUED", "SUCCESS", f"event {i}")
    path = tmp_path / name
    ledger.export_compliance_report(str(path), format="json", include_witness=False)
    return path


def _validate(path, ledger):
    return VestigiaValidator(str(path), secret_salt=ledger.secret_salt or "",
                             witness_path=str(path.parent / "no-witness")).validate_full()


def test_untampered_export_validates(ledger, tmp_path):
    report = _validate(_export(ledger, tmp_path), ledger)
    assert report.total_entries >= 3
    assert not any(i.issue_type == "EMPTY_LEDGER" for i in report.issues)
    assert not report.get_critical_issues()


def test_tampered_entry_in_export_is_caught(ledger, tmp_path):
    path = _export(ledger, tmp_path)
    data = json.loads(path.read_text())
    entry = data["ledger"][-1]
    for key in ("evidence", "action_type", "status", "actor_id"):
        if key in entry:
            entry[key] = "tampered" if not isinstance(entry[key], dict) else {"summary": "tampered"}
            break
    path.write_text(json.dumps(data))
    assert _validate(path, ledger).get_critical_issues()


def test_a_claimed_valid_status_in_the_export_is_ignored(ledger, tmp_path):
    """Epistemics finding: a forged "verified" stamp produced 98% false trust. The validator must judge the
    entries, not any status the file asserts about itself."""
    path = _export(ledger, tmp_path)
    data = json.loads(path.read_text())
    data["ledger"][-1]["actor_id"] = "attacker"
    data["is_valid"] = True
    data["integrity"] = {"is_valid": True, "verified": "PASSED"}
    path.write_text(json.dumps(data))
    assert _validate(path, ledger).get_critical_issues()
