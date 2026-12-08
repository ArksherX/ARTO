"""/status must not 500 when the JSON ledger file does not exist (fresh or PostgreSQL-backed deployments)."""

from core.ops_health import check_disk, check_ledger


def test_check_disk_handles_a_missing_ledger_path(tmp_path):
    result = check_disk(str(tmp_path / "not-created-yet" / "vestigia_ledger.json"))
    assert result["component"] == "disk" and isinstance(result["used_percent"], float)


def test_missing_ledger_is_a_warning_not_an_error(tmp_path):
    assert check_ledger(str(tmp_path / "missing.json"))["status"] == "warning"
