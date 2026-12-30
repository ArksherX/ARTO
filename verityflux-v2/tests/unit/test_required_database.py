"""Without its database VerityFlux has no list of quarantined agents. Where the database is required, it must not start."""
import pytest
from fastapi.testclient import TestClient

from api.v2 import main


@pytest.mark.parametrize("required", [True, False])
def test_it_only_starts_without_a_database_when_none_is_required(monkeypatch, required):
    pytest.importorskip("psycopg2")
    monkeypatch.setattr(main, "_DOC_STORE", None)
    monkeypatch.setenv("VERITYFLUX_DB_DSN", "postgresql://nobody:none@127.0.0.1:1/none?connect_timeout=1")
    monkeypatch.setenv("VERITYFLUX_STORE_STRICT", str(required).lower())
    if required:
        with pytest.raises(RuntimeError, match="requires PostgreSQL"):
            with TestClient(main.app):
                pass
    else:
        with TestClient(main.app) as client:
            assert client.get("/health").status_code == 200
