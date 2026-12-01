"""
Audit chain persistence — Postgres backend for AuditChainLogger.

When TESSERA_DB_DSN is set, hash-chained audit entries live in PostgreSQL
with advisory-lock-protected appends (same pattern as Vestigia's
postgres_ledger.py).  The file-based JSONL log remains the fallback.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional

logger = logging.getLogger("tessera.audit_chain_store")


def _sanitize_dsn(dsn: str) -> str:
    import re
    return re.sub(r"://([^:]+):[^@]+@", r"://\1:***@", dsn)

_APPEND_LOCK_KEY = 0x54455341  # "TESA" in hex


class PostgresAuditChainStore:
    """Postgres-backed hash-chained audit log."""

    DDL = """
    CREATE TABLE IF NOT EXISTS tessera_audit_chain (
        sequence      BIGSERIAL    PRIMARY KEY,
        timestamp     TIMESTAMPTZ  NOT NULL DEFAULT now(),
        event_type    VARCHAR(255) NOT NULL,
        agent_id      VARCHAR(255) NOT NULL,
        status        VARCHAR(50)  NOT NULL,
        severity      VARCHAR(50)  NOT NULL DEFAULT 'info',
        details       JSONB,
        source_ip     VARCHAR(50),
        previous_hash VARCHAR(64)  NOT NULL,
        hash          VARCHAR(64)  NOT NULL UNIQUE
    );
    """

    def __init__(self, dsn: str, pool_min: int = 1, pool_max: int = 5):
        import psycopg2
        import psycopg2.pool
        self._pool = psycopg2.pool.SimpleConnectionPool(pool_min, pool_max, dsn)
        conn = self._pool.getconn()
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(self.DDL)
        finally:
            self._pool.putconn(conn)
        logger.info("Tessera audit chain backend: PostgreSQL")

    @property
    def backend(self) -> str:
        return "postgresql"

    def close(self) -> None:
        if self._pool:
            self._pool.closeall()
            self._pool = None

    @staticmethod
    def _compute_hash(entry: Dict[str, Any]) -> str:
        payload = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def last_hash(self) -> str:
        conn = self._pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT hash FROM tessera_audit_chain ORDER BY sequence DESC LIMIT 1"
                )
                row = cur.fetchone()
                return row[0] if row else "0" * 64
        finally:
            self._pool.putconn(conn)

    def append(self, event_type: str, agent_id: str, status: str,
               details: Optional[Dict[str, Any]] = None,
               severity: str = "info",
               source_ip: Optional[str] = None) -> Dict[str, Any]:
        """Append an audit entry under advisory lock."""
        import psycopg2.extras

        conn = self._pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", (_APPEND_LOCK_KEY,))
                cur.execute(
                    "SELECT hash FROM tessera_audit_chain ORDER BY sequence DESC LIMIT 1"
                )
                row = cur.fetchone()
                prev_hash = row[0] if row else "0" * 64

                entry = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event_type": event_type,
                    "agent_id": agent_id,
                    "status": status,
                    "severity": severity,
                    "details": details or {},
                    "source_ip": source_ip,
                    "previous_hash": prev_hash,
                }
                entry_hash = self._compute_hash(entry)
                entry["hash"] = entry_hash

                cur.execute(
                    """
                    INSERT INTO tessera_audit_chain
                        (timestamp, event_type, agent_id, status, severity,
                         details, source_ip, previous_hash, hash)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        entry["timestamp"],
                        event_type, agent_id, status, severity,
                        psycopg2.extras.Json(details or {}),
                        source_ip, prev_hash, entry_hash,
                    ),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.autocommit = True
            self._pool.putconn(conn)
        return entry

    def iter_events(self) -> Iterable[Dict[str, Any]]:
        conn = self._pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT timestamp, event_type, agent_id, status, severity,
                           details, source_ip, previous_hash, hash
                    FROM tessera_audit_chain ORDER BY sequence ASC
                    """
                )
                for row in cur:
                    yield {
                        "timestamp": row[0].isoformat() if hasattr(row[0], 'isoformat') else str(row[0]),
                        "event_type": row[1],
                        "agent_id": row[2],
                        "status": row[3],
                        "severity": row[4],
                        "details": row[5] or {},
                        "source_ip": row[6],
                        "previous_hash": row[7],
                        "hash": row[8],
                    }
        finally:
            self._pool.putconn(conn)

    def verify_chain(self) -> bool:
        prev_hash = "0" * 64
        for entry in self.iter_events():
            entry_copy = dict(entry)
            entry_hash = entry_copy.pop("hash", "")
            if entry_copy.get("previous_hash") != prev_hash:
                return False
            computed = self._compute_hash(entry_copy)
            if computed != entry_hash:
                return False
            prev_hash = entry_hash
        return True

    def prune_older_than(self, cutoff: datetime) -> int:
        """Delete entries before cutoff and re-chain the survivors."""
        conn = self._pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", (_APPEND_LOCK_KEY,))
                cur.execute(
                    "DELETE FROM tessera_audit_chain WHERE timestamp < %s",
                    (cutoff,),
                )
                removed = cur.rowcount

                if removed > 0:
                    # Re-chain surviving entries
                    cur.execute(
                        "SELECT sequence, timestamp, event_type, agent_id, status, "
                        "severity, details, source_ip FROM tessera_audit_chain "
                        "ORDER BY sequence ASC"
                    )
                    rows = cur.fetchall()
                    prev_hash = "0" * 64
                    for row in rows:
                        seq = row[0]
                        entry = {
                            "timestamp": row[1].isoformat() if hasattr(row[1], 'isoformat') else str(row[1]),
                            "event_type": row[2],
                            "agent_id": row[3],
                            "status": row[4],
                            "severity": row[5],
                            "details": row[6] or {},
                            "source_ip": row[7],
                            "previous_hash": prev_hash,
                        }
                        entry_hash = self._compute_hash(entry)
                        cur.execute(
                            "UPDATE tessera_audit_chain SET previous_hash=%s, hash=%s WHERE sequence=%s",
                            (prev_hash, entry_hash, seq),
                        )
                        prev_hash = entry_hash
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.autocommit = True
            self._pool.putconn(conn)
        return removed


def build_audit_chain_store() -> Optional[PostgresAuditChainStore]:
    """Build the Postgres audit chain store if TESSERA_DB_DSN is set."""
    dsn = os.getenv("TESSERA_DB_DSN", "").strip()
    strict = os.getenv("TESSERA_REGISTRY_STRICT", "false").lower() == "true"
    if not dsn:
        return None
    try:
        return PostgresAuditChainStore(dsn)
    except Exception as exc:
        if strict:
            raise RuntimeError(
                f"Tessera audit chain requires PostgreSQL but it is unavailable: "
                f"{exc}. Refusing to fall back to local files because "
                f"TESSERA_REGISTRY_STRICT=true."
            ) from exc
        logger.warning(
            "PostgreSQL unavailable (%s) -- audit chain falling back to files: %s",
            _sanitize_dsn(dsn), exc,
        )
        return None
