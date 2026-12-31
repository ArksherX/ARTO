"""Shared SOC storage: one row per alert or incident, append-only events.

The SOC engine keeps its working set in memory. With several API instances, each one used to save its whole state as
a single document, so instances overwrote each other and never saw each other's alerts. This store lets them share:

- items (alerts, incidents) are rows keyed by (kind, id) holding the item's current state and a revision number;
- every write takes a new revision from one counter (a PostgreSQL sequence), so "rows changed since revision R" is
  well defined across instances without relying on their clocks;
- events are append-only rows, pruned to the newest N.

Two instances changing different items no longer interfere. Two instances changing the same item at the same moment:
the later write wins for that item (documented limit).

Backends: PostgreSQL when VERITYFLUX_DB_DSN is set, otherwise a JSON file for single-instance setups.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

Item = Tuple[str, str, str, Dict[str, Any]]            # (kind, id, organization, doc)
ItemRow = Tuple[int, str, str, str, Dict[str, Any]]    # (rev, kind, id, organization, doc)
EventRow = Tuple[int, str, str, Dict[str, Any]]        # (rev, id, organization, doc)


class JsonSocStore:
    """Single-file store for one API instance (no cross-process locking)."""

    backend = "json-file"

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def _load(self) -> Dict[str, Any]:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                if isinstance(data, dict) and data.get("format") == "soc-store-v1":
                    return data
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning(f"SOC store {self.path} unreadable, starting empty: {exc}")
        return {"format": "soc-store-v1", "rev": 0, "items": {}, "events": []}

    def _save(self, data: Dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        os.replace(tmp, self.path)

    def upsert_items(self, items: List[Item]) -> None:
        if not items:
            return
        with self._lock:
            data = self._load()
            for kind, item_id, org, doc in items:
                data["rev"] += 1
                data["items"][f"{kind}:{item_id}"] = {"rev": data["rev"], "kind": kind, "id": item_id,
                                                      "org": org, "doc": doc}
            self._save(data)

    def changed_since(self, rev: int) -> List[ItemRow]:
        with self._lock:
            data = self._load()
        rows = [(r["rev"], r["kind"], r["id"], r["org"], r["doc"]) for r in data["items"].values() if r["rev"] > rev]
        return sorted(rows, key=lambda r: r[0])

    def append_events(self, events: List[Tuple[str, str, Dict[str, Any]]], keep: int) -> None:
        if not events:
            return
        with self._lock:
            data = self._load()
            seen = {e["id"] for e in data["events"]}
            for event_id, org, doc in events:
                if event_id in seen:
                    continue
                data["rev"] += 1
                data["events"].append({"rev": data["rev"], "id": event_id, "org": org, "doc": doc})
            if keep >= 0:
                data["events"] = data["events"][-keep:] if keep else []
            self._save(data)

    def events_since(self, rev: int) -> List[EventRow]:
        with self._lock:
            data = self._load()
        return [(e["rev"], e["id"], e["org"], e["doc"]) for e in data["events"] if e["rev"] > rev]

    def is_empty(self) -> bool:
        with self._lock:
            data = self._load()
        return not data["items"] and not data["events"]


class PostgresSocStore:
    """Rows in PostgreSQL, shared by every API instance."""

    backend = "postgresql"

    DDL = """
    CREATE SEQUENCE IF NOT EXISTS verityflux_soc_rev;
    CREATE TABLE IF NOT EXISTS verityflux_soc_items (
        kind         VARCHAR(32)  NOT NULL,
        id           VARCHAR(255) NOT NULL,
        organization VARCHAR(255) NOT NULL DEFAULT '',
        doc          JSONB        NOT NULL,
        rev          BIGINT       NOT NULL,
        updated_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
        PRIMARY KEY (kind, id)
    );
    CREATE INDEX IF NOT EXISTS idx_verityflux_soc_items_rev ON verityflux_soc_items (rev);
    CREATE TABLE IF NOT EXISTS verityflux_soc_events (
        rev          BIGINT       PRIMARY KEY,
        id           VARCHAR(255) NOT NULL UNIQUE,
        organization VARCHAR(255) NOT NULL DEFAULT '',
        doc          JSONB        NOT NULL,
        created_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
    );
    """

    def __init__(self, dsn: str, pool_min: int = 1, pool_max: int = 5):
        import psycopg2.pool
        self._pool = psycopg2.pool.ThreadedConnectionPool(pool_min, pool_max, dsn)
        with self._conn() as cur:
            cur.execute(self.DDL)

    class _Cursor:
        def __init__(self, store):
            self.store = store

        def __enter__(self):
            self.conn = self.store._pool.getconn()
            self.conn.autocommit = False
            self.cur = self.conn.cursor()
            return self.cur

        def __exit__(self, exc_type, exc, tb):
            try:
                if exc_type is None:
                    self.conn.commit()
                else:
                    self.conn.rollback()
            finally:
                self.cur.close()
                self.store._pool.putconn(self.conn)
            return False

    def _conn(self):
        return self._Cursor(self)

    def close(self) -> None:
        if self._pool:
            self._pool.closeall()
            self._pool = None

    def upsert_items(self, items: List[Item]) -> None:
        if not items:
            return
        import psycopg2.extras
        with self._conn() as cur:
            for kind, item_id, org, doc in items:
                cur.execute(
                    """
                    INSERT INTO verityflux_soc_items (kind, id, organization, doc, rev, updated_at)
                    VALUES (%s, %s, %s, %s, nextval('verityflux_soc_rev'), now())
                    ON CONFLICT (kind, id) DO UPDATE
                      SET organization = EXCLUDED.organization, doc = EXCLUDED.doc,
                          rev = nextval('verityflux_soc_rev'), updated_at = now()
                    """,
                    (kind, item_id, org or "", psycopg2.extras.Json(doc)),
                )

    def changed_since(self, rev: int) -> List[ItemRow]:
        with self._conn() as cur:
            cur.execute("SELECT rev, kind, id, organization, doc FROM verityflux_soc_items "
                        "WHERE rev > %s ORDER BY rev", (rev,))
            return [tuple(r) for r in cur.fetchall()]

    def append_events(self, events: List[Tuple[str, str, Dict[str, Any]]], keep: int) -> None:
        if not events:
            return
        import psycopg2.extras
        with self._conn() as cur:
            for event_id, org, doc in events:
                cur.execute(
                    "INSERT INTO verityflux_soc_events (rev, id, organization, doc) "
                    "VALUES (nextval('verityflux_soc_rev'), %s, %s, %s) ON CONFLICT (id) DO NOTHING",
                    (event_id, org or "", psycopg2.extras.Json(doc)),
                )
            if keep >= 0:
                cur.execute("DELETE FROM verityflux_soc_events WHERE rev NOT IN "
                            "(SELECT rev FROM verityflux_soc_events ORDER BY rev DESC LIMIT %s)", (keep,))

    def events_since(self, rev: int) -> List[EventRow]:
        with self._conn() as cur:
            cur.execute("SELECT rev, id, organization, doc FROM verityflux_soc_events WHERE rev > %s ORDER BY rev",
                        (rev,))
            return [tuple(r) for r in cur.fetchall()]

    def is_empty(self) -> bool:
        with self._conn() as cur:
            cur.execute("SELECT (SELECT count(*) FROM verityflux_soc_items) + (SELECT count(*) FROM verityflux_soc_events)")
            return cur.fetchone()[0] == 0


def build_soc_store(default_path: Path):
    """PostgreSQL when VERITYFLUX_DB_DSN is set (falls back to the file unless VERITYFLUX_STORE_STRICT=true)."""
    dsn = os.getenv("VERITYFLUX_DB_DSN", "").strip()
    if dsn:
        try:
            return PostgresSocStore(dsn)
        except Exception as exc:
            if os.getenv("VERITYFLUX_STORE_STRICT", "false").lower() == "true":
                raise RuntimeError(f"SOC store requires PostgreSQL but it is unavailable: {exc}") from exc
            logger.warning(f"PostgreSQL unavailable for the SOC store ({exc}); falling back to {default_path}")
    return JsonSocStore(Path(os.getenv("VERITYFLUX_SOC_STORE_PATH") or default_path))
