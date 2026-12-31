#!/usr/bin/env python3
"""
Access audit logging for audit-of-audit requirements.
Logs access to ledger query endpoints with anomaly detection.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, UTC
from pathlib import Path
from typing import Optional


class AccessAuditLogger:
    def __init__(self, dsn: Optional[str] = None, fallback_path: Optional[str] = None):
        self.dsn = dsn or os.getenv("VESTIGIA_DB_DSN")
        if fallback_path is None:
            fallback_path = str(Path(__file__).resolve().parents[1] / "logs" / "access_audit.jsonl")
        path_obj = Path(fallback_path)
        if not path_obj.is_absolute():
            path_obj = Path(__file__).resolve().parents[1] / path_obj
        self.fallback_path = path_obj
        self.tenant_scoped = os.getenv("VESTIGIA_TENANT_SCOPED_STORAGE", "false").lower() in ("1", "true", "yes")
        self.fallback_path.parent.mkdir(parents=True, exist_ok=True)

    def _path_for_tenant(self, tenant_id: Optional[str]) -> Path:
        if not self.tenant_scoped or not tenant_id:
            return self.fallback_path
        safe = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "-" for ch in str(tenant_id))
        safe = safe or "default"
        return self.fallback_path.parent / safe / self.fallback_path.name

    def log_access(
        self,
        user_id: str,
        query_text: str,
        rows_accessed: int,
        ip_address: str,
        user_agent: str,
        alert_triggered: bool = False,
        tenant_id: Optional[str] = None,
    ):
        if self.dsn:
            try:
                import psycopg2
                with psycopg2.connect(self.dsn) as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO access_log (timestamp, user_id, query_text, rows_accessed, ip_address, user_agent, alert_triggered)
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                datetime.now(UTC),
                                user_id,
                                query_text,
                                rows_accessed,
                                ip_address,
                                user_agent,
                                alert_triggered,
                            ),
                        )
                        conn.commit()
                        return
            except Exception:
                pass

        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "user_id": user_id,
            "query_text": query_text,
            "rows_accessed": rows_accessed,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "alert_triggered": alert_triggered,
            "tenant_id": tenant_id,
        }
        target = self._path_for_tenant(tenant_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    @staticmethod
    def is_suspicious(rows_accessed: int, now_utc: Optional[datetime] = None) -> bool:
        """A very large read, or any read in the closed hours if VESTIGIA_CLOSED_HOURS_UTC names them ("23-6" is from
        23:00 until 06:00 UTC). Without it no hour is suspicious: night in one country is a working day in another."""
        if rows_accessed > 1000:
            return True
        try:
            start, end = (int(h) for h in os.getenv("VESTIGIA_CLOSED_HOURS_UTC", "").split("-"))
        except ValueError:
            return False
        hour = (now_utc or datetime.now(UTC)).hour
        return start <= hour < end if start <= end else hour >= start or hour < end
