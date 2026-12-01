"""
Task queue persistence — Postgres or local-file backend.

When VERITYFLUX_DB_DSN is set, tasks live in PostgreSQL and survive
container restarts.  Otherwise the existing LocalTaskQueue (file-based
queue directories) is used unchanged.
"""
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger("verityflux.task_queue_store")


def _sanitize_dsn(dsn: str) -> str:
    import re
    return re.sub(r"://([^:]+):[^@]+@", r"://\1:***@", dsn)


class PostgresTaskQueue:
    """Postgres-backed task queue with atomic dequeue (SKIP LOCKED)."""

    DDL = """
    CREATE TABLE IF NOT EXISTS verityflux_tasks (
        id           VARCHAR(255)  PRIMARY KEY,
        task_type    VARCHAR(255)  NOT NULL,
        priority     INTEGER       NOT NULL DEFAULT 2,
        status       VARCHAR(20)   NOT NULL DEFAULT 'pending',
        payload      JSONB         NOT NULL DEFAULT '{}',
        result       JSONB,
        error        TEXT,
        retries      INTEGER       NOT NULL DEFAULT 0,
        max_retries  INTEGER       NOT NULL DEFAULT 3,
        created_at   TIMESTAMPTZ   NOT NULL DEFAULT now(),
        started_at   TIMESTAMPTZ,
        completed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS idx_vf_tasks_dequeue
        ON verityflux_tasks (status, priority DESC, created_at ASC);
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
        logger.info("Task queue backend: PostgreSQL")

    @property
    def backend(self) -> str:
        return "postgresql"

    def close(self) -> None:
        if self._pool:
            self._pool.closeall()
            self._pool = None

    # -- Queue API (mirrors LocalTaskQueue) ------------------------------------

    def enqueue(self, task) -> str:
        import psycopg2.extras
        conn = self._pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO verityflux_tasks
                        (id, task_type, priority, status, payload,
                         retries, max_retries, created_at)
                    VALUES (%s, %s, %s, 'pending', %s, %s, %s, %s)
                    ON CONFLICT (id) DO NOTHING
                    """,
                    (
                        task.id,
                        task.task_type,
                        task.priority.value if hasattr(task.priority, "value") else int(task.priority),
                        psycopg2.extras.Json(task.payload),
                        task.retries,
                        task.max_retries,
                        task.created_at.isoformat() if task.created_at else datetime.now(timezone.utc).isoformat(),
                    ),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.autocommit = True
            self._pool.putconn(conn)
        logger.debug("Enqueued task %s", task.id)
        return task.id

    def dequeue(self) -> Optional[Any]:
        """Atomically claim the highest-priority pending task."""
        conn = self._pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, task_type, priority, payload, retries, max_retries, created_at
                    FROM verityflux_tasks
                    WHERE status = 'pending'
                    ORDER BY priority DESC, created_at ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                    """
                )
                row = cur.fetchone()
                if not row:
                    conn.commit()
                    return None

                task_id, task_type, priority, payload, retries, max_retries, created_at = row
                now = datetime.now(timezone.utc)
                cur.execute(
                    "UPDATE verityflux_tasks SET status='running', started_at=%s WHERE id=%s",
                    (now, task_id),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.autocommit = True
            self._pool.putconn(conn)

        # Late-import to avoid circular dependency
        from core.worker import Task, TaskPriority, TaskStatus
        return Task(
            id=task_id,
            task_type=task_type,
            payload=payload or {},
            priority=TaskPriority(priority),
            status=TaskStatus.RUNNING,
            created_at=created_at,
            retries=retries,
            max_retries=max_retries,
            started_at=datetime.now(timezone.utc),
        )

    def complete(self, task, result: Dict[str, Any]) -> None:
        import psycopg2.extras
        conn = self._pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE verityflux_tasks
                    SET status='completed', result=%s, completed_at=now()
                    WHERE id=%s
                    """,
                    (psycopg2.extras.Json(result), task.id),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.autocommit = True
            self._pool.putconn(conn)
        logger.debug("Completed task %s", task.id)

    def fail(self, task, error: str) -> None:
        import psycopg2.extras
        conn = self._pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                if task.retries < task.max_retries:
                    cur.execute(
                        """
                        UPDATE verityflux_tasks
                        SET status='pending', retries=retries+1, error=%s
                        WHERE id=%s
                        """,
                        (error, task.id),
                    )
                    logger.info("Requeued task %s (retry %d/%d)", task.id,
                                task.retries + 1, task.max_retries)
                else:
                    cur.execute(
                        """
                        UPDATE verityflux_tasks
                        SET status='failed', error=%s, completed_at=now()
                        WHERE id=%s
                        """,
                        (error, task.id),
                    )
                    logger.error("Task %s failed permanently: %s", task.id, error)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.autocommit = True
            self._pool.putconn(conn)

    def get_stats(self) -> Dict[str, int]:
        conn = self._pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT status, count(*) FROM verityflux_tasks
                    GROUP BY status
                    """
                )
                stats = {row[0]: row[1] for row in cur.fetchall()}
        finally:
            self._pool.putconn(conn)
        return {
            "pending": stats.get("pending", 0),
            "processing": stats.get("running", 0),
            "completed": stats.get("completed", 0),
            "failed": stats.get("failed", 0),
        }


def build_task_queue():
    """Pick the task queue backend from the environment."""
    dsn = os.getenv("VERITYFLUX_DB_DSN", "").strip()
    strict = os.getenv("VERITYFLUX_STORE_STRICT", "false").lower() == "true"
    if dsn:
        try:
            return PostgresTaskQueue(dsn)
        except Exception as exc:
            if strict:
                raise RuntimeError(
                    f"VerityFlux task queue requires PostgreSQL but it is "
                    f"unavailable: {exc}. Refusing to fall back to local files "
                    f"because VERITYFLUX_STORE_STRICT=true."
                ) from exc
            logger.warning(
                "PostgreSQL unavailable (%s) -- task queue falling back to files: %s",
                _sanitize_dsn(dsn), exc,
            )
    from core.worker import LocalTaskQueue
    return LocalTaskQueue()
