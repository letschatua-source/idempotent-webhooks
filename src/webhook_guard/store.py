"""SQLite WAL-mode persistence for atomic idempotency guards and DLQ replay."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class ClaimStatus(str, Enum):
    """Outcome of an atomic idempotency claim for an incoming webhook event."""

    ACQUIRED = "acquired"
    DUPLICATE_PROCESSED = "duplicate_processed"
    DUPLICATE_IN_PROGRESS = "duplicate_in_progress"
    DUPLICATE_DLQ = "duplicate_dlq"


class ReplayClaimStatus(str, Enum):
    """Outcome of an atomic claim to replay a dead-lettered webhook event."""

    CLAIMED = "claimed"
    ALREADY_REPLAYED = "already_replayed"
    IN_PROGRESS = "in_progress"


class PayloadConflictError(Exception):
    """Raised when an existing event_id is reused with a different payload digest."""

    def __init__(self, event_id: str, expected_sha256: str, actual_sha256: str) -> None:
        super().__init__(
            f"Event ID '{event_id}' was already recorded with a different payload SHA-256."
        )
        self.event_id = event_id
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256


class DlqEventNotFoundError(Exception):
    """Raised when attempting to replay an event_id not present in the DLQ."""

    def __init__(self, event_id: str) -> None:
        super().__init__(f"Dead-letter event '{event_id}' was not found.")
        self.event_id = event_id


@dataclass(frozen=True, slots=True)
class ClaimResult:
    """Atomic event-ingestion claim outcome."""

    status: ClaimStatus
    event_id: str
    event_type: str
    payload_sha256: str
    attempts: int
    result: dict[str, Any] | None = None
    last_error: str | None = None


@dataclass(frozen=True, slots=True)
class DlqRecord:
    """Persisted dead-letter queue record."""

    event_id: str
    event_type: str
    payload_sha256: str
    payload: dict[str, Any]
    status: str
    retry_count: int
    last_error: str | None
    created_at: str
    updated_at: str
    replayed_at: str | None


@dataclass(frozen=True, slots=True)
class ReplayClaim:
    """Atomic DLQ replay claim outcome."""

    status: ReplayClaimStatus
    record: DlqRecord
    attempt_number: int
    result: dict[str, Any] | None = None


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS webhook_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('processing', 'processed', 'dlq')),
    attempts INTEGER NOT NULL DEFAULT 1,
    result_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dlq_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'replaying', 'replayed')),
    retry_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    replayed_at TEXT,
    FOREIGN KEY (event_id) REFERENCES webhook_events(event_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dlq_status_created
    ON dlq_events (status, created_at);
"""


class WebhookStore:
    """Thread-safe SQLite WAL store for webhook idempotency and DLQ replay."""

    def __init__(self, db_path: str | Path) -> None:
        self._raw_path = str(db_path)
        self._is_memory = self._raw_path == ":memory:"
        self._memory_lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None

        if self._is_memory:
            self._memory_conn = self._open_connection()
            with self._transaction() as conn:
                conn.executescript(_SCHEMA_SQL)
        else:
            path = Path(self._raw_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            conn = self._open_connection()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
                conn.execute("BEGIN IMMEDIATE")
                conn.executescript(_SCHEMA_SQL)
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
            finally:
                conn.close()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self._raw_path,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Acquire a write transaction via ``BEGIN IMMEDIATE`` to avoid upgrade deadlocks."""
        if self._is_memory:
            assert self._memory_conn is not None
            with self._memory_lock:
                self._memory_conn.execute("BEGIN IMMEDIATE")
                try:
                    yield self._memory_conn
                    self._memory_conn.commit()
                except Exception:
                    if self._memory_conn.in_transaction:
                        self._memory_conn.rollback()
                    raise
            return

        conn = self._open_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        """Open a consistent read handle."""
        if self._is_memory:
            assert self._memory_conn is not None
            with self._memory_lock:
                yield self._memory_conn
            return

        conn = self._open_connection()
        try:
            yield conn
        finally:
            conn.close()

    def close(self) -> None:
        """Close persistent resources (relevant for in-memory stores)."""
        if self._memory_conn is not None:
            with self._memory_lock:
                self._memory_conn.close()
                self._memory_conn = None

    def get_journal_mode(self) -> str:
        """Return the active SQLite journal mode (``wal`` for file-backed DBs)."""
        with self._read() as conn:
            row = conn.execute("PRAGMA journal_mode").fetchone()
            return str(row[0]) if row else "unknown"

    def claim_event(
        self,
        *,
        event_id: str,
        event_type: str,
        payload_sha256: str,
        payload: dict[str, Any],
    ) -> ClaimResult:
        """Atomically claim ``event_id`` with ``INSERT OR IGNORE`` and payload-digest check."""
        now = _utc_now_iso()
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)

        with self._transaction() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO webhook_events (
                    event_id, event_type, payload_sha256, payload_json,
                    status, attempts, result_json, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, 'processing', 1, NULL, ?, ?)
                """,
                (event_id, event_type, payload_sha256, payload_json, now, now),
            )
            if cur.rowcount == 1:
                return ClaimResult(
                    status=ClaimStatus.ACQUIRED,
                    event_id=event_id,
                    event_type=event_type,
                    payload_sha256=payload_sha256,
                    attempts=1,
                )

            existing = conn.execute(
                """
                SELECT w.event_type, w.payload_sha256, w.status, w.attempts,
                       w.result_json, d.last_error
                FROM webhook_events AS w
                LEFT JOIN dlq_events AS d ON d.event_id = w.event_id
                WHERE w.event_id = ?
                """,
                (event_id,),
            ).fetchone()
            if existing is None:  # pragma: no cover - defensive invariant
                raise RuntimeError(f"Missing existing row for event_id '{event_id}'.")

            stored_sha = str(existing["payload_sha256"])
            if stored_sha != payload_sha256:
                raise PayloadConflictError(event_id, stored_sha, payload_sha256)

            parsed_result = (
                json.loads(existing["result_json"])
                if existing["result_json"] is not None
                else None
            )
            state = str(existing["status"])
            claim_status = {
                "processed": ClaimStatus.DUPLICATE_PROCESSED,
                "processing": ClaimStatus.DUPLICATE_IN_PROGRESS,
                "dlq": ClaimStatus.DUPLICATE_DLQ,
            }[state]

            return ClaimResult(
                status=claim_status,
                event_id=event_id,
                event_type=str(existing["event_type"]),
                payload_sha256=stored_sha,
                attempts=int(existing["attempts"]),
                result=parsed_result,
                last_error=existing["last_error"],
            )

    def mark_processed(self, event_id: str, result: dict[str, Any]) -> None:
        """Persist successful handler output for a claimed event."""
        now = _utc_now_iso()
        result_json = json.dumps(result, separators=(",", ":"), sort_keys=True)
        with self._transaction() as conn:
            conn.execute(
                """
                UPDATE webhook_events
                SET status = 'processed', result_json = ?, updated_at = ?
                WHERE event_id = ?
                """,
                (result_json, now, event_id),
            )

    def move_to_dlq(
        self,
        *,
        event_id: str,
        event_type: str,
        payload_sha256: str,
        payload: dict[str, Any],
        error: str,
    ) -> DlqRecord:
        """Record a failed event in ``dlq_events`` and mark ``webhook_events.status = 'dlq'``."""
        now = _utc_now_iso()
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        with self._transaction() as conn:
            conn.execute(
                """
                UPDATE webhook_events
                SET status = 'dlq', updated_at = ?
                WHERE event_id = ?
                """,
                (now, event_id),
            )
            conn.execute(
                """
                INSERT INTO dlq_events (
                    event_id, event_type, payload_sha256, payload_json,
                    status, retry_count, last_error, created_at, updated_at, replayed_at
                )
                VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?, NULL)
                """,
                (event_id, event_type, payload_sha256, payload_json, error, now, now),
            )
            row = conn.execute(
                "SELECT * FROM dlq_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dlq_record(row)

    def list_dlq(self, status: str | None = None) -> list[DlqRecord]:
        """List dead-lettered events ordered chronologically."""
        with self._read() as conn:
            if status is None:
                rows = conn.execute(
                    "SELECT * FROM dlq_events ORDER BY created_at ASC, rowid ASC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM dlq_events WHERE status = ? ORDER BY created_at ASC, rowid ASC",
                    (status,),
                ).fetchall()
            return [self._row_to_dlq_record(row) for row in rows]

    def claim_dlq_for_replay(self, event_id: str) -> ReplayClaim:
        """Atomically transition a pending DLQ record to ``replaying``."""
        now = _utc_now_iso()
        with self._transaction() as conn:
            cur = conn.execute(
                """
                UPDATE dlq_events
                SET status = 'replaying', updated_at = ?
                WHERE event_id = ? AND status = 'pending'
                """,
                (now, event_id),
            )
            row = conn.execute(
                """
                SELECT d.*, w.attempts, w.result_json
                FROM dlq_events AS d
                JOIN webhook_events AS w ON w.event_id = d.event_id
                WHERE d.event_id = ?
                """,
                (event_id,),
            ).fetchone()
            if row is None:
                raise DlqEventNotFoundError(event_id)

            if cur.rowcount == 1:
                new_attempts = int(row["attempts"]) + 1
                conn.execute(
                    """
                    UPDATE webhook_events
                    SET attempts = ?, updated_at = ?
                    WHERE event_id = ?
                    """,
                    (new_attempts, now, event_id),
                )
                refreshed = conn.execute(
                    "SELECT * FROM dlq_events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                assert refreshed is not None
                return ReplayClaim(
                    status=ReplayClaimStatus.CLAIMED,
                    record=self._row_to_dlq_record(refreshed),
                    attempt_number=new_attempts,
                )

            parsed_result = (
                json.loads(row["result_json"]) if row["result_json"] is not None else None
            )
            record = self._row_to_dlq_record(row)
            if record.status == "replayed":
                return ReplayClaim(
                    status=ReplayClaimStatus.ALREADY_REPLAYED,
                    record=record,
                    attempt_number=int(row["attempts"]),
                    result=parsed_result,
                )
            return ReplayClaim(
                status=ReplayClaimStatus.IN_PROGRESS,
                record=record,
                attempt_number=int(row["attempts"]),
            )

    def complete_dlq_replay(self, event_id: str, result: dict[str, Any]) -> DlqRecord:
        """Finalize a successful DLQ replay and mark the parent event ``processed``."""
        now = _utc_now_iso()
        result_json = json.dumps(result, separators=(",", ":"), sort_keys=True)
        with self._transaction() as conn:
            conn.execute(
                """
                UPDATE webhook_events
                SET status = 'processed', result_json = ?, updated_at = ?
                WHERE event_id = ?
                """,
                (result_json, now, event_id),
            )
            conn.execute(
                """
                UPDATE dlq_events
                SET status = 'replayed',
                    retry_count = retry_count + 1,
                    last_error = NULL,
                    updated_at = ?,
                    replayed_at = ?
                WHERE event_id = ?
                """,
                (now, now, event_id),
            )
            row = conn.execute(
                "SELECT * FROM dlq_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dlq_record(row)

    def fail_dlq_replay(self, event_id: str, error: str) -> DlqRecord:
        """Return a failed replay to ``pending`` with incremented ``retry_count`` and error."""
        now = _utc_now_iso()
        with self._transaction() as conn:
            conn.execute(
                """
                UPDATE webhook_events
                SET status = 'dlq', updated_at = ?
                WHERE event_id = ?
                """,
                (now, event_id),
            )
            conn.execute(
                """
                UPDATE dlq_events
                SET status = 'pending',
                    retry_count = retry_count + 1,
                    last_error = ?,
                    updated_at = ?
                WHERE event_id = ?
                """,
                (error, now, event_id),
            )
            row = conn.execute(
                "SELECT * FROM dlq_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dlq_record(row)

    def stats(self) -> dict[str, Any]:
        """Return live storage and queue counts for health checks and diagnostics."""
        with self._read() as conn:
            journal_row = conn.execute("PRAGMA journal_mode").fetchone()
            event_counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'processed' THEN 1 ELSE 0 END) AS processed,
                    SUM(CASE WHEN status = 'dlq' THEN 1 ELSE 0 END) AS dlq
                FROM webhook_events
                """
            ).fetchone()
            dlq_counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
                    SUM(CASE WHEN status = 'replayed' THEN 1 ELSE 0 END) AS replayed
                FROM dlq_events
                """
            ).fetchone()
            return {
                "journal_mode": str(journal_row[0]) if journal_row else "unknown",
                "events_total": int(event_counts["total"] or 0),
                "events_processed": int(event_counts["processed"] or 0),
                "events_dlq": int(event_counts["dlq"] or 0),
                "dlq_total": int(dlq_counts["total"] or 0),
                "dlq_pending": int(dlq_counts["pending"] or 0),
                "dlq_replayed": int(dlq_counts["replayed"] or 0),
            }

    @staticmethod
    def _row_to_dlq_record(row: sqlite3.Row) -> DlqRecord:
        return DlqRecord(
            event_id=str(row["event_id"]),
            event_type=str(row["event_type"]),
            payload_sha256=str(row["payload_sha256"]),
            payload=json.loads(str(row["payload_json"])),
            status=str(row["status"]),
            retry_count=int(row["retry_count"]),
            last_error=row["last_error"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            replayed_at=row["replayed_at"],
        )
