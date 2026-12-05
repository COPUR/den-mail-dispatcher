"""Transactional SQLite store for batches, failures, suppressions, warmup counts, idempotency, and outbox."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading

from ...domain import (
    BatchDispatchResult,
    FailedDispatchRecord,
    IdempotencyRecord,
    OutboxEvent,
    SuppressionEntry,
    mask_email,
    sha256_hex,
)


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class SqliteDispatchUnitOfWork:
    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()

    def is_healthy(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS dispatch_batches (
                    batch_id TEXT PRIMARY KEY,
                    sender TEXT NOT NULL,
                    sender_domain TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    recipient_count INTEGER NOT NULL,
                    delivered_count INTEGER NOT NULL,
                    suppressed_skipped_count INTEGER NOT NULL,
                    dry_run INTEGER NOT NULL,
                    live_smtp_enabled INTEGER NOT NULL,
                    dkim_signed INTEGER NOT NULL,
                    verp_return_path TEXT NOT NULL,
                    warmup_remaining_today INTEGER NOT NULL,
                    mandate_id TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS failed_dispatches (
                    failure_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL,
                    sender_domain TEXT NOT NULL,
                    error_code TEXT NOT NULL,
                    error_detail TEXT NOT NULL,
                    mandate_id TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS suppressions (
                    email TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    suppressed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS warmup_usage (
                    day_utc TEXT PRIMARY KEY,
                    sent_count INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS idempotency_receipts (
                    scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (scope, key)
                );
                CREATE TABLE IF NOT EXISTS outbox_events (
                    ce_id TEXT PRIMARY KEY,
                    ce_type TEXT NOT NULL,
                    ce_specversion TEXT NOT NULL,
                    ce_source TEXT NOT NULL,
                    ce_time TEXT NOT NULL,
                    traceparent TEXT NOT NULL,
                    mandateid TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )

    def get_batch(self, batch_id: str) -> BatchDispatchResult | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM dispatch_batches WHERE batch_id = ?", (batch_id.strip(),)
            ).fetchone()
        if row is None:
            return None
        return BatchDispatchResult(
            batch_id=row["batch_id"],
            sender=row["sender"],
            sender_domain=row["sender_domain"],
            subject=row["subject"],
            recipient_count=int(row["recipient_count"]),
            delivered_count=int(row["delivered_count"]),
            suppressed_skipped_count=int(row["suppressed_skipped_count"]),
            dry_run=bool(row["dry_run"]),
            live_smtp_enabled=bool(row["live_smtp_enabled"]),
            dkim_signed=bool(row["dkim_signed"]),
            verp_return_path=row["verp_return_path"],
            warmup_remaining_today=int(row["warmup_remaining_today"]),
            mandate_id=row["mandate_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            idempotent_replay=False,
        )

    def find_idempotency(self, scope: str, key: str) -> IdempotencyRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM idempotency_receipts WHERE scope = ? AND key = ?", (scope, key)
            ).fetchone()
        if row is None:
            return None
        return IdempotencyRecord(
            scope=row["scope"],
            key=row["key"],
            request_hash=row["request_hash"],
            response_json=row["response_json"],
            created_at=datetime.fromisoformat(row["created_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]),
        )

    def filter_suppressed(self, emails: tuple[str, ...]) -> tuple[tuple[str, ...], int]:
        if not emails:
            return ((), 0)
        normalized = list(dict.fromkeys(e.strip().lower() for e in emails))
        suppressed: set[str] = set()
        chunk_size = 500
        with self._lock:
            for idx in range(0, len(normalized), chunk_size):
                chunk = normalized[idx : idx + chunk_size]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"SELECT email FROM suppressions WHERE email IN ({placeholders})",  # noqa: S608
                    tuple(chunk),
                ).fetchall()
                suppressed.update(row["email"] for row in rows)
        deliverable = tuple(e for e in emails if e not in suppressed)
        return deliverable, len(emails) - len(deliverable)

    def list_suppressions(self) -> list[SuppressionEntry]:
        with self._lock:
            rows = self._conn.execute("SELECT email, reason, suppressed_at FROM suppressions ORDER BY suppressed_at DESC").fetchall()
        return [
            SuppressionEntry(
                email_hash=sha256_hex(r["email"]),
                masked_email=mask_email(r["email"]),
                reason=r["reason"],
                suppressed_at=r["suppressed_at"],
            )
            for r in rows
        ]

    def get_warmup_used(self, day_utc: str) -> int:
        with self._lock:
            row = self._conn.execute("SELECT sent_count FROM warmup_usage WHERE day_utc = ?", (day_utc,)).fetchone()
        return int(row["sent_count"]) if row else 0

    def commit_dispatch(
        self,
        *,
        batch: BatchDispatchResult,
        outbox_event: OutboxEvent,
        idempotency_record: IdempotencyRecord,
        day_utc: str,
        sent_delta: int,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO dispatch_batches (
                    batch_id, sender, sender_domain, subject, recipient_count,
                    delivered_count, suppressed_skipped_count, dry_run, live_smtp_enabled,
                    dkim_signed, verp_return_path, warmup_remaining_today, mandate_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    batch.batch_id,
                    batch.sender,
                    batch.sender_domain,
                    batch.subject,
                    batch.recipient_count,
                    batch.delivered_count,
                    batch.suppressed_skipped_count,
                    int(batch.dry_run),
                    int(batch.live_smtp_enabled),
                    int(batch.dkim_signed),
                    batch.verp_return_path,
                    batch.warmup_remaining_today,
                    batch.mandate_id,
                    batch.created_at.isoformat(),
                ),
            )
            if sent_delta > 0:
                self._conn.execute(
                    """
                    INSERT INTO warmup_usage (day_utc, sent_count) VALUES (?, ?)
                    ON CONFLICT(day_utc) DO UPDATE SET sent_count = sent_count + excluded.sent_count
                    """,
                    (day_utc, sent_delta),
                )
            self._save_idem_and_outbox(idempotency_record, outbox_event)

    def commit_bounce(
        self,
        *,
        bounce,
        suppress_email: bool,
        reason: str | None,
        outbox_event: OutboxEvent,
        idempotency_record: IdempotencyRecord,
    ) -> None:
        with self._lock, self._conn:
            if suppress_email:
                self._conn.execute(
                    """
                    INSERT INTO suppressions (email, reason, suppressed_at) VALUES (?, ?, ?)
                    ON CONFLICT(email) DO UPDATE SET reason = excluded.reason, suppressed_at = excluded.suppressed_at
                    """,
                    (bounce.email, reason or bounce.event_type.value, bounce.received_at.isoformat()),
                )
            self._save_idem_and_outbox(idempotency_record, outbox_event)

    def update_bounce_webhook_status(
        self,
        *,
        ce_id: str,
        outbox_payload: dict[str, object],
        idempotency_record: IdempotencyRecord,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE outbox_events SET payload_json = ? WHERE ce_id = ?",
                (json.dumps(outbox_payload, sort_keys=True), ce_id),
            )
            self._conn.execute(
                """
                INSERT OR REPLACE INTO idempotency_receipts (
                    scope, key, request_hash, response_json, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    idempotency_record.scope,
                    idempotency_record.key,
                    idempotency_record.request_hash,
                    idempotency_record.response_json,
                    idempotency_record.created_at.isoformat(),
                    idempotency_record.expires_at.isoformat(),
                ),
            )

    def _save_idem_and_outbox(self, idem: IdempotencyRecord, event: OutboxEvent) -> None:
        self._conn.execute(
            """
            INSERT OR REPLACE INTO idempotency_receipts (
                scope, key, request_hash, response_json, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                idem.scope,
                idem.key,
                idem.request_hash,
                idem.response_json,
                idem.created_at.isoformat(),
                idem.expires_at.isoformat(),
            ),
        )
        self._conn.execute(
            """
            INSERT INTO outbox_events (
                ce_id, ce_type, ce_specversion, ce_source, ce_time,
                traceparent, mandateid, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.ce_id,
                event.ce_type,
                event.ce_specversion,
                event.ce_source,
                event.ce_time,
                event.traceparent,
                event.mandateid,
                json.dumps(event.payload, sort_keys=True),
            ),
        )

    def record_failed_dispatch(self, failure: FailedDispatchRecord) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO failed_dispatches (
                    failure_id, idempotency_key, sender_domain, error_code, error_detail, mandate_id, occurred_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    failure.failure_id,
                    failure.idempotency_key,
                    failure.sender_domain,
                    failure.error_code,
                    failure.error_detail,
                    failure.mandate_id,
                    failure.occurred_at.isoformat(),
                ),
            )

    def list_failed_dispatches(self) -> list[FailedDispatchRecord]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM failed_dispatches ORDER BY occurred_at DESC").fetchall()
        return [
            FailedDispatchRecord(
                failure_id=r["failure_id"],
                idempotency_key=r["idempotency_key"],
                sender_domain=r["sender_domain"],
                error_code=r["error_code"],
                error_detail=r["error_detail"],
                mandate_id=r["mandate_id"],
                occurred_at=datetime.fromisoformat(r["occurred_at"]),
            )
            for r in rows
        ]

    def list_outbox_events(self) -> list[OutboxEvent]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM outbox_events ORDER BY ce_time ASC").fetchall()
        return [
            OutboxEvent(
                ce_id=r["ce_id"],
                ce_type=r["ce_type"],
                ce_specversion=r["ce_specversion"],
                ce_source=r["ce_source"],
                ce_time=r["ce_time"],
                traceparent=r["traceparent"],
                mandateid=r["mandateid"],
                payload=json.loads(r["payload_json"]),
            )
            for r in rows
        ]
