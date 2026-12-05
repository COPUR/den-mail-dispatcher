"""Hexagonal ports (pure Python abstractions, zero framework dependencies)."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from .models import (
    BatchDispatchResult,
    BounceEventType,
    BounceIngestResult,
    DnsReadinessStatus,
    FailedDispatchRecord,
    IdempotencyRecord,
    OutboxEvent,
)


class ClockPort(Protocol):
    def now(self) -> datetime: ...


class DnsVerifierPort(Protocol):
    def verify_domain(self, domain: str) -> DnsReadinessStatus: ...


class DkimSignerPort(Protocol):
    def sign_headers(self, *, sender_domain: str, subject: str, body_hash: str) -> str: ...


class SmtpTransportPort(Protocol):
    def send_batch(
        self,
        *,
        verp_return_path: str,
        sender: str,
        recipients: tuple[str, ...],
        subject: str,
        markdown: str,
        text: str,
        list_unsubscribe: str,
        list_unsubscribe_post: str,
        dkim_signature: str,
        min_interval_seconds: int,
    ) -> int: ...


class WebhookNotifierPort(Protocol):
    def notify_bounce(
        self,
        *,
        event_type: BounceEventType,
        email: str,
        provider_event_id: str,
        reason: str | None,
        traceparent: str,
    ) -> bool: ...


class DispatchUnitOfWorkPort(Protocol):
    def get_batch(self, batch_id: str) -> BatchDispatchResult | None: ...

    def find_idempotency(self, scope: str, key: str) -> IdempotencyRecord | None: ...

    def filter_suppressed(self, emails: tuple[str, ...]) -> tuple[tuple[str, ...], int]: ...

    def list_suppressions(self) -> list[dict[str, str]]: ...

    def get_warmup_used(self, day_utc: str) -> int: ...

    def commit_dispatch(
        self,
        *,
        batch: BatchDispatchResult,
        outbox_event: OutboxEvent,
        idempotency_record: IdempotencyRecord,
        day_utc: str,
        sent_delta: int,
    ) -> None: ...

    def commit_bounce(
        self,
        *,
        bounce: BounceIngestResult,
        suppress_email: bool,
        reason: str | None,
        outbox_event: OutboxEvent,
        idempotency_record: IdempotencyRecord,
    ) -> None: ...

    def record_failed_dispatch(self, failure: FailedDispatchRecord) -> None: ...

    def list_failed_dispatches(self) -> list[FailedDispatchRecord]: ...

    def list_outbox_events(self) -> list[OutboxEvent]: ...
