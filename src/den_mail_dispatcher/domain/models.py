"""Pure hexagonal domain models and invariants for DEN-67 SMTP/MTA & VERP Bounce Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
import hashlib
import re
import secrets
from typing import Any

from .exceptions import SemanticValidationDomainError, ValidationDomainError

IDEMPOTENCY_TTL_HOURS = 24
IDEMPOTENCY_KEY_MIN_LEN = 8
IDEMPOTENCY_KEY_MAX_LEN = 128
MAX_RECIPIENTS = 500
MIN_SUBJECT_LEN = 3
MAX_SUBJECT_LEN = 240
MIN_MANDATE_LEN = 2
MAX_MANDATE_LEN = 128
MIN_PROVIDER_EVENT_LEN = 2
MAX_PROVIDER_EVENT_LEN = 128
CE_SPECVERSION = "1.0"
CE_SOURCE = "/daily-ev-news-agent/den-mail-dispatcher"
CE_TYPE_DISPATCHED = "den.newsletter.edition.dispatched.v1"
CE_TYPE_BOUNCE = "den.newsletter.bounce.received.v1"
TRACEPARENT_RE = re.compile(r"^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def assert_no_crlf(value: str, field_name: str) -> None:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValidationDomainError(
            f"{field_name} must not contain CR, LF, or null bytes.",
            code="header_crlf_forbidden",
        )


def validate_idempotency_key_value(key: str) -> str:
    cleaned = key.strip()
    assert_no_crlf(cleaned, "Idempotency-Key")
    if len(cleaned) < IDEMPOTENCY_KEY_MIN_LEN or len(cleaned) > IDEMPOTENCY_KEY_MAX_LEN:
        raise ValidationDomainError(
            f"Idempotency-Key must be between {IDEMPOTENCY_KEY_MIN_LEN} and {IDEMPOTENCY_KEY_MAX_LEN} characters.",
            code="idempotency_key_invalid",
        )
    return cleaned


def mask_email(email: str) -> str:
    cleaned = email.strip().lower()
    local, sep, domain = cleaned.partition("@")
    if not sep or not local:
        return "***"
    prefix = local[:2] if len(local) > 2 else local[:1]
    return f"{prefix}***@{domain}"


class BounceEventType(StrEnum):
    HARD_BOUNCE = "hard_bounce"
    SOFT_BOUNCE = "soft_bounce"
    COMPLAINT = "complaint"


def sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def ensure_valid_traceparent(candidate: str | None) -> str:
    if candidate and TRACEPARENT_RE.match(candidate.strip()):
        return candidate.strip()
    trace_id = secrets.token_hex(16)
    while trace_id == "0" * 32:
        trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    while span_id == "0" * 16:
        span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01"


def build_verp_return_path(batch_id: str, recipient_email: str, bounce_domain: str) -> str:
    local, _, domain = recipient_email.strip().lower().partition("@")
    if not local or not domain:
        raise ValidationDomainError(f"Invalid recipient email for VERP: {recipient_email}")
    safe_local = local.replace("+", "_")
    return f"bounce+{batch_id}+{safe_local}={domain}@{bounce_domain.strip().lower()}"


def decode_verp_recipient(verp_address: str) -> str:
    """Decode `bounce+<batchId>+<local>=<domain>@<bounceHost>` back to `<local>@<domain>`."""
    addr = verp_address.strip().lower()
    left, _, _host = addr.partition("@")
    parts = left.split("+")
    if len(parts) < 3 or parts[0] != "bounce" or "=" not in parts[-1]:
        raise ValidationDomainError(f"Malformed VERP bounce address: {verp_address}", code="invalid_verp_address")
    target_local, _, target_domain = parts[-1].partition("=")
    decoded = f"{target_local}@{target_domain}"
    if not EMAIL_RE.match(decoded):
        raise ValidationDomainError(f"Decoded VERP recipient is invalid: {decoded}", code="invalid_verp_address")
    return decoded


@dataclass(frozen=True)
class AttributionItem:
    citation_id: str
    source_name: str
    canonical_url: str


@dataclass(frozen=True)
class DnsReadinessStatus:
    domain: str
    spf_valid: bool
    dkim_valid: bool
    dmarc_valid: bool
    ptr_valid: bool

    @property
    def missing_records(self) -> list[str]:
        missing: list[str] = []
        if not self.spf_valid:
            missing.append("SPF")
        if not self.dkim_valid:
            missing.append("DKIM")
        if not self.dmarc_valid:
            missing.append("DMARC")
        if not self.ptr_valid:
            missing.append("PTR")
        return missing

    @property
    def ready(self) -> bool:
        return not self.missing_records


@dataclass(frozen=True)
class WarmupPolicy:
    daily_limit: int = 250
    max_batch_size: int = 100
    min_interval_seconds: int = 2

    def check_quota(self, *, used_today: int, requested_count: int) -> int:
        if requested_count > self.max_batch_size:
            raise SemanticValidationDomainError(
                f"Batch size {requested_count} exceeds IP warm-up max_batch_size {self.max_batch_size}.",
                code="WARMUP_BATCH_LIMIT_EXCEEDED",
            )
        if used_today + requested_count > self.daily_limit:
            raise SemanticValidationDomainError(
                f"Requested {requested_count} exceeds remaining warm-up daily quota ({max(0, self.daily_limit - used_today)}).",
                code="WARMUP_DAILY_QUOTA_EXCEEDED",
            )
        return self.daily_limit - (used_today + requested_count)


@dataclass(frozen=True)
class SendBatchCommand:
    sender: str
    recipients: tuple[str, ...]
    subject: str
    markdown: str
    text: str
    list_unsubscribe: str
    list_unsubscribe_post: str
    attributions: tuple[AttributionItem, ...]
    mandate_id: str
    idempotency_key: str
    dry_run: bool = True
    traceparent: str | None = None

    @property
    def sender_domain(self) -> str:
        _, _, domain = self.sender.strip().lower().partition("@")
        return domain

    def validate(self) -> None:
        assert_no_crlf(self.sender, "from")
        if not EMAIL_RE.match(self.sender.strip()):
            raise ValidationDomainError("Valid 'from' email address is required.", code="invalid_sender")
        if not self.recipients:
            raise ValidationDomainError("At least one recipient email is required.", code="recipients_required")
        if len(self.recipients) > MAX_RECIPIENTS:
            raise ValidationDomainError(
                f"Recipients count exceeds maximum {MAX_RECIPIENTS}.",
                code="recipients_limit_exceeded",
            )
        for addr in self.recipients:
            assert_no_crlf(addr, "recipients[]")
            if not EMAIL_RE.match(addr.strip()):
                raise ValidationDomainError(f"Invalid recipient email: {addr}", code="invalid_recipient")
        assert_no_crlf(self.subject, "subject")
        subject_len = len(self.subject.strip())
        if subject_len < MIN_SUBJECT_LEN or subject_len > MAX_SUBJECT_LEN:
            raise ValidationDomainError(
                f"Email subject must be between {MIN_SUBJECT_LEN} and {MAX_SUBJECT_LEN} characters.",
                code="invalid_subject",
            )
        if not self.markdown.strip() or not self.text.strip():
            raise ValidationDomainError("Both markdown and plain text email bodies are required.")
        assert_no_crlf(self.list_unsubscribe, "List-Unsubscribe")
        if not self.list_unsubscribe.strip():
            raise SemanticValidationDomainError(
                "List-Unsubscribe header is mandatory (RFC 8058).",
                code="LIST_UNSUBSCRIBE_REQUIRED",
            )
        assert_no_crlf(self.list_unsubscribe_post, "List-Unsubscribe-Post")
        if self.list_unsubscribe_post.strip() != "List-Unsubscribe=One-Click":
            raise SemanticValidationDomainError(
                "List-Unsubscribe-Post must equal 'List-Unsubscribe=One-Click' (RFC 8058).",
                code="LIST_UNSUBSCRIBE_ONE_CLICK_REQUIRED",
            )
        assert_no_crlf(self.mandate_id, "mandateId")
        mandate_len = len(self.mandate_id.strip())
        if mandate_len < MIN_MANDATE_LEN or mandate_len > MAX_MANDATE_LEN:
            raise ValidationDomainError(
                f"mandateId must be between {MIN_MANDATE_LEN} and {MAX_MANDATE_LEN} characters.",
                code="invalid_mandate_id",
            )
        validate_idempotency_key_value(self.idempotency_key)


@dataclass(frozen=True)
class IngestBounceCommand:
    event_type: BounceEventType
    provider_event_id: str
    idempotency_key: str
    email: str | None = None
    verp_address: str | None = None
    reason: str | None = None
    traceparent: str | None = None

    def resolve_email(self) -> str:
        validate_idempotency_key_value(self.idempotency_key)
        assert_no_crlf(self.provider_event_id, "providerEventId")
        peid_len = len(self.provider_event_id.strip())
        if peid_len < MIN_PROVIDER_EVENT_LEN or peid_len > MAX_PROVIDER_EVENT_LEN:
            raise ValidationDomainError(
                f"providerEventId must be between {MIN_PROVIDER_EVENT_LEN} and {MAX_PROVIDER_EVENT_LEN} characters.",
                code="invalid_provider_event_id",
            )
        if self.reason is not None:
            assert_no_crlf(self.reason, "reason")
        if self.email and self.email.strip():
            assert_no_crlf(self.email, "email")
            cleaned = self.email.strip().lower()
            if not EMAIL_RE.match(cleaned):
                raise ValidationDomainError(f"Invalid email address: {self.email}")
            return cleaned
        if self.verp_address and self.verp_address.strip():
            assert_no_crlf(self.verp_address, "verpAddress")
            return decode_verp_recipient(self.verp_address)
        raise ValidationDomainError("Either email or verpAddress is required.")


@dataclass(frozen=True)
class SuppressionEntry:
    email_hash: str
    masked_email: str
    reason: str
    suppressed_at: str


@dataclass(frozen=True)
class BatchDispatchResult:
    batch_id: str
    sender: str
    sender_domain: str
    subject: str
    recipient_count: int
    delivered_count: int
    suppressed_skipped_count: int
    dry_run: bool
    live_smtp_enabled: bool
    dkim_signed: bool
    verp_return_path: str
    warmup_remaining_today: int
    mandate_id: str
    created_at: datetime
    idempotent_replay: bool = False


@dataclass(frozen=True)
class BounceIngestResult:
    bounce_id: str
    event_type: BounceEventType
    email: str
    suppressed: bool
    webhook_dispatched: bool
    received_at: datetime
    idempotent_replay: bool = False


@dataclass(frozen=True)
class FailedDispatchRecord:
    failure_id: str
    idempotency_key: str
    sender_domain: str
    error_code: str
    error_detail: str
    mandate_id: str
    occurred_at: datetime


@dataclass(frozen=True)
class OutboxEvent:
    ce_id: str
    ce_type: str
    ce_specversion: str
    ce_source: str
    ce_time: str
    traceparent: str
    mandateid: str
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class IdempotencyRecord:
    scope: str
    key: str
    request_hash: str
    response_json: str
    created_at: datetime
    expires_at: datetime
