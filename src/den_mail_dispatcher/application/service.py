"""Application service coordinating fail-closed live gate, DNS readiness, warmup quotas, DKIM/SMTP dispatch, VERP bounces, idempotency, and outbox."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta
import hashlib
import json
import threading
from typing import Iterator
import uuid

from ..domain import (
    CE_SOURCE,
    CE_SPECVERSION,
    CE_TYPE_BOUNCE,
    CE_TYPE_DISPATCHED,
    IDEMPOTENCY_TTL_HOURS,
    BatchDispatchResult,
    BounceEventType,
    BounceIngestResult,
    ChannelDisabledDomainError,
    ConflictDomainError,
    DeliveryTransportDomainError,
    DnsReadinessStatus,
    FailedDispatchRecord,
    IdempotencyRecord,
    IngestBounceCommand,
    NotFoundDomainError,
    OutboxEvent,
    SemanticValidationDomainError,
    SendBatchCommand,
    SuppressionEntry,
    WarmupPolicy,
    build_verp_return_path,
    ensure_valid_traceparent,
    sha256_hex,
)
from ..domain.ports import (
    ClockPort,
    DispatchUnitOfWorkPort,
    DkimSignerPort,
    DnsVerifierPort,
    SmtpTransportPort,
    WebhookNotifierPort,
)


def _canonical_hash(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _batch_to_json(batch: BatchDispatchResult) -> str:
    data = asdict(batch)
    data["created_at"] = batch.created_at.isoformat()
    return json.dumps(data, sort_keys=True)


def _batch_from_json(raw: str, *, replay: bool) -> BatchDispatchResult:
    data = json.loads(raw)
    return BatchDispatchResult(
        batch_id=data["batch_id"],
        sender=data["sender"],
        sender_domain=data["sender_domain"],
        subject=data["subject"],
        recipient_count=int(data["recipient_count"]),
        delivered_count=int(data["delivered_count"]),
        suppressed_skipped_count=int(data["suppressed_skipped_count"]),
        dry_run=bool(data["dry_run"]),
        live_smtp_enabled=bool(data["live_smtp_enabled"]),
        dkim_signed=bool(data["dkim_signed"]),
        verp_return_path=data["verp_return_path"],
        warmup_remaining_today=int(data["warmup_remaining_today"]),
        mandate_id=data["mandate_id"],
        created_at=datetime.fromisoformat(data["created_at"]),
        idempotent_replay=replay,
    )


def _bounce_to_json(bounce: BounceIngestResult) -> str:
    data = asdict(bounce)
    data["event_type"] = bounce.event_type.value
    data["received_at"] = bounce.received_at.isoformat()
    return json.dumps(data, sort_keys=True)


def _bounce_from_json(raw: str, *, replay: bool) -> BounceIngestResult:
    data = json.loads(raw)
    return BounceIngestResult(
        bounce_id=data["bounce_id"],
        event_type=BounceEventType(data["event_type"]),
        email=data["email"],
        suppressed=bool(data["suppressed"]),
        webhook_dispatched=bool(data["webhook_dispatched"]),
        received_at=datetime.fromisoformat(data["received_at"]),
        idempotent_replay=replay,
    )


class MailDispatchService:
    def __init__(
        self,
        *,
        dns: DnsVerifierPort,
        dkim: DkimSignerPort,
        smtp: SmtpTransportPort,
        webhook: WebhookNotifierPort,
        uow: DispatchUnitOfWorkPort,
        clock: ClockPort,
        warmup_policy: WarmupPolicy | None = None,
        live_smtp_enabled: bool = False,
        bounce_domain: str = "bounce.evnews.local",
    ) -> None:
        self._dns = dns
        self._dkim = dkim
        self._smtp = smtp
        self._webhook = webhook
        self._uow = uow
        self._clock = clock
        self._warmup = warmup_policy or WarmupPolicy()
        self._live_smtp_enabled = live_smtp_enabled
        self._bounce_domain = bounce_domain
        self._idem_guard = threading.Lock()
        self._idem_locks: dict[str, threading.Lock] = {}

    @property
    def live_smtp_enabled(self) -> bool:
        return self._live_smtp_enabled

    def is_healthy(self) -> bool:
        return self._uow.is_healthy()

    @contextmanager
    def _in_flight_lock(self, scope: str, key: str) -> Iterator[None]:
        token = f"{scope}:{key.strip()}"
        with self._idem_guard:
            lock = self._idem_locks.setdefault(token, threading.Lock())
        lock.acquire()
        try:
            yield
        finally:
            lock.release()

    def check_readiness(self, domain: str) -> DnsReadinessStatus:
        return self._dns.verify_domain(domain.strip().lower())

    def send_batch(self, cmd: SendBatchCommand) -> BatchDispatchResult:
        cmd.validate()
        request_hash = _canonical_hash(
            {
                "sender": cmd.sender.strip().lower(),
                "recipients": [r.strip().lower() for r in cmd.recipients],
                "subject": cmd.subject,
                "markdown": cmd.markdown,
                "text": cmd.text,
                "list_unsubscribe": cmd.list_unsubscribe,
                "list_unsubscribe_post": cmd.list_unsubscribe_post,
                "attributions": [asdict(a) for a in cmd.attributions],
                "mandate_id": cmd.mandate_id,
                "dry_run": cmd.dry_run,
            }
        )
        with self._in_flight_lock("send_batch", cmd.idempotency_key):
            cached = self._check_idempotency("send_batch", cmd.idempotency_key, request_hash)
            if cached is not None:
                return _batch_from_json(cached, replay=True)

            now = self._clock.now()
            day_utc = now.date().isoformat()
            traceparent = ensure_valid_traceparent(cmd.traceparent)
            batch_id = f"mta_{uuid.uuid4().hex[:12]}"

            deliverable, skipped_suppressed = self._uow.filter_suppressed(
                tuple(r.strip().lower() for r in cmd.recipients)
            )
            verp_sample = (
                build_verp_return_path(batch_id, deliverable[0], self._bounce_domain)
                if deliverable
                else build_verp_return_path(batch_id, cmd.recipients[0], self._bounce_domain)
            )
            used_today = self._uow.get_warmup_used(day_utc)

            if not cmd.dry_run:
                if not self._live_smtp_enabled:
                    self._record_failure(
                        idempotency_key=cmd.idempotency_key,
                        sender_domain=cmd.sender_domain,
                        error_code="SMTP_LIVE_SEND_DISABLED",
                        error_detail="Live SMTP dispatch disabled until Ali enables LIVE_SMTP_DISPATCH_ENABLED=true.",
                        mandate_id=cmd.mandate_id,
                        now=now,
                    )
                    raise ChannelDisabledDomainError(
                        "Live SMTP dispatch is disabled until LIVE_SMTP_DISPATCH_ENABLED=true."
                    )

                if not deliverable:
                    remaining = max(0, self._warmup.daily_limit - used_today)
                    delivered_count = 0
                    dkim_signed = False
                    sent_delta = 0
                else:
                    readiness = self._dns.verify_domain(cmd.sender_domain)
                    if not readiness.ready:
                        detail = (
                            f"Domain '{cmd.sender_domain}' failed DNS readiness: "
                            f"missing {', '.join(readiness.missing_records)}."
                        )
                        self._record_failure(
                            idempotency_key=cmd.idempotency_key,
                            sender_domain=cmd.sender_domain,
                            error_code="DNS_READINESS_FAILED",
                            error_detail=detail,
                            mandate_id=cmd.mandate_id,
                            now=now,
                        )
                        raise SemanticValidationDomainError(detail, code="DNS_READINESS_FAILED")

                    try:
                        remaining = self._warmup.check_quota(
                            used_today=used_today,
                            requested_count=len(deliverable),
                        )
                    except SemanticValidationDomainError as exc:
                        self._record_failure(
                            idempotency_key=cmd.idempotency_key,
                            sender_domain=cmd.sender_domain,
                            error_code=exc.code,
                            error_detail=exc.message,
                            mandate_id=cmd.mandate_id,
                            now=now,
                        )
                        raise

                    if not self._dkim.is_configured():
                        detail = "DKIM RSA private key is not configured for live SMTP signing."
                        self._record_failure(
                            idempotency_key=cmd.idempotency_key,
                            sender_domain=cmd.sender_domain,
                            error_code="DKIM_KEY_UNCONFIGURED",
                            error_detail=detail,
                            mandate_id=cmd.mandate_id,
                            now=now,
                        )
                        raise ChannelDisabledDomainError(detail, code="DKIM_KEY_UNCONFIGURED")

                    dkim_sig = self._dkim.sign_headers(
                        sender_domain=cmd.sender_domain,
                        subject=cmd.subject,
                        body_hash=sha256_hex(cmd.text),
                    )
                    try:
                        delivered_count = self._smtp.send_batch(
                            verp_return_path=verp_sample,
                            sender=cmd.sender,
                            recipients=deliverable,
                            subject=cmd.subject,
                            markdown=cmd.markdown,
                            text=cmd.text,
                            list_unsubscribe=cmd.list_unsubscribe,
                            list_unsubscribe_post=cmd.list_unsubscribe_post,
                            dkim_signature=dkim_sig,
                            min_interval_seconds=self._warmup.min_interval_seconds,
                            dkim_signer=self._dkim,
                        )
                    except Exception as exc:
                        partial_sent = int(getattr(exc, "sent_count", 0))
                        self._record_failure(
                            idempotency_key=cmd.idempotency_key,
                            sender_domain=cmd.sender_domain,
                            error_code="SMTP_DELIVERY_FAILED",
                            error_detail=(
                                f"SMTP transport failed after {partial_sent} of "
                                f"{len(deliverable)} recipient(s)."
                            ),
                            mandate_id=cmd.mandate_id,
                            now=now,
                        )
                        raise DeliveryTransportDomainError(
                            f"SMTP transport failed after {partial_sent} of {len(deliverable)} recipient(s)."
                        ) from exc
                    dkim_signed = delivered_count > 0
                    sent_delta = delivered_count
            else:
                remaining = max(0, self._warmup.daily_limit - used_today)
                delivered_count = 0
                dkim_signed = False
                sent_delta = 0

            result = BatchDispatchResult(
                batch_id=batch_id,
                sender=cmd.sender.strip().lower(),
                sender_domain=cmd.sender_domain,
                subject=cmd.subject,
                recipient_count=len(deliverable),
                delivered_count=delivered_count,
                suppressed_skipped_count=skipped_suppressed,
                dry_run=cmd.dry_run,
                live_smtp_enabled=self._live_smtp_enabled,
                dkim_signed=dkim_signed,
                verp_return_path=verp_sample,
                warmup_remaining_today=remaining,
                mandate_id=cmd.mandate_id,
                created_at=now,
                idempotent_replay=False,
            )
            outbox = OutboxEvent(
                ce_id=f"evt_{uuid.uuid4().hex[:16]}",
                ce_type=CE_TYPE_DISPATCHED,
                ce_specversion=CE_SPECVERSION,
                ce_source=CE_SOURCE,
                ce_time=now.isoformat(),
                traceparent=traceparent,
                mandateid=cmd.mandate_id,
                payload={
                    "batchId": result.batch_id,
                    "senderDomain": result.sender_domain,
                    "subject": result.subject,
                    "recipientCount": result.recipient_count,
                    "deliveredCount": result.delivered_count,
                    "suppressedSkippedCount": result.suppressed_skipped_count,
                    "dryRun": result.dry_run,
                    "liveSmtpEnabled": result.live_smtp_enabled,
                    "dkimSigned": result.dkim_signed,
                    "listUnsubscribeOneClick": True,
                    "mandateId": result.mandate_id,
                    "dispatchedAt": result.created_at.isoformat(),
                },
            )
            idem = IdempotencyRecord(
                scope="send_batch",
                key=cmd.idempotency_key.strip(),
                request_hash=request_hash,
                response_json=_batch_to_json(result),
                created_at=now,
                expires_at=now + timedelta(hours=IDEMPOTENCY_TTL_HOURS),
            )
            self._uow.commit_dispatch(
                batch=result,
                outbox_event=outbox,
                idempotency_record=idem,
                day_utc=day_utc,
                sent_delta=sent_delta,
            )
            return result

    def ingest_bounce(self, cmd: IngestBounceCommand) -> BounceIngestResult:
        email = cmd.resolve_email()
        request_hash = _canonical_hash(
            {
                "event_type": cmd.event_type.value,
                "email": email,
                "provider_event_id": cmd.provider_event_id,
                "reason": cmd.reason,
            }
        )
        with self._in_flight_lock("ingest_bounce", cmd.idempotency_key):
            cached = self._check_idempotency("ingest_bounce", cmd.idempotency_key, request_hash)
            if cached is not None:
                return _bounce_from_json(cached, replay=True)

            now = self._clock.now()
            traceparent = ensure_valid_traceparent(cmd.traceparent)
            bounce_id = f"bnc_{uuid.uuid4().hex[:12]}"
            should_suppress = cmd.event_type in (BounceEventType.HARD_BOUNCE, BounceEventType.COMPLAINT)
            ce_id = f"evt_{uuid.uuid4().hex[:16]}"
            initial_result = BounceIngestResult(
                bounce_id=bounce_id,
                event_type=cmd.event_type,
                email=email,
                suppressed=should_suppress,
                webhook_dispatched=False,
                received_at=now,
                idempotent_replay=False,
            )
            payload_dict: dict[str, object] = {
                "bounceId": initial_result.bounce_id,
                "eventType": initial_result.event_type.value,
                "emailHash": sha256_hex(email),
                "suppressed": initial_result.suppressed,
                "providerEventId": cmd.provider_event_id,
                "webhookDispatched": False,
                "receivedAt": initial_result.received_at.isoformat(),
            }
            outbox = OutboxEvent(
                ce_id=ce_id,
                ce_type=CE_TYPE_BOUNCE,
                ce_specversion=CE_SPECVERSION,
                ce_source=CE_SOURCE,
                ce_time=now.isoformat(),
                traceparent=traceparent,
                mandateid="bounce-processor",
                payload=payload_dict,
            )
            idem = IdempotencyRecord(
                scope="ingest_bounce",
                key=cmd.idempotency_key.strip(),
                request_hash=request_hash,
                response_json=_bounce_to_json(initial_result),
                created_at=now,
                expires_at=now + timedelta(hours=IDEMPOTENCY_TTL_HOURS),
            )
            self._uow.commit_bounce(
                bounce=initial_result,
                suppress_email=should_suppress,
                reason=cmd.reason or cmd.event_type.value,
                outbox_event=outbox,
                idempotency_record=idem,
            )

            webhook_ok = self._webhook.notify_bounce(
                event_type=cmd.event_type,
                email=email,
                provider_event_id=cmd.provider_event_id,
                reason=cmd.reason,
                traceparent=traceparent,
            )
            if not webhook_ok:
                return initial_result

            updated_result = BounceIngestResult(
                bounce_id=bounce_id,
                event_type=cmd.event_type,
                email=email,
                suppressed=should_suppress,
                webhook_dispatched=True,
                received_at=now,
                idempotent_replay=False,
            )
            updated_payload = {**payload_dict, "webhookDispatched": True}
            updated_idem = IdempotencyRecord(
                scope="ingest_bounce",
                key=cmd.idempotency_key.strip(),
                request_hash=request_hash,
                response_json=_bounce_to_json(updated_result),
                created_at=now,
                expires_at=now + timedelta(hours=IDEMPOTENCY_TTL_HOURS),
            )
            self._uow.update_bounce_webhook_status(
                ce_id=ce_id,
                outbox_payload=updated_payload,
                idempotency_record=updated_idem,
            )
            return updated_result

    def get_batch(self, batch_id: str) -> BatchDispatchResult:
        batch = self._uow.get_batch(batch_id)
        if batch is None:
            raise NotFoundDomainError(f"Batch not found: {batch_id}")
        return batch

    def list_suppressions(self) -> list[SuppressionEntry]:
        return self._uow.list_suppressions()

    def list_failed_dispatches(self) -> list[FailedDispatchRecord]:
        return self._uow.list_failed_dispatches()

    def list_outbox_events(self) -> list[OutboxEvent]:
        return self._uow.list_outbox_events()

    def _check_idempotency(self, scope: str, key: str, request_hash: str) -> str | None:
        existing = self._uow.find_idempotency(scope, key.strip())
        if existing is None:
            return None
        if existing.expires_at <= self._clock.now():
            return None
        if existing.request_hash != request_hash:
            raise ConflictDomainError(
                f"Idempotency-Key '{key}' reused with different request payload for {scope}."
            )
        return existing.response_json

    def _record_failure(
        self,
        *,
        idempotency_key: str,
        sender_domain: str,
        error_code: str,
        error_detail: str,
        mandate_id: str,
        now: datetime,
    ) -> None:
        self._uow.record_failed_dispatch(
            FailedDispatchRecord(
                failure_id=f"fail_{uuid.uuid4().hex[:12]}",
                idempotency_key=idempotency_key.strip(),
                sender_domain=sender_domain,
                error_code=error_code,
                error_detail=error_detail,
                mandate_id=mandate_id,
                occurred_at=now,
            )
        )
