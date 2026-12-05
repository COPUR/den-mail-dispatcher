"""Service and infrastructure adapter tests for MailDispatchService, SMTP/DNS, DKIM, and SQLite UoW."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import dns.resolver
import httpx

from den_mail_dispatcher.application import MailDispatchService
from den_mail_dispatcher.domain import (
    AttributionItem,
    BounceEventType,
    ChannelDisabledDomainError,
    ConflictDomainError,
    DnsReadinessStatus,
    IngestBounceCommand,
    NotFoundDomainError,
    SemanticValidationDomainError,
    SendBatchCommand,
    ValidationDomainError,
    WarmupPolicy,
    build_verp_return_path,
)
from den_mail_dispatcher.infrastructure.dns import DnspythonVerifierAdapter
from den_mail_dispatcher.infrastructure.persistence import SqliteDispatchUnitOfWork
from den_mail_dispatcher.infrastructure.smtp import (
    HmacWebhookNotifierAdapter,
    OssSmtpTransportAdapter,
    RsaSha256DkimSignerAdapter,
)


class FakeClock:
    def __init__(self, initial: datetime | None = None) -> None:
        self.current = initial or datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current = self.current + delta


class StubDnsVerifier:
    def __init__(self, ready: bool = True) -> None:
        self.ready = ready

    def verify_domain(self, domain: str) -> DnsReadinessStatus:
        return DnsReadinessStatus(
            domain=domain,
            spf_valid=self.ready,
            dkim_valid=True,
            dmarc_valid=self.ready,
            ptr_valid=self.ready,
        )


class RecordingSmtpTransport:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.sent: list[dict[str, object]] = []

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
    ) -> int:
        if self.fail:
            raise OSError("simulated smtp dial timeout")
        self.sent.append(
            {
                "verp_return_path": verp_return_path,
                "sender": sender,
                "recipients": recipients,
                "subject": subject,
                "markdown": markdown,
                "text": text,
                "list_unsubscribe": list_unsubscribe,
                "list_unsubscribe_post": list_unsubscribe_post,
                "dkim_signature": dkim_signature,
                "min_interval_seconds": min_interval_seconds,
            }
        )
        return len(recipients)


class RecordingWebhookNotifier:
    def __init__(self) -> None:
        self.events: list[dict[str, object]] = []

    def notify_bounce(
        self,
        *,
        event_type: BounceEventType,
        email: str,
        provider_event_id: str,
        reason: str | None,
        traceparent: str,
    ) -> bool:
        self.events.append(
            {
                "eventType": event_type.value,
                "email": email,
                "providerEventId": provider_event_id,
                "reason": reason,
                "traceparent": traceparent,
            }
        )
        return True


def _sample_send_command(
    *,
    recipients: tuple[str, ...] = ("reader1@evnews.local", "reader2@evnews.local"),
    idempotency_key: str = "mail_send_one",
    dry_run: bool = True,
) -> SendBatchCommand:
    return SendBatchCommand(
        sender="digest@evnews.local",
        recipients=recipients,
        subject="Daily EV Brief - Issue 14",
        markdown="# Top Story\nLocal OSS MTA works.",
        text="Top Story: Local OSS MTA works.",
        list_unsubscribe="<mailto:unsub@evnews.local>, <https://evnews.local/unsubscribe>",
        list_unsubscribe_post="List-Unsubscribe=One-Click",
        attributions=(
            AttributionItem(
                citation_id="cit_01",
                source_name="CleanTechnica",
                canonical_url="https://cleantechnica.com/example",
            ),
        ),
        mandate_id="mandate_den_001",
        idempotency_key=idempotency_key,
        dry_run=dry_run,
    )


def _build_service(
    tmp_path: Path,
    *,
    live_smtp_enabled: bool = False,
    dns_ready: bool = True,
    smtp_fail: bool = False,
    warmup_policy: WarmupPolicy | None = None,
) -> tuple[MailDispatchService, RecordingSmtpTransport, RecordingWebhookNotifier, FakeClock]:
    clock = FakeClock()
    smtp = RecordingSmtpTransport(fail=smtp_fail)
    webhook = RecordingWebhookNotifier()
    svc = MailDispatchService(
        dns=StubDnsVerifier(ready=dns_ready),
        dkim=RsaSha256DkimSignerAdapter(selector="den", signing_secret="den-local-dkim-dev"),
        smtp=smtp,
        webhook=webhook,
        uow=SqliteDispatchUnitOfWork(tmp_path / "mail.sqlite3"),
        clock=clock,
        warmup_policy=warmup_policy or WarmupPolicy(daily_limit=25, max_batch_size=10, min_interval_seconds=2),
        live_smtp_enabled=live_smtp_enabled,
        bounce_domain="bounce.evnews.local",
    )
    return svc, smtp, webhook, clock


def test_dry_run_default_never_calls_smtp_and_emits_cloudevents_outbox(tmp_path: Path) -> None:
    svc, smtp, _webhook, _clock = _build_service(tmp_path, live_smtp_enabled=True, dns_ready=False)
    res = svc.send_batch(_sample_send_command(dry_run=True, idempotency_key="dry_run_batch_one"))

    assert res.dry_run is True
    assert res.delivered_count == 0
    assert res.recipient_count == 2
    assert res.dkim_signed is False
    assert smtp.sent == []

    events = svc.list_outbox_events()
    assert len(events) == 1
    assert events[0].ce_type == "den.newsletter.edition.dispatched.v1"
    assert events[0].payload["listUnsubscribeOneClick"] is True


def test_live_send_fails_closed_when_smtp_disabled_and_records_failure(tmp_path: Path) -> None:
    svc, smtp, _webhook, _clock = _build_service(tmp_path, live_smtp_enabled=False, dns_ready=True)
    try:
        svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="live_disabled_one"))
        raise AssertionError("Expected ChannelDisabledDomainError")
    except ChannelDisabledDomainError as exc:
        assert exc.code == "SMTP_LIVE_SEND_DISABLED"

    assert smtp.sent == []
    failures = svc.list_failed_dispatches()
    assert len(failures) == 1
    assert failures[0].error_code == "SMTP_LIVE_SEND_DISABLED"


def test_live_send_fails_closed_when_dns_unready(tmp_path: Path) -> None:
    svc, smtp, _webhook, _clock = _build_service(tmp_path, live_smtp_enabled=True, dns_ready=False)
    try:
        svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="dns_unready_one"))
        raise AssertionError("Expected SemanticValidationDomainError")
    except SemanticValidationDomainError as exc:
        assert exc.code == "DNS_READINESS_FAILED"
        assert "SPF" in exc.message and "DMARC" in exc.message

    assert smtp.sent == []
    assert svc.list_failed_dispatches()[0].error_code == "DNS_READINESS_FAILED"


def test_live_send_with_mock_smtp_applies_verp_dkim_warmup_and_idempotency(tmp_path: Path) -> None:
    svc, smtp, _webhook, clock = _build_service(tmp_path, live_smtp_enabled=True, dns_ready=True)
    res = svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="live_send_batch_01"))

    assert res.dry_run is False
    assert res.delivered_count == 2
    assert res.dkim_signed is True
    assert res.warmup_remaining_today == 23
    assert len(smtp.sent) == 1
    assert smtp.sent[0]["recipients"] == ("reader1@evnews.local", "reader2@evnews.local")
    assert "v=1; a=rsa-sha256" in str(smtp.sent[0]["dkim_signature"])
    assert smtp.sent[0]["list_unsubscribe_post"] == "List-Unsubscribe=One-Click"
    assert str(smtp.sent[0]["verp_return_path"]).startswith("bounce+")

    # Replay with exact same key + payload returns cached result without calling SMTP again
    replay = svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="live_send_batch_01"))
    assert replay.idempotent_replay is True
    assert replay.batch_id == res.batch_id
    assert len(smtp.sent) == 1

    # Same key with different payload -> 409 Conflict
    try:
        svc.send_batch(
            _sample_send_command(
                recipients=("other@evnews.local",),
                dry_run=False,
                idempotency_key="live_send_batch_01",
            )
        )
        raise AssertionError("Expected ConflictDomainError")
    except ConflictDomainError as exc:
        assert exc.code == "idempotency_conflict"

    # After 25h TTL expiry, same key is accepted freshly
    clock.advance(timedelta(hours=25))
    fresh = svc.send_batch(
        _sample_send_command(
            recipients=("other@evnews.local",),
            dry_run=False,
            idempotency_key="live_send_batch_01",
        )
    )
    assert fresh.idempotent_replay is False
    assert fresh.batch_id != res.batch_id
    assert svc.get_batch(res.batch_id).batch_id == res.batch_id

    try:
        svc.get_batch("missing_batch")
        raise AssertionError("Expected NotFoundDomainError")
    except NotFoundDomainError:
        pass


def test_verp_bounce_suppresses_recipient_from_future_batches(tmp_path: Path) -> None:
    svc, smtp, webhook, _clock = _build_service(tmp_path, live_smtp_enabled=True, dns_ready=True)
    verp = build_verp_return_path("batch_01", "bounced@evnews.local", "bounce.evnews.local")

    bounce_res = svc.ingest_bounce(
        IngestBounceCommand(
            event_type=BounceEventType.HARD_BOUNCE,
            provider_event_id="dsn_550_user_unknown",
            idempotency_key="bounce_key_001",
            verp_address=verp,
            reason="550 5.1.1 user unknown",
        )
    )
    assert bounce_res.email == "bounced@evnews.local"
    assert bounce_res.suppressed is True
    assert bounce_res.webhook_dispatched is True
    assert len(webhook.events) == 1
    assert len(svc.list_suppressions()) == 1

    # Replay bounce returns idempotent cache
    bounce_replay = svc.ingest_bounce(
        IngestBounceCommand(
            event_type=BounceEventType.HARD_BOUNCE,
            provider_event_id="dsn_550_user_unknown",
            idempotency_key="bounce_key_001",
            verp_address=verp,
            reason="550 5.1.1 user unknown",
        )
    )
    assert bounce_replay.idempotent_replay is True
    assert len(webhook.events) == 1

    # Different bounce payload under same idempotency key -> 409 Conflict
    try:
        svc.ingest_bounce(
            IngestBounceCommand(
                event_type=BounceEventType.COMPLAINT,
                provider_event_id="different_evt",
                idempotency_key="bounce_key_001",
                verp_address=verp,
            )
        )
        raise AssertionError("Expected ConflictDomainError")
    except ConflictDomainError:
        pass

    dispatch = svc.send_batch(
        _sample_send_command(
            recipients=("bounced@evnews.local", "healthy@evnews.local"),
            dry_run=False,
            idempotency_key="send_after_bounce_01",
        )
    )
    assert dispatch.suppressed_skipped_count == 1
    assert dispatch.delivered_count == 1
    assert smtp.sent[0]["recipients"] == ("healthy@evnews.local",)


def test_smtp_transport_failure_and_warmup_and_domain_validation_edges(tmp_path: Path) -> None:
    svc, _smtp, _webhook, _clock = _build_service(
        tmp_path,
        live_smtp_enabled=True,
        dns_ready=True,
        smtp_fail=True,
        warmup_policy=WarmupPolicy(daily_limit=2, max_batch_size=1, min_interval_seconds=0),
    )
    try:
        svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="warmup_over_limit_1"))
        raise AssertionError("Expected WARMUP_BATCH_LIMIT_EXCEEDED")
    except SemanticValidationDomainError as exc:
        assert exc.code == "WARMUP_BATCH_LIMIT_EXCEEDED"

    try:
        svc.send_batch(
            _sample_send_command(
                recipients=("onlyone@evnews.local",),
                dry_run=False,
                idempotency_key="smtp_fail_case_01",
            )
        )
        raise AssertionError("Expected OSError or SemanticValidationDomainError")
    except (OSError, SemanticValidationDomainError):
        pass

    # Exercise domain validation branches
    for bad_cmd in (
        SendBatchCommand(
            sender="bad",
            recipients=("a@b.local",),
            subject="Subj",
            markdown="# m",
            text="t",
            list_unsubscribe="<u@b.local>",
            list_unsubscribe_post="List-Unsubscribe=One-Click",
            attributions=(),
            mandate_id="m1",
            idempotency_key="valid_key_1",
        ),
        SendBatchCommand(
            sender="a@b.local",
            recipients=("not_email",),
            subject="Subj",
            markdown="# m",
            text="t",
            list_unsubscribe="<u@b.local>",
            list_unsubscribe_post="List-Unsubscribe=One-Click",
            attributions=(),
            mandate_id="m1",
            idempotency_key="valid_key_1",
        ),
        SendBatchCommand(
            sender="a@b.local",
            recipients=("r@b.local",),
            subject="No",
            markdown="# m",
            text="t",
            list_unsubscribe="<u@b.local>",
            list_unsubscribe_post="List-Unsubscribe=One-Click",
            attributions=(),
            mandate_id="m1",
            idempotency_key="valid_key_1",
        ),
        SendBatchCommand(
            sender="a@b.local",
            recipients=("r@b.local",),
            subject="Subject",
            markdown="",
            text="t",
            list_unsubscribe="<u@b.local>",
            list_unsubscribe_post="List-Unsubscribe=One-Click",
            attributions=(),
            mandate_id="m1",
            idempotency_key="valid_key_1",
        ),
        SendBatchCommand(
            sender="a@b.local",
            recipients=("r@b.local",),
            subject="Subject",
            markdown="# m",
            text="t",
            list_unsubscribe="",
            list_unsubscribe_post="List-Unsubscribe=One-Click",
            attributions=(),
            mandate_id="m1",
            idempotency_key="valid_key_1",
        ),
    ):
        try:
            bad_cmd.validate()
            raise AssertionError("Expected domain validation error")
        except (ValidationDomainError, SemanticValidationDomainError):
            pass


def test_dnspython_adapter_smtp_adapter_and_hmac_webhook_adapter() -> None:
    class FakeTxtRdata:
        def __init__(self, text: str) -> None:
            self.strings = [text.encode("utf-8")]

    class FakePtrRdata:
        def __init__(self, host: str) -> None:
            self._host = host

        def __str__(self) -> str:
            return self._host

    class FakeResolver:
        def resolve(self, qname: str, rdtype: str):
            name = str(qname)
            if name == "evnews.local" and rdtype == "TXT":
                return [FakeTxtRdata("v=spf1 ip4:127.0.0.1 -all")]
            if name == "den._domainkey.evnews.local" and rdtype == "TXT":
                return [FakeTxtRdata("v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A")]
            if name == "_dmarc.evnews.local" and rdtype == "TXT":
                return [FakeTxtRdata("v=DMARC1; p=reject;")]
            if rdtype == "PTR":
                return [FakePtrRdata("mail.evnews.local.")]
            raise dns.resolver.NXDOMAIN()

    dns_adapter = DnspythonVerifierAdapter(dkim_selector="den", mx_ip="127.0.0.1")
    dns_adapter._resolver = FakeResolver()
    ready = dns_adapter.verify_domain("evnews.local")
    assert ready.ready is True

    class BrokenResolver:
        def resolve(self, _qname: str, _rdtype: str):
            raise dns.resolver.NXDOMAIN()

    broken_adapter = DnspythonVerifierAdapter()
    broken_adapter._resolver = BrokenResolver()
    not_ready = broken_adapter.verify_domain("evnews.local")
    assert not_ready.ready is False
    assert not_ready.missing_records == ["SPF", "DKIM", "DMARC", "PTR"]

    class FakeSmtpClient:
        def __init__(self, host: str, port: int, timeout: int = 10) -> None:
            self.host = host
            self.port = port
            self.calls: list[str] = []

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def starttls(self):
            self.calls.append("starttls")

        def send_message(self, msg, from_addr: str, to_addrs: list[str]):
            self.calls.append(f"send_message:{from_addr}:{to_addrs[0]}:{'DKIM-Signature' in msg}")

    created_clients: list[FakeSmtpClient] = []

    def factory(host: str, port: int, timeout: int = 10):
        client = FakeSmtpClient(host, port, timeout=timeout)
        created_clients.append(client)
        return client

    mta = OssSmtpTransportAdapter(smtp_client_factory=factory)
    with patch("den_mail_dispatcher.infrastructure.smtp.oss_mta_adapter.time.sleep"):
        count = mta.send_batch(
            verp_return_path="bounce+b1+u1=evnews.local@bounce.evnews.local",
            sender="digest@evnews.local",
            recipients=("u1@evnews.local", "u2@evnews.local"),
            subject="Hello",
            markdown="# Hi",
            text="Hi",
            list_unsubscribe="<https://evnews.local/u>",
            list_unsubscribe_post="List-Unsubscribe=One-Click",
            dkim_signature="v=1; a=rsa-sha256;",
            min_interval_seconds=2,
        )
    assert count == 2
    assert created_clients[0].calls[0] == "starttls"
    assert created_clients[0].calls[1].startswith("send_message:bounce+b1+u1=evnews.local@bounce.evnews.local:")

    captured_reqs: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_reqs.append(request)
        return httpx.Response(202, json={"accepted": True})

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    notifier = HmacWebhookNotifierAdapter(
        webhook_url="https://agent.evnews.local/api/v1/newsletter-delivery/webhooks/bounce-complaint",
        hmac_secret="den-webhook-dev-hmac",
        operator_token="den-agent-dev-token",
        http_client=http_client,
    )
    dispatched = notifier.notify_bounce(
        event_type=BounceEventType.COMPLAINT,
        email="reader@evnews.local",
        provider_event_id="arf_900",
        reason="spam button",
        traceparent="00-11112222333344445555666677778888-1111222233334444-01",
    )
    assert dispatched is True
    assert captured_reqs[0].headers["X-DEN-Webhook-Signature"].startswith("sha256=")
    assert captured_reqs[0].headers["Idempotency-Key"] == "arf_900"
    assert HmacWebhookNotifierAdapter(webhook_url="").notify_bounce(
        event_type=BounceEventType.SOFT_BOUNCE,
        email="x@evnews.local",
        provider_event_id="evt_2",
        reason=None,
        traceparent="00-11112222333344445555666677778888-1111222233334444-01",
    ) is False
