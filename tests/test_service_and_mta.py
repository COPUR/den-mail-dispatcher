"""Service and infrastructure adapter tests for MailDispatchService, SMTP/DNS, RFC 6376 DKIM, and SQLite UoW."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
import sqlite3
import threading
import time

import dns.resolver
import httpx

from den_mail_dispatcher.application import MailDispatchService
from den_mail_dispatcher.domain import (
    AttributionItem,
    BounceEventType,
    ChannelDisabledDomainError,
    ConflictDomainError,
    DeliveryTransportDomainError,
    DnsReadinessStatus,
    IngestBounceCommand,
    NotFoundDomainError,
    SemanticValidationDomainError,
    SendBatchCommand,
    WarmupPolicy,
    build_verp_return_path,
    sha256_hex,
)
from den_mail_dispatcher.infrastructure.dns import DnspythonVerifierAdapter
from den_mail_dispatcher.infrastructure.persistence import SqliteDispatchUnitOfWork
from den_mail_dispatcher.infrastructure.smtp import (
    BatchPartialFailureError,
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
        self.calls = 0

    def verify_domain(self, domain: str) -> DnsReadinessStatus:
        self.calls += 1
        return DnsReadinessStatus(
            domain=domain,
            spf_valid=self.ready,
            dkim_valid=True,
            dmarc_valid=self.ready,
            ptr_valid=self.ready,
        )


class RecordingSmtpTransport:
    def __init__(self, fail: bool = False, partial_sent: int = 0, delay_sec: float = 0.0) -> None:
        self.fail = fail
        self.partial_sent = partial_sent
        self.delay_sec = delay_sec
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
        dkim_signer=None,
    ) -> int:
        if self.delay_sec > 0:
            time.sleep(self.delay_sec)
        if self.fail:
            raise BatchPartialFailureError(
                sent_count=self.partial_sent,
                cause=OSError("simulated internal socket timeout 10.0.0.5:2525"),
            )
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
                "dkim_signer": dkim_signer,
            }
        )
        return len(recipients)


class RecordingWebhookNotifier:
    def __init__(self, *, log: list[str] | None = None) -> None:
        self.events: list[dict[str, object]] = []
        self._log = log

    def notify_bounce(
        self,
        *,
        event_type: BounceEventType,
        email: str,
        provider_event_id: str,
        reason: str | None,
        traceparent: str,
    ) -> bool:
        if self._log is not None:
            self._log.append("notify_bounce")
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
        markdown="# Top Story\nLocal **OSS** MTA works.",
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
    partial_sent: int = 0,
    delay_sec: float = 0.0,
    dkim_configured: bool = True,
    warmup_policy: WarmupPolicy | None = None,
) -> tuple[MailDispatchService, StubDnsVerifier, RecordingSmtpTransport, RecordingWebhookNotifier, FakeClock]:
    clock = FakeClock()
    dns = StubDnsVerifier(ready=dns_ready)
    smtp = RecordingSmtpTransport(fail=smtp_fail, partial_sent=partial_sent, delay_sec=delay_sec)
    webhook = RecordingWebhookNotifier()
    svc = MailDispatchService(
        dns=dns,
        dkim=RsaSha256DkimSignerAdapter(selector="den", allow_ephemeral_dev_key=dkim_configured),
        smtp=smtp,
        webhook=webhook,
        uow=SqliteDispatchUnitOfWork(tmp_path / "mail.sqlite3"),
        clock=clock,
        warmup_policy=warmup_policy or WarmupPolicy(daily_limit=25, max_batch_size=10, min_interval_seconds=2),
        live_smtp_enabled=live_smtp_enabled,
        bounce_domain="bounce.evnews.local",
    )
    return svc, dns, smtp, webhook, clock


def test_dry_run_default_never_calls_smtp_and_wal_mode(tmp_path: Path) -> None:
    svc, _dns, smtp, _webhook, _clock = _build_service(tmp_path, live_smtp_enabled=True, dns_ready=False)
    res = svc.send_batch(_sample_send_command(dry_run=True, idempotency_key="dry_run_batch_one"))

    assert res.dry_run is True
    assert res.delivered_count == 0
    assert res.recipient_count == 2
    assert res.dkim_signed is False
    assert smtp.sent == []

    with sqlite3.connect(str(tmp_path / "mail.sqlite3")) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"

    events = svc.list_outbox_events()
    assert len(events) == 1
    assert events[0].ce_type == "den.newsletter.edition.dispatched.v1"
    assert events[0].payload["listUnsubscribeOneClick"] is True


def test_live_send_fails_closed_when_smtp_or_dkim_unconfigured(tmp_path: Path) -> None:
    svc, _dns, smtp, _webhook, _clock = _build_service(tmp_path, live_smtp_enabled=False, dns_ready=True)
    try:
        svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="live_disabled_one"))
        raise AssertionError("Expected ChannelDisabledDomainError")
    except ChannelDisabledDomainError as exc:
        assert exc.code == "SMTP_LIVE_SEND_DISABLED"

    assert smtp.sent == []
    assert svc.list_failed_dispatches()[0].error_code == "SMTP_LIVE_SEND_DISABLED"

    no_dkim_svc, _d2, _s2, _w2, _c2 = _build_service(
        tmp_path / "nodkim", live_smtp_enabled=True, dns_ready=True, dkim_configured=False
    )
    try:
        no_dkim_svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="no_dkim_key_1"))
        raise AssertionError("Expected DKIM_KEY_UNCONFIGURED")
    except ChannelDisabledDomainError as exc:
        assert exc.code == "DKIM_KEY_UNCONFIGURED"
    assert no_dkim_svc.list_failed_dispatches()[0].error_code == "DKIM_KEY_UNCONFIGURED"


def test_live_send_fails_closed_when_dns_unready(tmp_path: Path) -> None:
    svc, _dns, smtp, _webhook, _clock = _build_service(tmp_path, live_smtp_enabled=True, dns_ready=False)
    try:
        svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="dns_unready_one"))
        raise AssertionError("Expected SemanticValidationDomainError")
    except SemanticValidationDomainError as exc:
        assert exc.code == "DNS_READINESS_FAILED"
        assert "SPF" in exc.message and "DMARC" in exc.message

    assert smtp.sent == []
    assert svc.list_failed_dispatches()[0].error_code == "DNS_READINESS_FAILED"


def test_live_send_idempotency_concurrency_and_all_suppressed_skip(tmp_path: Path) -> None:
    svc, dns, smtp, _webhook, clock = _build_service(
        tmp_path, live_smtp_enabled=True, dns_ready=True, delay_sec=0.05
    )

    def _run_concurrent():
        return svc.send_batch(_sample_send_command(dry_run=False, idempotency_key="concurrent_key_01"))

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut1 = pool.submit(_run_concurrent)
        fut2 = pool.submit(_run_concurrent)
        res1, res2 = fut1.result(), fut2.result()

    assert len(smtp.sent) == 1
    assert {res1.idempotent_replay, res2.idempotent_replay} == {False, True}
    assert res1.batch_id == res2.batch_id

    # Same key different payload -> 409 Conflict
    try:
        svc.send_batch(
            _sample_send_command(
                recipients=("other@evnews.local",),
                dry_run=False,
                idempotency_key="concurrent_key_01",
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
            idempotency_key="concurrent_key_01",
        )
    )
    assert fresh.idempotent_replay is False
    assert svc.get_batch(res1.batch_id).batch_id == res1.batch_id

    # All recipients suppressed -> skips DNS, quota, DKIM, and SMTP
    svc.ingest_bounce(
        IngestBounceCommand(
            event_type=BounceEventType.HARD_BOUNCE,
            provider_event_id="supp_all_evt",
            idempotency_key="supp_all_bounce_key",
            email="suppressed@evnews.local",
        )
    )
    dns_calls_before = dns.calls
    smtp_calls_before = len(smtp.sent)
    all_suppressed = svc.send_batch(
        _sample_send_command(
            recipients=("suppressed@evnews.local",),
            dry_run=False,
            idempotency_key="all_suppressed_01",
        )
    )
    assert dns.calls == dns_calls_before
    assert len(smtp.sent) == smtp_calls_before
    assert all_suppressed.suppressed_skipped_count == 1
    assert all_suppressed.delivered_count == 0
    assert all_suppressed.dkim_signed is False

    try:
        svc.get_batch("missing_batch")
        raise AssertionError("Expected NotFoundDomainError")
    except NotFoundDomainError:
        pass


def test_verp_bounce_commits_before_webhook_and_masks_suppressions(tmp_path: Path) -> None:
    order_log: list[str] = []
    uow = SqliteDispatchUnitOfWork(tmp_path / "order.sqlite3")
    orig_commit_bounce = uow.commit_bounce

    def wrapped_commit_bounce(**kwargs):
        order_log.append("commit_bounce")
        return orig_commit_bounce(**kwargs)

    uow.commit_bounce = wrapped_commit_bounce  # type: ignore[method-assign]
    webhook = RecordingWebhookNotifier(log=order_log)
    smtp = RecordingSmtpTransport()
    svc = MailDispatchService(
        dns=StubDnsVerifier(ready=True),
        dkim=RsaSha256DkimSignerAdapter(allow_ephemeral_dev_key=True),
        smtp=smtp,
        webhook=webhook,
        uow=uow,
        clock=FakeClock(),
        live_smtp_enabled=True,
    )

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
    assert order_log == ["commit_bounce", "notify_bounce"]
    assert bounce_res.email == "bounced@evnews.local"
    assert bounce_res.suppressed is True
    assert bounce_res.webhook_dispatched is True
    supps = svc.list_suppressions()
    assert len(supps) == 1
    assert supps[0].email_hash == sha256_hex("bounced@evnews.local")
    assert supps[0].masked_email == "bo***@evnews.local"

    replay = svc.ingest_bounce(
        IngestBounceCommand(
            event_type=BounceEventType.HARD_BOUNCE,
            provider_event_id="dsn_550_user_unknown",
            idempotency_key="bounce_key_001",
            verp_address=verp,
            reason="550 5.1.1 user unknown",
        )
    )
    assert replay.idempotent_replay is True
    assert replay.webhook_dispatched is True
    assert len(webhook.events) == 1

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


def test_warmup_and_smtp_failures_persist_sanitized_failed_dispatches(tmp_path: Path) -> None:
    svc, _dns, _smtp, _webhook, _clock = _build_service(
        tmp_path,
        live_smtp_enabled=True,
        dns_ready=True,
        smtp_fail=True,
        partial_sent=1,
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
        raise AssertionError("Expected DeliveryTransportDomainError")
    except DeliveryTransportDomainError as exc:
        assert exc.code == "SMTP_DELIVERY_FAILED"
        assert "10.0.0.5" not in exc.message

    failures = svc.list_failed_dispatches()
    codes = {f.error_code for f in failures}
    assert codes == {"WARMUP_BATCH_LIMIT_EXCEEDED", "SMTP_DELIVERY_FAILED"}


def test_rsa_dkim_signing_smtp_html_and_webhook_adapters() -> None:
    signer = RsaSha256DkimSignerAdapter(selector="den", allow_ephemeral_dev_key=True)
    assert signer.is_configured() is True
    assert "BEGIN PUBLIC KEY" in signer.public_key_pem()

    captured_messages: list[tuple[EmailMessage, bytes]] = []
    sleeps: list[float] = []

    class FakeSmtpClient:
        def __init__(self, host: str, port: int, timeout: int = 10) -> None:
            self.calls: list[str] = []

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def ehlo(self):
            self.calls.append("ehlo")

        def starttls(self):
            self.calls.append("starttls")

        def login(self, user: str, _password: str):
            self.calls.append(f"login:{user}")

        def send_message(self, msg: EmailMessage, from_addr: str, to_addrs: list[str]):
            self.calls.append(f"send:{from_addr}:{to_addrs[0]}")
            captured_messages.append((msg, msg.as_bytes()))

    clients: list[FakeSmtpClient] = []

    def factory(host: str, port: int, timeout: int = 10):
        c = FakeSmtpClient(host, port, timeout=timeout)
        clients.append(c)
        return c

    mta = OssSmtpTransportAdapter(
        smtp_user="mailer",
        smtp_password="app-password",
        smtp_client_factory=factory,
        sleep_fn=sleeps.append,
    )
    count = mta.send_batch(
        verp_return_path="bounce+b1+u1=evnews.local@bounce.evnews.local",
        sender="digest@evnews.local",
        recipients=("u1@evnews.local", "u2@evnews.local"),
        subject="Hello",
        markdown="# Hi\n**EV** news <script>alert(1)</script>",
        text="Hi EV news",
        list_unsubscribe="<https://evnews.local/u>",
        list_unsubscribe_post="List-Unsubscribe=One-Click",
        dkim_signature="",
        min_interval_seconds=2,
        dkim_signer=signer,
    )
    assert count == 2
    assert sleeps == [2.0]
    assert clients[0].calls[:4] == ["ehlo", "starttls", "ehlo", "login:mailer"]
    for msg, raw in captured_messages:
        assert signer.verify_message(raw) is True
        tampered = raw.replace(b"Hi EV news", b"Tampered EV news")
        assert signer.verify_message(tampered) is False
        parts = list(msg.iter_parts())
        assert [p.get_content_type() for p in parts] == ["text/plain", "text/html"]
        html_part = parts[1].get_content()
        assert "<h1>Hi</h1>" in html_part
        assert "<script>" not in html_part

    # DNS adapter with PTR + NXDOMAIN
    class FakeTxtRdata:
        def __init__(self, txt: str) -> None:
            self.strings = [txt.encode("utf-8")]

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
                return [FakeTxtRdata("v=DKIM1; k=rsa; p=MIIBIjAN")]
            if name == "_dmarc.evnews.local" and rdtype == "TXT":
                return [FakeTxtRdata("v=DMARC1; p=reject;")]
            if rdtype == "PTR":
                return [FakePtrRdata("mail.evnews.local.")]
            raise dns.resolver.NXDOMAIN()

    dns_adapter = DnspythonVerifierAdapter(dkim_selector="den", mx_ip="127.0.0.1")
    dns_adapter._resolver = FakeResolver()
    assert dns_adapter.verify_domain("evnews.local").ready is True

    # Outbound bounce webhook pads <8 char providerEventId and fails closed on empty hmac_secret
    captured_reqs: list[httpx.Request] = []
    http_client = httpx.Client(transport=httpx.MockTransport(lambda req: (captured_reqs.append(req), httpx.Response(202))[1]))
    notifier = HmacWebhookNotifierAdapter(
        webhook_url="https://agent.evnews.local/api/v1/newsletter-delivery/webhooks/bounce-complaint",
        hmac_secret="den-webhook-dev-hmac",
        operator_token="den-agent-dev-token",
        http_client=http_client,
    )
    assert notifier.notify_bounce(
        event_type=BounceEventType.COMPLAINT,
        email="reader@evnews.local",
        provider_event_id="e1",
        reason="spam button",
        traceparent="00-11112222333344445555666677778888-1111222233334444-01",
    ) is True
    assert len(captured_reqs[0].headers["Idempotency-Key"]) >= 8
    assert captured_reqs[0].headers["X-DEN-Webhook-Signature"].startswith("sha256=")

    assert HmacWebhookNotifierAdapter(webhook_url="https://x.local/hook", hmac_secret="").notify_bounce(
        event_type=BounceEventType.SOFT_BOUNCE,
        email="x@evnews.local",
        provider_event_id="evt_long_002",
        reason=None,
        traceparent="00-11112222333344445555666677778888-1111222233334444-01",
    ) is False

    # Uncaught threading lock ref check
    assert threading.Lock is not None
