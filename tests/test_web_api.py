"""FastAPI HTTP integration tests covering DEN-57 send adapter contract, auth scopes, errors & outbox."""

from pathlib import Path

from fastapi.testclient import TestClient

from den_mail_dispatcher.application import MailDispatchService
from den_mail_dispatcher.domain import DnsReadinessStatus, WarmupPolicy
from den_mail_dispatcher.infrastructure.persistence import SqliteDispatchUnitOfWork, SystemClock
from den_mail_dispatcher.infrastructure.smtp import RsaSha256DkimSignerAdapter
from den_mail_dispatcher.infrastructure.web import create_app


class _FakeDns:
    def __init__(self, ready: bool = True) -> None:
        self.ready = ready

    def verify_domain(self, domain: str) -> DnsReadinessStatus:
        return DnsReadinessStatus(
            domain=domain,
            spf_valid=self.ready,
            dkim_valid=self.ready,
            dmarc_valid=self.ready,
            ptr_valid=self.ready,
        )


class _FakeSmtp:
    def __init__(self) -> None:
        self.count = 0

    def send_batch(self, **kwargs) -> int:
        recipients = kwargs.get("recipients", ())
        self.count += len(recipients)
        return len(recipients)


class _FakeWebhook:
    def notify_bounce(self, **_kwargs) -> bool:
        return True


def _make_client(tmp_path: Path, *, live_smtp_enabled: bool = False, dns_ready: bool = True) -> TestClient:
    svc = MailDispatchService(
        dns=_FakeDns(ready=dns_ready),
        dkim=RsaSha256DkimSignerAdapter(selector="den", signing_secret="den-http-test-dkim"),
        smtp=_FakeSmtp(),
        webhook=_FakeWebhook(),
        uow=SqliteDispatchUnitOfWork(tmp_path / "web.sqlite3"),
        clock=SystemClock(),
        warmup_policy=WarmupPolicy(daily_limit=50, max_batch_size=10, min_interval_seconds=0),
        live_smtp_enabled=live_smtp_enabled,
        bounce_domain="bounce.evnews.local",
    )
    app = create_app(svc, operator_token="den-local-mail-token")
    return TestClient(app)


def _send_payload(*, dry_run: bool = True, one_click: str = "List-Unsubscribe=One-Click") -> dict:
    return {
        "from": "digest@evnews.local",
        "recipients": ["sub1@evnews.local", "sub2@evnews.local"],
        "subject": "EV Dispatch Daily #42",
        "markdown": "# Headlines\nSolid-state pilot updates.",
        "text": "Headlines: Solid-state pilot updates.",
        "headers": {
            "List-Unsubscribe": "<https://evnews.local/unsub>",
            "List-Unsubscribe-Post": one_click,
        },
        "attributions": [
            {
                "citationId": "cit_01",
                "sourceName": "InsideEVs",
                "canonicalUrl": "https://insideevs.com/example",
            }
        ],
        "mandateId": "mandate_den_api_1",
        "dryRun": dry_run,
    }


def _auth_headers(idem: str = "http_send_one", scopes: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": "Bearer den-local-mail-token",
        "Idempotency-Key": idem,
        "traceparent": "00-aaaa1111bbbb2222cccc3333dddd4444-1111aaaa2222bbbb-01",
    }
    if scopes is not None:
        headers["X-DEN-Scopes"] = scopes
    return headers


def test_health_and_auth_rbac_negative_paths(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "liveSmtpEnabled": False, "dryRunDefault": True}

    assert client.get("/api/v1/dns/readiness?domain=evnews.local").status_code == 401
    assert (
        client.get(
            "/api/v1/dns/readiness?domain=evnews.local",
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )

    denied = client.post(
        "/api/v1/send",
        json=_send_payload(),
        headers=_auth_headers(scopes="mail:read"),
    )
    assert denied.status_code == 403
    assert denied.json()["code"] == "insufficient_scope"


def test_send_validation_rfc8058_fail_closed_and_idempotency(tmp_path: Path) -> None:
    client = _make_client(tmp_path, live_smtp_enabled=False, dns_ready=True)

    # Missing Idempotency-Key -> 400
    missing_key = client.post(
        "/api/v1/send",
        json=_send_payload(),
        headers={"Authorization": "Bearer den-local-mail-token"},
    )
    assert missing_key.status_code == 400
    assert missing_key.json()["code"] == "idempotency_key_missing"

    # Bad DTO -> 400
    bad_dto = client.post(
        "/api/v1/send",
        json={"from": "bad"},
        headers=_auth_headers(idem="bad_dto_req_1"),
    )
    assert bad_dto.status_code == 400

    # Missing RFC 8058 List-Unsubscribe-Post value -> 422
    no_one_click = client.post(
        "/api/v1/send",
        json=_send_payload(one_click="invalid"),
        headers=_auth_headers(idem="no_one_click_1"),
    )
    assert no_one_click.status_code == 422
    assert no_one_click.json()["code"] == "LIST_UNSUBSCRIBE_ONE_CLICK_REQUIRED"

    # dryRun=false while LIVE_SMTP_DISPATCH_ENABLED=false -> 403 SMTP_LIVE_SEND_DISABLED
    disabled_live = client.post(
        "/api/v1/send",
        json=_send_payload(dry_run=False),
        headers=_auth_headers(idem="disabled_live_1"),
    )
    assert disabled_live.status_code == 403
    assert disabled_live.json()["code"] == "SMTP_LIVE_SEND_DISABLED"

    # Valid dry-run -> 201, replay -> 200, conflict -> 409
    first = client.post("/api/v1/send", json=_send_payload(), headers=_auth_headers(idem="dry_http_key_1"))
    assert first.status_code == 201
    body = first.json()
    assert body["batchId"] == body["id"]
    assert body["deliveredCount"] == 0
    assert body["dryRun"] is True

    replay = client.post("/api/v1/send", json=_send_payload(), headers=_auth_headers(idem="dry_http_key_1"))
    assert replay.status_code == 200
    assert replay.json()["idempotentReplay"] is True

    conflict_payload = _send_payload()
    conflict_payload["subject"] = "Different Subject"
    conflict = client.post("/api/v1/send", json=conflict_payload, headers=_auth_headers(idem="dry_http_key_1"))
    assert conflict.status_code == 409

    fetched = client.get(f"/api/v1/batches/{body['batchId']}", headers=_auth_headers())
    assert fetched.status_code == 200
    assert fetched.json()["batchId"] == body["batchId"]


def test_live_send_dns_gate_bounces_suppressions_and_outbox(tmp_path: Path) -> None:
    unready_client = _make_client(tmp_path / "u1", live_smtp_enabled=True, dns_ready=False)
    dns_status = unready_client.get("/api/v1/dns/readiness?domain=evnews.local", headers=_auth_headers())
    assert dns_status.status_code == 200
    assert dns_status.json()["ready"] is False
    assert dns_status.json()["missingRecords"] == ["SPF", "DKIM", "DMARC", "PTR"]

    blocked = unready_client.post(
        "/api/v1/send",
        json=_send_payload(dry_run=False),
        headers=_auth_headers(idem="unready_live_1"),
    )
    assert blocked.status_code == 422
    assert blocked.json()["code"] == "DNS_READINESS_FAILED"

    ready_client = _make_client(tmp_path / "u2", live_smtp_enabled=True, dns_ready=True)
    bounce = ready_client.post(
        "/api/v1/bounces",
        json={
            "eventType": "complaint",
            "email": "complainer@evnews.local",
            "providerEventId": "arf_evt_42",
            "reason": "clicked spam",
        },
        headers=_auth_headers(idem="bounce_http_key_1"),
    )
    assert bounce.status_code == 201
    assert bounce.json()["suppressed"] is True
    assert bounce.json()["webhookDispatched"] is True

    suppressions = ready_client.get("/api/v1/suppressions", headers=_auth_headers())
    assert suppressions.status_code == 200
    assert len(suppressions.json()) == 1

    outbox = ready_client.get("/api/v1/outbox/events", headers=_auth_headers())
    assert outbox.status_code == 200
    assert outbox.json()[0]["ce_type"] == "den.newsletter.bounce.received.v1"
