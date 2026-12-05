"""FastAPI HTTP integration tests covering server-side scope binding, bounce HMAC, PII minimization & outbox."""

import hashlib
import hmac
import json
from pathlib import Path

from fastapi.testclient import TestClient
import jsonschema
import yaml

from den_mail_dispatcher.application import MailDispatchService
from den_mail_dispatcher.domain import DnsReadinessStatus, WarmupPolicy, sha256_hex
from den_mail_dispatcher.infrastructure.persistence import SqliteDispatchUnitOfWork, SystemClock
from den_mail_dispatcher.infrastructure.smtp import RsaSha256DkimSignerAdapter
from den_mail_dispatcher.infrastructure.web import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
FULL_TOKEN = "tok-den-mail-dispatch-admin-test"
READ_ONLY_TOKEN = "tok-den-mail-readonly-test"
BOUNCE_HMAC_SECRET = "test-inbound-bounce-hmac-secret-2026"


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
        dkim=RsaSha256DkimSignerAdapter(selector="den", allow_ephemeral_dev_key=True),
        smtp=_FakeSmtp(),
        webhook=_FakeWebhook(),
        uow=SqliteDispatchUnitOfWork(tmp_path / "web.sqlite3"),
        clock=SystemClock(),
        warmup_policy=WarmupPolicy(daily_limit=50, max_batch_size=10, min_interval_seconds=0),
        live_smtp_enabled=live_smtp_enabled,
        bounce_domain="bounce.evnews.local",
    )
    app = create_app(
        svc,
        api_tokens={
            FULL_TOKEN: ["mail:dispatch", "mail:read", "mail:bounce"],
            READ_ONLY_TOKEN: ["mail:read"],
        },
        bounce_hmac_secret=BOUNCE_HMAC_SECRET,
    )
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


def _auth_headers(idem: str = "http_send_one", token: str = FULL_TOKEN) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Idempotency-Key": idem,
        "traceparent": "00-aaaa1111bbbb2222cccc3333dddd4444-1111aaaa2222bbbb-01",
    }


def _sign_bounce_body(payload: dict) -> tuple[bytes, str]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(BOUNCE_HMAC_SECRET.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return raw, f"sha256={sig}"


def test_health_fail_closed_auth_and_x_den_scopes_ignored(tmp_path: Path, monkeypatch) -> None:
    # Unconfigured env must fail closed (never fall back to hardcoded token)
    monkeypatch.delenv("DEN_MAIL_OPERATOR_TOKEN", raising=False)
    monkeypatch.delenv("DEN_MAIL_API_TOKENS_JSON", raising=False)
    monkeypatch.delenv("DEN_MAIL_BOUNCE_WEBHOOK_HMAC_SECRET", raising=False)
    unconfigured_uow = SqliteDispatchUnitOfWork(tmp_path / "unconfigured.sqlite3")
    unconfigured_svc = MailDispatchService(
        dns=_FakeDns(),
        dkim=RsaSha256DkimSignerAdapter(allow_ephemeral_dev_key=True),
        smtp=_FakeSmtp(),
        webhook=_FakeWebhook(),
        uow=unconfigured_uow,
        clock=SystemClock(),
    )
    unconfigured_client = TestClient(create_app(unconfigured_svc))
    assert (
        unconfigured_client.get(
            "/api/v1/dns/readiness?domain=evnews.local",
            headers={"Authorization": "Bearer den-local-mail-token"},
        ).status_code
        == 401
    )

    client = _make_client(tmp_path)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "liveSmtpEnabled": False, "dryRunDefault": True, "dbReady": True}

    unconfigured_uow._conn.close()
    degraded = unconfigured_client.get("/health")
    assert degraded.status_code == 503
    assert degraded.json() == {
        "status": "degraded",
        "liveSmtpEnabled": False,
        "dryRunDefault": True,
        "dbReady": False,
    }

    assert client.get("/api/v1/dns/readiness?domain=evnews.local").status_code == 401
    assert (
        client.get(
            "/api/v1/dns/readiness?domain=evnews.local",
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )

    # Read-only token attempting escalation via spoofed X-DEN-Scopes must fail closed 403
    denied = client.post(
        "/api/v1/send",
        json=_send_payload(),
        headers={**_auth_headers(token=READ_ONLY_TOKEN), "X-DEN-Scopes": "mail:dispatch,mail:bounce"},
    )
    assert denied.status_code == 403
    assert denied.headers["content-type"].startswith("application/problem+json")
    assert denied.json()["code"] == "insufficient_scope"


def test_send_validation_rfc8058_fail_closed_and_idempotency(tmp_path: Path) -> None:
    client = _make_client(tmp_path, live_smtp_enabled=False, dns_ready=True)

    missing_key = client.post(
        "/api/v1/send",
        json=_send_payload(),
        headers={"Authorization": f"Bearer {FULL_TOKEN}"},
    )
    assert missing_key.status_code == 400
    assert missing_key.json()["code"] == "idempotency_key_missing"

    short_key = client.post(
        "/api/v1/send",
        json=_send_payload(),
        headers=_auth_headers(idem="short"),
    )
    assert short_key.status_code == 400
    assert short_key.json()["code"] == "idempotency_key_invalid"

    bad_dto = client.post(
        "/api/v1/send",
        json={"from": "bad"},
        headers=_auth_headers(idem="bad_dto_req_1"),
    )
    assert bad_dto.status_code == 400

    no_one_click = client.post(
        "/api/v1/send",
        json=_send_payload(one_click="invalid"),
        headers=_auth_headers(idem="no_one_click_1"),
    )
    assert no_one_click.status_code == 422
    assert no_one_click.json()["code"] == "LIST_UNSUBSCRIBE_ONE_CLICK_REQUIRED"

    disabled_live = client.post(
        "/api/v1/send",
        json=_send_payload(dry_run=False),
        headers=_auth_headers(idem="disabled_live_1"),
    )
    assert disabled_live.status_code == 403
    assert disabled_live.json()["code"] == "SMTP_LIVE_SEND_DISABLED"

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


def test_live_send_dns_gate_signed_bounces_masked_suppressions_and_outbox_asyncapi(tmp_path: Path) -> None:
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
    bounce_payload = {
        "eventType": "complaint",
        "email": "complainer@evnews.local",
        "providerEventId": "arf_evt_42",
        "reason": "clicked spam",
    }

    # Unsigned or tampered bounce webhook rejected 401
    unsigned = ready_client.post(
        "/api/v1/bounces",
        json=bounce_payload,
        headers=_auth_headers(idem="bounce_unsigned_1"),
    )
    assert unsigned.status_code == 401
    assert unsigned.json()["code"] == "invalid_webhook_signature"

    raw_body, sig = _sign_bounce_body(bounce_payload)
    bounce = ready_client.post(
        "/api/v1/bounces",
        content=raw_body,
        headers={
            **_auth_headers(idem="bounce_http_key_1"),
            "Content-Type": "application/json",
            "X-DEN-Webhook-Signature": sig,
        },
    )
    assert bounce.status_code == 201
    assert bounce.json()["suppressed"] is True
    assert bounce.json()["webhookDispatched"] is True

    suppressions = ready_client.get("/api/v1/suppressions", headers=_auth_headers())
    assert suppressions.status_code == 200
    supp_items = suppressions.json()
    assert len(supp_items) == 1
    assert "email" not in supp_items[0]
    assert "complainer@evnews.local" not in json.dumps(supp_items[0])
    assert supp_items[0]["emailHash"] == sha256_hex("complainer@evnews.local")
    assert supp_items[0]["maskedEmail"] == "co***@evnews.local"

    outbox = ready_client.get("/api/v1/outbox/events", headers=_auth_headers())
    assert outbox.status_code == 200
    events = outbox.json()
    assert events[0]["ce_type"] == "den.newsletter.bounce.received.v1"

    asyncapi = yaml.safe_load((REPO_ROOT / "contracts" / "asyncapi.yaml").read_text(encoding="utf-8"))
    headers_schema = asyncapi["components"]["schemas"]["CloudEventHeaders"]
    bounce_schema = asyncapi["components"]["messages"]["NewsletterBounceReceived"]["payload"]
    checker = jsonschema.FormatChecker()
    evt = events[0]
    hdr_only = {k: evt[k] for k in ("ce_id", "ce_type", "ce_specversion", "ce_source", "ce_time", "traceparent", "mandateid")}
    jsonschema.validate(instance=hdr_only, schema=headers_schema, format_checker=checker)
    jsonschema.validate(instance=evt["payload"], schema=bounce_schema, format_checker=checker)
