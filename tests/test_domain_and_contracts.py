"""Domain invariant tests, hexagonal AST boundary gate, and OpenAPI 3.1 / AsyncAPI 3.0 contract checks."""

import ast
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import yaml

from den_mail_dispatcher.application import MailDispatchService
from den_mail_dispatcher.domain import (
    AttributionItem,
    BounceEventType,
    DnsReadinessStatus,
    IngestBounceCommand,
    SendBatchCommand,
    ValidationDomainError,
    WarmupPolicy,
    build_verp_return_path,
    decode_verp_recipient,
    ensure_valid_traceparent,
    mask_email,
)
from den_mail_dispatcher.domain.models import TRACEPARENT_RE
from den_mail_dispatcher.infrastructure.persistence import SqliteDispatchUnitOfWork
from den_mail_dispatcher.infrastructure.smtp import RsaSha256DkimSignerAdapter

REPO_ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_DOMAIN_IMPORTS = {
    "fastapi",
    "pydantic",
    "httpx",
    "dnspython",
    "dns",
    "sqlite3",
    "smtplib",
    "uvicorn",
    "yaml",
    "cryptography",
}


def _walk_dict(node: object):
    if isinstance(node, dict):
        yield node
        for val in node.values():
            yield from _walk_dict(val)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_dict(item)


def test_domain_has_zero_framework_or_io_imports() -> None:
    domain_dir = REPO_ROOT / "src" / "den_mail_dispatcher" / "domain"
    for py_file in sorted(domain_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for stmt in ast.walk(tree):
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    top = alias.name.split(".")[0]
                    assert top not in FORBIDDEN_DOMAIN_IMPORTS, f"{py_file.name} imports {top}"
            elif isinstance(stmt, ast.ImportFrom) and stmt.module:
                top = stmt.module.split(".")[0]
                assert top not in FORBIDDEN_DOMAIN_IMPORTS, f"{py_file.name} imports {top}"


def test_openapi_31_and_asyncapi_30_contracts_and_manifest(tmp_path: Path) -> None:
    manifest = yaml.safe_load((REPO_ROOT / "api-manifest.yaml").read_text(encoding="utf-8"))
    assert manifest["metadata"]["card"] == "DEN-67"
    assert manifest["metadata"]["registeredExternally"] is False
    assert manifest["spec"]["guardrails"]["dryRunDefault"] is True
    assert manifest["spec"]["guardrails"]["liveSmtpDispatchEnabledDefault"] is False
    assert manifest["spec"]["guardrails"]["paidSaasAllowed"] is False

    openapi = yaml.safe_load((REPO_ROOT / "contracts" / "openapi.yaml").read_text(encoding="utf-8"))
    assert openapi["openapi"] == "3.1.0"
    assert openapi["jsonSchemaDialect"] == "https://json-schema.org/draft/2020-12/schema"
    assert "/api/v1/send" in openapi["paths"]
    assert "/api/v1/bounces" in openapi["paths"]
    assert "/api/v1/dns/readiness" in openapi["paths"]
    assert "application/problem+json" in openapi["paths"]["/api/v1/send"]["post"]["responses"]["403"]["content"]
    assert "401" in openapi["paths"]["/api/v1/bounces"]["post"]["responses"]
    assert (
        openapi["paths"]["/api/v1/suppressions"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["items"]["$ref"]
        == "#/components/schemas/SuppressionItemView"
    )
    assert openapi["components"]["schemas"]["OutboxEventView"]["properties"]["ce_time"]["format"] == "date-time"
    for obj in _walk_dict(openapi):
        assert "nullable" not in obj, "OpenAPI 3.1 must use type arrays instead of nullable"

    asyncapi = yaml.safe_load((REPO_ROOT / "contracts" / "asyncapi.yaml").read_text(encoding="utf-8"))
    assert asyncapi["asyncapi"] == "3.0.0"
    headers_schema = asyncapi["components"]["schemas"]["CloudEventHeaders"]
    dispatched_msg = asyncapi["components"]["messages"]["NewsletterEditionDispatched"]
    bounce_msg = asyncapi["components"]["messages"]["NewsletterBounceReceived"]
    assert dispatched_msg["headers"]["$ref"] == "#/components/schemas/CloudEventHeaders"
    assert bounce_msg["headers"]["$ref"] == "#/components/schemas/CloudEventHeaders"
    dispatched_schema = dispatched_msg["payload"]
    bounce_schema = bounce_msg["payload"]
    assert dispatched_schema["additionalProperties"] is False
    assert bounce_schema["additionalProperties"] is False
    assert headers_schema["additionalProperties"] is False

    class _StubClock:
        def now(self) -> datetime:
            return datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)

    class _StubDns:
        def verify_domain(self, domain: str) -> DnsReadinessStatus:
            return DnsReadinessStatus(domain=domain, spf_valid=True, dkim_valid=True, dmarc_valid=True, ptr_valid=True)

    class _StubSmtp:
        def send_batch(self, **kwargs) -> int:
            return len(kwargs["recipients"])

    class _StubWebhook:
        def notify_bounce(self, **_kwargs) -> bool:
            return True

    svc = MailDispatchService(
        dns=_StubDns(),
        dkim=RsaSha256DkimSignerAdapter(allow_ephemeral_dev_key=True),
        smtp=_StubSmtp(),
        webhook=_StubWebhook(),
        uow=SqliteDispatchUnitOfWork(tmp_path / "contract.sqlite3"),
        clock=_StubClock(),
        live_smtp_enabled=True,
    )
    svc.send_batch(
        SendBatchCommand(
            sender="digest@evnews.local",
            recipients=("sub@evnews.local",),
            subject="Contract Parity Check",
            markdown="# Hello",
            text="Hello",
            list_unsubscribe="<https://evnews.local/u>",
            list_unsubscribe_post="List-Unsubscribe=One-Click",
            attributions=(AttributionItem("c1", "Wire", "https://wire.example/1"),),
            mandate_id="mandate-contract-1",
            idempotency_key="contract_send_001",
            dry_run=True,
        )
    )
    svc.ingest_bounce(
        IngestBounceCommand(
            event_type=BounceEventType.HARD_BOUNCE,
            provider_event_id="contract_bnc_001",
            idempotency_key="contract_bounce_001",
            email="sub@evnews.local",
            reason="550 user unknown",
        )
    )

    events = svc.list_outbox_events()
    assert len(events) == 2
    checker = jsonschema.FormatChecker()
    for evt in events:
        hdr_dict = {
            "ce_id": evt.ce_id,
            "ce_type": evt.ce_type,
            "ce_specversion": evt.ce_specversion,
            "ce_source": evt.ce_source,
            "ce_time": evt.ce_time,
            "traceparent": evt.traceparent,
            "mandateid": evt.mandateid,
        }
        jsonschema.validate(instance=hdr_dict, schema=headers_schema, format_checker=checker)
        payload_schema = dispatched_schema if evt.ce_type == "den.newsletter.edition.dispatched.v1" else bounce_schema
        jsonschema.validate(instance=evt.payload, schema=payload_schema, format_checker=checker)


def test_verp_encode_decode_crlf_bounds_and_masking() -> None:
    verp = build_verp_return_path("batch_1001", "Alice+Ev@Example.com", "bounce.evnews.local")
    assert verp == "bounce+batch_1001+alice_ev=example.com@bounce.evnews.local"
    assert decode_verp_recipient(verp) == "alice_ev@example.com"
    assert mask_email("alice@example.com") == "al***@example.com"
    assert mask_email("a@b.co") == "a***@b.co"

    try:
        decode_verp_recipient("not-verp@bounce.evnews.local")
        raise AssertionError("Expected ValidationDomainError for malformed VERP")
    except ValidationDomainError as exc:
        assert exc.code == "invalid_verp_address"

    zero_tp = "00-" + ("0" * 32) + "-" + ("0" * 16) + "-01"
    generated = ensure_valid_traceparent(zero_tp)
    assert generated != zero_tp
    assert TRACEPARENT_RE.match(generated)

    valid_tp = "00-11112222333344445555666677778888-1111222233334444-01"
    assert ensure_valid_traceparent(valid_tp) == valid_tp

    # CRLF header injection and maxLength checks
    crlf_cmd = SendBatchCommand(
        sender="digest@evnews.local",
        recipients=("a@b.local",),
        subject="Bad\r\nBcc: evil@attacker.tld",
        markdown="# Hi",
        text="Hi",
        list_unsubscribe="<https://evnews.local/u>",
        list_unsubscribe_post="List-Unsubscribe=One-Click",
        attributions=(),
        mandate_id="m1",
        idempotency_key="valid_key_1",
    )
    try:
        crlf_cmd.validate()
        raise AssertionError("Expected CRLF rejection")
    except ValidationDomainError as exc:
        assert exc.code == "header_crlf_forbidden"

    too_long_idem = SendBatchCommand(
        sender="digest@evnews.local",
        recipients=("a@b.local",),
        subject="Normal Subject",
        markdown="# Hi",
        text="Hi",
        list_unsubscribe="<https://evnews.local/u>",
        list_unsubscribe_post="List-Unsubscribe=One-Click",
        attributions=(),
        mandate_id="m1",
        idempotency_key="k" * 129,
    )
    try:
        too_long_idem.validate()
        raise AssertionError("Expected Idempotency-Key maxLength rejection")
    except ValidationDomainError as exc:
        assert exc.code == "idempotency_key_invalid"


def test_dns_readiness_and_warmup_quota_invariants() -> None:
    status = DnsReadinessStatus(
        domain="evnews.local",
        spf_valid=True,
        dkim_valid=False,
        dmarc_valid=True,
        ptr_valid=False,
    )
    assert status.ready is False
    assert status.missing_records == ["DKIM", "PTR"]

    policy = WarmupPolicy(daily_limit=10, max_batch_size=5, min_interval_seconds=2)
    assert policy.check_quota(used_today=3, requested_count=4) == 3
