"""Domain invariant tests, hexagonal AST boundary gate, and OpenAPI 3.1 / AsyncAPI 3.0 contract checks."""

import ast
from pathlib import Path

import yaml

from den_mail_dispatcher.domain import (
    DnsReadinessStatus,
    ValidationDomainError,
    WarmupPolicy,
    build_verp_return_path,
    decode_verp_recipient,
    ensure_valid_traceparent,
)
from den_mail_dispatcher.domain.models import TRACEPARENT_RE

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


def test_openapi_31_and_asyncapi_30_contracts_and_manifest() -> None:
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
    for obj in _walk_dict(openapi):
        assert "nullable" not in obj, "OpenAPI 3.1 must use type arrays instead of nullable"

    asyncapi = yaml.safe_load((REPO_ROOT / "contracts" / "asyncapi.yaml").read_text(encoding="utf-8"))
    assert asyncapi["asyncapi"] == "3.0.0"
    dispatched_schema = asyncapi["components"]["messages"]["NewsletterEditionDispatched"]["payload"]
    bounce_schema = asyncapi["components"]["messages"]["NewsletterBounceReceived"]["payload"]
    headers_schema = asyncapi["components"]["messages"]["CloudEventHeaders"]
    assert dispatched_schema["additionalProperties"] is False
    assert bounce_schema["additionalProperties"] is False
    assert headers_schema["additionalProperties"] is False


def test_verp_encode_decode_and_traceparent_guard() -> None:
    verp = build_verp_return_path("batch_1001", "Alice+Ev@Example.com", "bounce.evnews.local")
    assert verp == "bounce+batch_1001+alice_ev=example.com@bounce.evnews.local"
    assert decode_verp_recipient(verp) == "alice_ev@example.com"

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
