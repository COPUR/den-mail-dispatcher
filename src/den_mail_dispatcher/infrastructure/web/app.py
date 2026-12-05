"""FastAPI HTTP adapter exposing DEN-67 SMTP/MTA dispatch, DNS readiness, VERP bounce & outbox APIs."""

from collections.abc import Iterable
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from den_mail_dispatcher.application import MailDispatchService
from den_mail_dispatcher.domain import (
    AttributionItem,
    BatchDispatchResult,
    BounceEventType,
    BounceIngestResult,
    ChannelDisabledDomainError,
    IngestBounceCommand,
    MailDomainError,
    SendBatchCommand,
    SuppressionEntry,
    ValidationDomainError,
    WarmupPolicy,
    validate_idempotency_key_value,
)
from den_mail_dispatcher.infrastructure.dns import DnspythonVerifierAdapter
from den_mail_dispatcher.infrastructure.persistence import SqliteDispatchUnitOfWork, SystemClock
from den_mail_dispatcher.infrastructure.smtp import (
    HmacWebhookNotifierAdapter,
    OssSmtpTransportAdapter,
    RsaSha256DkimSignerAdapter,
)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _load_dkim_private_key_pem() -> str:
    inline = os.getenv("DEN_MAIL_DKIM_PRIVATE_KEY_PEM", "").strip()
    if inline:
        return inline.replace("\\n", "\n")
    key_file = os.getenv("DEN_MAIL_DKIM_PRIVATE_KEY_FILE", "").strip()
    if key_file:
        path = Path(key_file).expanduser()
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    return ""


def _parse_scope_collection(raw: Iterable[str] | str) -> frozenset[str]:
    if isinstance(raw, str):
        parts = raw.replace(",", " ").split()
    else:
        parts = [str(item).strip() for item in raw]
    return frozenset(part.strip() for part in parts if part and part.strip())


def _load_token_registry(
    *,
    operator_token: str | None,
    operator_scopes: Iterable[str] | None,
    api_tokens: dict[str, Iterable[str]] | None,
) -> dict[str, frozenset[str]]:
    registry: dict[str, frozenset[str]] = {}
    if api_tokens is not None:
        for tok, scopes in api_tokens.items():
            cleaned = tok.strip()
            if cleaned:
                registry[cleaned] = _parse_scope_collection(scopes)
    else:
        raw_json = os.getenv("DEN_MAIL_API_TOKENS_JSON", "").strip()
        if raw_json:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for tok, entry in parsed.items():
                    cleaned = str(tok).strip()
                    if not cleaned:
                        continue
                    if isinstance(entry, dict):
                        registry[cleaned] = _parse_scope_collection(entry.get("scopes", []))
                    elif isinstance(entry, list):
                        registry[cleaned] = _parse_scope_collection(entry)

    op_tok = operator_token.strip() if operator_token is not None else os.getenv("DEN_MAIL_OPERATOR_TOKEN", "").strip()
    if op_tok:
        if operator_scopes is not None:
            registry[op_tok] = _parse_scope_collection(operator_scopes)
        else:
            env_scopes = os.getenv("DEN_MAIL_OPERATOR_SCOPES", "")
            registry[op_tok] = _parse_scope_collection(env_scopes)
    return registry


def _build_default_service() -> MailDispatchService:
    db_path = Path(os.getenv("DEN_MAIL_DB_PATH", "/var/lib/den-mail-dispatcher/dispatcher.sqlite3"))
    dkim_selector = os.getenv("DEN_MAIL_DKIM_SELECTOR", "den")
    bounce_domain = os.getenv("DEN_MAIL_BOUNCE_DOMAIN", "bounce.evnews.local")
    smtp_host = os.getenv("DEN_MAIL_SMTP_HOST", "127.0.0.1")
    smtp_port = int(os.getenv("DEN_MAIL_SMTP_PORT", "2525"))
    use_starttls = _env_bool("DEN_MAIL_SMTP_STARTTLS", True)
    smtp_user = os.getenv("DEN_MAIL_SMTP_USER", "")
    smtp_password = os.getenv("DEN_MAIL_SMTP_PASSWORD", "")
    live_smtp_enabled = _env_bool("LIVE_SMTP_DISPATCH_ENABLED", False)
    dkim_pem = _load_dkim_private_key_pem()
    webhook_url = os.getenv("DEN_AGENT_BOUNCE_WEBHOOK_URL", "")
    webhook_hmac = os.getenv("DEN_AGENT_WEBHOOK_HMAC_SECRET", "")
    agent_token = os.getenv("DEN_AGENT_OPERATOR_TOKEN", "")
    warmup_daily = int(os.getenv("DEN_MAIL_WARMUP_DAILY_LIMIT", "250"))
    warmup_batch = int(os.getenv("DEN_MAIL_WARMUP_BATCH_LIMIT", "100"))
    warmup_interval = int(os.getenv("DEN_MAIL_WARMUP_INTERVAL_SECONDS", "2"))
    mx_ip = os.getenv("DEN_MAIL_MX_IP")

    return MailDispatchService(
        dns=DnspythonVerifierAdapter(dkim_selector=dkim_selector, mx_ip=mx_ip),
        dkim=RsaSha256DkimSignerAdapter(selector=dkim_selector, private_key_pem=dkim_pem),
        smtp=OssSmtpTransportAdapter(
            host=smtp_host,
            port=smtp_port,
            use_starttls=use_starttls,
            bounce_domain=bounce_domain,
            smtp_user=smtp_user,
            smtp_password=smtp_password,
        ),
        webhook=HmacWebhookNotifierAdapter(
            webhook_url=webhook_url,
            hmac_secret=webhook_hmac,
            operator_token=agent_token,
        ),
        uow=SqliteDispatchUnitOfWork(db_path),
        clock=SystemClock(),
        warmup_policy=WarmupPolicy(
            daily_limit=warmup_daily,
            max_batch_size=warmup_batch,
            min_interval_seconds=warmup_interval,
        ),
        live_smtp_enabled=live_smtp_enabled,
        bounce_domain=bounce_domain,
    )


class HealthHttpView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    liveSmtpEnabled: bool
    dryRunDefault: bool
    dbReady: bool


class AttributionHttpItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    citationId: str
    sourceName: str
    canonicalUrl: str


class SendBatchHttpRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    sender: str = Field(alias="from", min_length=5)
    recipients: list[str] = Field(min_length=1, max_length=500)
    subject: str = Field(min_length=3, max_length=240)
    markdown: str = Field(min_length=1)
    text: str = Field(min_length=1)
    headers: dict[str, str]
    attributions: list[AttributionHttpItem]
    mandateId: str = Field(min_length=2, max_length=128)
    dryRun: bool = True


class BatchDispatchHttpView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batchId: str
    id: str
    sender: str
    senderDomain: str
    subject: str
    recipientCount: int
    deliveredCount: int
    suppressedSkippedCount: int
    dryRun: bool
    liveSmtpEnabled: bool
    dkimSigned: bool
    verpReturnPath: str
    warmupRemainingToday: int
    mandateId: str
    createdAt: str
    idempotentReplay: bool

    @classmethod
    def from_domain(cls, result: BatchDispatchResult) -> "BatchDispatchHttpView":
        return cls(
            batchId=result.batch_id,
            id=result.batch_id,
            sender=result.sender,
            senderDomain=result.sender_domain,
            subject=result.subject,
            recipientCount=result.recipient_count,
            deliveredCount=result.delivered_count,
            suppressedSkippedCount=result.suppressed_skipped_count,
            dryRun=result.dry_run,
            liveSmtpEnabled=result.live_smtp_enabled,
            dkimSigned=result.dkim_signed,
            verpReturnPath=result.verp_return_path,
            warmupRemainingToday=result.warmup_remaining_today,
            mandateId=result.mandate_id,
            createdAt=result.created_at.isoformat(),
            idempotentReplay=result.idempotent_replay,
        )


class IngestBounceHttpRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    eventType: BounceEventType
    email: str | None = None
    verpAddress: str | None = None
    providerEventId: str = Field(min_length=2, max_length=128)
    reason: str | None = None


class BounceIngestHttpView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bounceId: str
    eventType: BounceEventType
    email: str
    suppressed: bool
    webhookDispatched: bool
    receivedAt: str
    idempotentReplay: bool

    @classmethod
    def from_domain(cls, result: BounceIngestResult) -> "BounceIngestHttpView":
        return cls(
            bounceId=result.bounce_id,
            eventType=result.event_type,
            email=result.email,
            suppressed=result.suppressed,
            webhookDispatched=result.webhook_dispatched,
            receivedAt=result.received_at.isoformat(),
            idempotentReplay=result.idempotent_replay,
        )


class SuppressionItemHttpView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    emailHash: str
    maskedEmail: str
    reason: str
    suppressedAt: str

    @classmethod
    def from_domain(cls, entry: SuppressionEntry) -> "SuppressionItemHttpView":
        return cls(
            emailHash=entry.email_hash,
            maskedEmail=entry.masked_email,
            reason=entry.reason,
            suppressedAt=entry.suppressed_at,
        )


class DnsReadinessHttpView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str
    ready: bool
    spfValid: bool
    dkimValid: bool
    dmarcValid: bool
    ptrValid: bool
    missingRecords: list[str]
    liveSmtpEnabled: bool


class OutboxEventHttpView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ce_id: str
    ce_type: str
    ce_specversion: str
    ce_source: str
    ce_time: str
    traceparent: str
    mandateid: str
    payload: dict[str, Any]


def _problem_response(status_code: int, code: str, title: str, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        media_type="application/problem+json",
        content={
            "type": f"https://den.evnews.local/problems/{code}",
            "title": title,
            "status": status_code,
            "detail": detail,
            "code": code,
        },
    )


def _header_lookup_ci(headers: dict[str, str], target: str) -> str:
    lower_target = target.lower()
    for key, val in headers.items():
        if key.lower() == lower_target:
            return val
    return ""


def _authenticate_token(token: str, registry: dict[str, frozenset[str]]) -> frozenset[str] | None:
    if not token or not registry:
        return None
    token_hash_key = f"sha256:{hashlib.sha256(token.encode('utf-8')).hexdigest()}"
    matched_scopes: frozenset[str] | None = None
    for registered_key, scopes in registry.items():
        if registered_key.startswith("sha256:"):
            if hmac.compare_digest(token_hash_key, registered_key):
                matched_scopes = scopes
        elif hmac.compare_digest(token, registered_key):
            matched_scopes = scopes
    return matched_scopes


def create_app(
    service: MailDispatchService | None = None,
    *,
    operator_token: str | None = None,
    operator_scopes: Iterable[str] | None = None,
    api_tokens: dict[str, Iterable[str]] | None = None,
    bounce_hmac_secret: str | None = None,
) -> FastAPI:
    mail_service = service or _build_default_service()
    token_registry = _load_token_registry(
        operator_token=operator_token,
        operator_scopes=operator_scopes,
        api_tokens=api_tokens,
    )
    inbound_bounce_secret = (
        bounce_hmac_secret
        if bounce_hmac_secret is not None
        else os.getenv("DEN_MAIL_BOUNCE_WEBHOOK_HMAC_SECRET", "")
    ).strip()

    app = FastAPI(
        title="DEN Mail Dispatcher API",
        version="1.0.0",
        description="Self-hosted OSS Newsletter SMTP/MTA, DNS Readiness & VERP Bounce Engine (DEN-67).",
    )
    app.state.service = mail_service

    @app.exception_handler(MailDomainError)
    async def handle_domain_error(_request: Request, exc: MailDomainError) -> JSONResponse:
        return _problem_response(
            status_code=exc.status_code,
            code=exc.code,
            title=exc.code.replace("_", " ").title(),
            detail=exc.message,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        return _problem_response(
            status_code=400,
            code="invalid_request",
            title="Invalid Request Payload",
            detail="; ".join(str(err.get("msg", "validation error")) for err in exc.errors()),
        )

    def require_scope(required_scope: str):
        def _checker(request: Request) -> frozenset[str]:
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                raise MailDomainError("Missing or invalid Bearer token.", status_code=401, code="unauthorized")
            token = auth_header[7:].strip()
            scopes = _authenticate_token(token, token_registry)
            if scopes is None:
                raise MailDomainError("Invalid or unconfigured Bearer token.", status_code=401, code="unauthorized")
            if required_scope not in scopes:
                raise ChannelDisabledDomainError(
                    f"Missing required scope: {required_scope}.",
                    code="insufficient_scope",
                )
            return scopes

        return _checker

    async def verify_bounce_hmac(request: Request) -> None:
        if not inbound_bounce_secret:
            raise MailDomainError(
                "Inbound bounce webhook HMAC verification secret is not configured.",
                status_code=401,
                code="webhook_secret_unconfigured",
            )
        sig_header = request.headers.get("X-DEN-Webhook-Signature", "").strip()
        if not sig_header.startswith("sha256="):
            raise MailDomainError(
                "Missing or malformed X-DEN-Webhook-Signature header.",
                status_code=401,
                code="invalid_webhook_signature",
            )
        raw_body = await request.body()
        expected = hmac.new(
            inbound_bounce_secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        supplied = sig_header[7:].strip().lower()
        if not supplied or not hmac.compare_digest(supplied, expected):
            raise MailDomainError(
                "Invalid X-DEN-Webhook-Signature HMAC digest.",
                status_code=401,
                code="invalid_webhook_signature",
            )

    def require_idempotency_key(request: Request) -> str:
        raw = request.headers.get("Idempotency-Key", "").strip()
        if not raw:
            raise ValidationDomainError(
                "Idempotency-Key header is required.",
                code="idempotency_key_missing",
            )
        return validate_idempotency_key_value(raw)

    @app.get("/health", response_model=HealthHttpView)
    def get_health(response: Response) -> HealthHttpView:
        db_ok = mail_service.is_healthy()
        if not db_ok:
            response.status_code = 503
        return HealthHttpView(
            status="ok" if db_ok else "degraded",
            liveSmtpEnabled=mail_service.live_smtp_enabled,
            dryRunDefault=True,
            dbReady=db_ok,
        )

    @app.get("/api/v1/dns/readiness", response_model=DnsReadinessHttpView)
    def check_dns_readiness(
        domain: str,
        _scopes: frozenset[str] = Depends(require_scope("mail:read")),
    ) -> DnsReadinessHttpView:
        status = mail_service.check_readiness(domain)
        return DnsReadinessHttpView(
            domain=status.domain,
            ready=status.ready,
            spfValid=status.spf_valid,
            dkimValid=status.dkim_valid,
            dmarcValid=status.dmarc_valid,
            ptrValid=status.ptr_valid,
            missingRecords=status.missing_records,
            liveSmtpEnabled=mail_service.live_smtp_enabled,
        )

    @app.post("/api/v1/send", response_model=BatchDispatchHttpView)
    def send_batch(
        payload: SendBatchHttpRequest,
        request: Request,
        response: Response,
        _scopes: frozenset[str] = Depends(require_scope("mail:dispatch")),
    ) -> BatchDispatchHttpView:
        idem_key = require_idempotency_key(request)
        traceparent = request.headers.get("traceparent")
        list_unsub = _header_lookup_ci(payload.headers, "List-Unsubscribe")
        list_unsub_post = _header_lookup_ci(payload.headers, "List-Unsubscribe-Post")
        cmd = SendBatchCommand(
            sender=payload.sender,
            recipients=tuple(payload.recipients),
            subject=payload.subject,
            markdown=payload.markdown,
            text=payload.text,
            list_unsubscribe=list_unsub,
            list_unsubscribe_post=list_unsub_post,
            attributions=tuple(
                AttributionItem(
                    citation_id=item.citationId,
                    source_name=item.sourceName,
                    canonical_url=item.canonicalUrl,
                )
                for item in payload.attributions
            ),
            mandate_id=payload.mandateId,
            idempotency_key=idem_key,
            dry_run=payload.dryRun,
            traceparent=traceparent,
        )
        result = mail_service.send_batch(cmd)
        response.status_code = 200 if result.idempotent_replay else 201
        return BatchDispatchHttpView.from_domain(result)

    @app.post("/api/v1/bounces", response_model=BounceIngestHttpView)
    async def ingest_bounce(
        request: Request,
        response: Response,
        payload: IngestBounceHttpRequest,
        _scopes: frozenset[str] = Depends(require_scope("mail:bounce")),
        _hmac_ok: None = Depends(verify_bounce_hmac),
    ) -> BounceIngestHttpView:
        idem_key = require_idempotency_key(request)
        traceparent = request.headers.get("traceparent")
        cmd = IngestBounceCommand(
            event_type=payload.eventType,
            provider_event_id=payload.providerEventId,
            idempotency_key=idem_key,
            email=payload.email,
            verp_address=payload.verpAddress,
            reason=payload.reason,
            traceparent=traceparent,
        )
        result = mail_service.ingest_bounce(cmd)
        response.status_code = 200 if result.idempotent_replay else 201
        return BounceIngestHttpView.from_domain(result)

    @app.get("/api/v1/batches/{batch_id}", response_model=BatchDispatchHttpView)
    def get_batch(
        batch_id: str,
        _scopes: frozenset[str] = Depends(require_scope("mail:read")),
    ) -> BatchDispatchHttpView:
        return BatchDispatchHttpView.from_domain(mail_service.get_batch(batch_id))

    @app.get("/api/v1/suppressions", response_model=list[SuppressionItemHttpView])
    def list_suppressions(
        _scopes: frozenset[str] = Depends(require_scope("mail:read")),
    ) -> list[SuppressionItemHttpView]:
        return [SuppressionItemHttpView.from_domain(item) for item in mail_service.list_suppressions()]

    @app.get("/api/v1/outbox/events", response_model=list[OutboxEventHttpView])
    def list_outbox_events(
        _scopes: frozenset[str] = Depends(require_scope("mail:read")),
    ) -> list[OutboxEventHttpView]:
        return [
            OutboxEventHttpView(
                ce_id=evt.ce_id,
                ce_type=evt.ce_type,
                ce_specversion=evt.ce_specversion,
                ce_source=evt.ce_source,
                ce_time=evt.ce_time,
                traceparent=evt.traceparent,
                mandateid=evt.mandateid,
                payload=evt.payload,
            )
            for evt in mail_service.list_outbox_events()
        ]

    return app


def get_default_app() -> FastAPI:
    return create_app()
