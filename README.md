# den-mail-dispatcher (`DEN-67` / `NEWS-10` / `DEC-8`)

Self-hosted open-source SMTP/MTA dispatch, DNS readiness verification (`SPF` / `DKIM` / `DMARC` / `PTR`), IP warm-up pacing, and VERP bounce/complaint suppression engine for **Daily EV News (DEN)** — zero paid SaaS dependencies, fail-closed by default.

## 1. Business Architecture

- **Problem Statement:** Newsletter editions produced by `daily-ev-news-agent` need compliant, authenticated email delivery (`RFC 8058` One-Click `List-Unsubscribe`, DKIM, SPF, DMARC, PTR, IP warm-up pacing, hard-bounce/complaint suppression) without third-party SaaS mail providers (`DEC-8`, zero recurring SaaS spend).
- **Objectives & Value Metrics:**
  - Zero live external SMTP emission while `dryRun=true` or `LIVE_SMTP_DISPATCH_ENABLED=false` (fail-closed `403 SMTP_LIVE_SEND_DISABLED`).
  - Hard-fail DNS readiness gate (`422 DNS_READINESS_FAILED`) whenever `SPF`, `DKIM`, `DMARC`, or `PTR` is missing prior to live SMTP dispatch.
  - Automated bounce/complaint suppression and HMAC-SHA256 webhook sync back to `daily-ev-news-agent` (`/newsletter-delivery/webhooks/bounce-complaint`).
- **Governance Boundary:** Strictly scoped to **DEN (`NEWS-10` / `DEC-8`)**; isolated from external repositories and non-DEN SaaS providers.

## 2. Data Architecture

SQLite (`SqliteDispatchUnitOfWork`) persists all transactional dispatch state with atomic batch + outbox commits:

| Table | Purpose | Key Invariants |
|---|---|---|
| `dispatch_batches` | Sent & dry-run dispatch metadata (`batch_id`, `mandate_id`, `verp_return_path`, `dkim_signed`) | Single immutable row per batch |
| `suppressions` | Normalized recipient suppression list (`hard_bounce`, `complaint`) | Auto-skipped in subsequent sends; API exposes `emailHash` + `maskedEmail` only |
| `warmup_usage` | Daily UTC recipient dispatch counters | Enforces `WarmupPolicy.daily_limit` and `max_batch_size` |
| `idempotency_receipts` | Scoped 24h `Idempotency-Key` SHA-256 request hashes & serialized responses | Same key+payload -> replay (`200`), payload mismatch -> `409` |
| `failed_dispatches` | Persistent audit log for blocked `403`/`422`/SMTP delivery errors | Zero silent failures |
| `outbox_events` | Transactional CloudEvents `1.0` outbox (`den.newsletter.edition.dispatched.v1`, `den.newsletter.bounce.received.v1`) | Non-zero W3C `traceparent` + `mandateid` |

## 3. Application Architecture

Hexagonal (Ports & Adapters) layout with zero infrastructure/framework imports inside `domain/`:

- **Domain (`src/den_mail_dispatcher/domain/`):** Pure Python models, VERP encoder/decoder (`bounce+<batchId>+<local>=<domain>@<bounceHost>`), DNS readiness invariants, IP warm-up quota enforcement, RFC 8058 One-Click validation, W3C `traceparent` generator/validator, and port protocols.
- **Application (`src/den_mail_dispatcher/application/service.py`):** `MailDispatchService` orchestrating idempotency, suppression filtering, fail-closed `dryRun` / `LIVE_SMTP_DISPATCH_ENABLED` guards, DNS readiness gate, RSA-SHA256 DKIM signing, VERP SMTP transmission, failure persistence, and CloudEvents outbox emission.
- **Contracts & Discovery (`contracts/` + `api-manifest.yaml`):**
  - OpenAPI `3.1.0` (`contracts/openapi.yaml`, JSON Schema Draft `2020-12`, zero `nullable`).
  - AsyncAPI `3.0.0` (`contracts/asyncapi.yaml`, CloudEvents `1.0`, `additionalProperties: false`).
  - Integrates directly with `daily-ev-news-agent`'s `SelfHostedOssEmailDispatcherAdapter` (`POST /api/v1/send` returning `{batchId, deliveredCount, ...}`).

## 4. Technology Architecture

- **Runtime:** Python `3.13` (`python:3.13.18-slim-bookworm` digest-pinned base image), FastAPI, Uvicorn, Pydantic v2, `dnspython`, `cryptography` (RFC 6376 RSA-SHA256 DKIM), `httpx`, stdlib `smtplib` (`STARTTLS`), `sqlite3` (WAL mode + `busy_timeout=5000`).
- **Security & Operability:**
  - Non-root container user (`den`), hash-locked production dependencies (`requirements.lock` installed with `pip --require-hashes`), zero `:latest` image tags.
  - Fail-closed Bearer token authentication bound to server-side scope registry (`DEN_MAIL_API_TOKENS_JSON` / `DEN_MAIL_OPERATOR_TOKEN` + `DEN_MAIL_OPERATOR_SCOPES`), HMAC-SHA256 verification on inbound `/api/v1/bounces` (`DEN_MAIL_BOUNCE_WEBHOOK_HMAC_SECRET`), CRLF injection guards, and RFC 9457 `application/problem+json` error responses.
  - GitHub Actions CI pinned to exact 40-char SHAs with `permissions: contents: read`, `ruff`, domain import boundary AST gate, `pytest` (`>=85%` coverage gate), and SHA-256 verified `gitleaks`.
- **Cost:** `$0` third-party MTA SaaS spend (self-hosted OSS SMTP + `dnspython` + SQLite).

## 5. Implementation Roadmap & Verification

- **Run Locally:**
  ```bash
  uv sync --frozen --extra dev --python 3.13
  uv run ruff check src tests
  uv run pytest -v
  uv run uvicorn den_mail_dispatcher.infrastructure.web.app:create_app --factory --host 127.0.0.1 --port 8025
  ```
- **Pre-Push Security & Quality Gates:**
  ```bash
  ruff check src tests
  pytest -v --cov=den_mail_dispatcher --cov-fail-under=85
  gitleaks detect --source .
  cvedetector-scan --repo . --fail-on CRITICAL,KEV
  ```
