FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEN_MAIL_PORT=8025 \
    LIVE_SMTP_DISPATCH_ENABLED=false \
    DEN_MAIL_DRY_RUN_DEFAULT=true

RUN groupadd --system den \
    && useradd --system --gid den --create-home den

WORKDIR /app

COPY pyproject.toml uv.lock requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY src ./src
COPY contracts ./contracts
COPY api-manifest.yaml ./api-manifest.yaml
RUN pip install --no-cache-dir --no-deps . \
    && mkdir -p /var/lib/den-mail-dispatcher \
    && chown -R den:den /app /var/lib/den-mail-dispatcher

USER den

EXPOSE 8025

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8025/health', timeout=3)"

CMD ["uvicorn", "den_mail_dispatcher.infrastructure.web.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8025"]
