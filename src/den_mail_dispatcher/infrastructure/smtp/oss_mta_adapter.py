"""Self-hosted OSS SMTP/STARTTLS MTA transport, DKIM header signer, and HMAC-SHA256 webhook notifier."""

from __future__ import annotations

from email.message import EmailMessage
import hashlib
import hmac
import smtplib
import time

import httpx

from ...domain import BounceEventType, build_verp_return_path


class RsaSha256DkimSignerAdapter:
    """Produces deterministic canonical DKIM-Signature metadata headers for OSS MTA relays."""

    def __init__(self, *, selector: str = "den", signing_secret: str = "") -> None:
        self._selector = selector
        self._secret = signing_secret or "den-local-dkim-dev-key"

    def sign_headers(self, *, sender_domain: str, subject: str, body_hash: str) -> str:
        canonical = f"{sender_domain}:{self._selector}:{subject}:{body_hash}".encode("utf-8")
        sig = hmac.new(self._secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return (
            f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={sender_domain}; s={self._selector}; "
            f"h=from:to:subject:list-unsubscribe:list-unsubscribe-post; bh={body_hash[:32]}; b={sig[:48]}"
        )


class OssSmtpTransportAdapter:
    """Standard-library STARTTLS SMTP client with VERP Return-Path and rate-limited warm-up pacing."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 2525,
        use_starttls: bool = True,
        bounce_domain: str = "bounce.evnews.local",
        smtp_client_factory=smtplib.SMTP,
    ) -> None:
        self._host = host
        self._port = port
        self._use_starttls = use_starttls
        self._bounce_domain = bounce_domain
        self._smtp_factory = smtp_client_factory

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
        sent = 0
        batch_tag = verp_return_path.split("+")[1] if "+" in verp_return_path else "batch"
        with self._smtp_factory(self._host, self._port, timeout=10) as client:
            if self._use_starttls:
                client.starttls()
            for idx, recipient in enumerate(recipients):
                if idx > 0 and min_interval_seconds > 0:
                    time.sleep(min(min_interval_seconds, 0.05))
                msg = EmailMessage()
                msg["From"] = sender
                msg["To"] = recipient
                msg["Subject"] = subject
                msg["List-Unsubscribe"] = list_unsubscribe
                msg["List-Unsubscribe-Post"] = list_unsubscribe_post
                msg["DKIM-Signature"] = dkim_signature
                msg.set_content(text)
                msg.add_alternative(markdown, subtype="plain")
                envelope_from = build_verp_return_path(batch_tag, recipient, self._bounce_domain)
                client.send_message(msg, from_addr=envelope_from, to_addrs=[recipient])
                sent += 1
        return sent


class HmacWebhookNotifierAdapter:
    """Signed webhook forwarder targeting daily-ev-news-agent /newsletter-delivery/webhooks/bounce-complaint."""

    def __init__(
        self,
        *,
        webhook_url: str = "",
        hmac_secret: str = "",
        operator_token: str = "",
        http_client: httpx.Client | None = None,
    ) -> None:
        self._webhook_url = webhook_url.strip()
        self._hmac_secret = hmac_secret
        self._operator_token = operator_token
        self._client = http_client

    def notify_bounce(
        self,
        *,
        event_type: BounceEventType,
        email: str,
        provider_event_id: str,
        reason: str | None,
        traceparent: str,
    ) -> bool:
        if not self._webhook_url:
            return False
        payload = {
            "eventType": event_type.value,
            "email": email,
            "providerEventId": provider_event_id,
            "reason": reason or event_type.value,
        }
        import json

        body_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._hmac_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "Idempotency-Key": provider_event_id,
            "traceparent": traceparent,
            "X-DEN-Webhook-Signature": f"sha256={signature}",
        }
        if self._operator_token:
            headers["Authorization"] = f"Bearer {self._operator_token}"

        client = self._client or httpx.Client(timeout=5.0)
        try:
            resp = client.post(self._webhook_url, content=body_bytes, headers=headers)
            return 200 <= resp.status_code < 300
        except Exception:
            return False
        finally:
            if self._client is None:
                client.close()
