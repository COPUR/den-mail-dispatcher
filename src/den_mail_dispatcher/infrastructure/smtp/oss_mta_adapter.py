"""Self-hosted OSS SMTP/STARTTLS MTA transport, RFC 6376 RSA-SHA256 DKIM signer, and HMAC-SHA256 webhook notifier."""

from __future__ import annotations

import base64
from email import message_from_bytes
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
import hashlib
import hmac
import html
import json
import re
import smtplib
import time
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import httpx

from ...domain import (
    BounceEventType,
    ChannelDisabledDomainError,
    DkimSignerPort,
    build_verp_return_path,
)

DKIM_SIGNED_HEADERS = ("from", "to", "subject", "list-unsubscribe", "list-unsubscribe-post")


class BatchPartialFailureError(RuntimeError):
    """Raised when SMTP fails mid-batch after delivering to a prefix of recipients."""

    def __init__(self, *, sent_count: int, cause: Exception) -> None:
        super().__init__(f"SMTP delivery failed after {sent_count} recipient(s)")
        self.sent_count = sent_count
        self.cause = cause


def _canonicalize_header_relaxed(name: str, value: str) -> bytes:
    unfolded = re.sub(r"\r?\n[ \t]+", " ", value).replace("\r", "").replace("\n", "")
    collapsed = re.sub(r"[ \t]+", " ", unfolded).strip()
    return f"{name.lower()}:{collapsed}".encode("utf-8")


def _canonicalize_body_relaxed(raw_body: bytes) -> bytes:
    normalized = raw_body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    lines = normalized.split(b"\r\n")
    stripped_lines = [re.sub(rb"[ \t]+", b" ", line.rstrip(b" \t")) for line in lines]
    while stripped_lines and stripped_lines[-1] == b"":
        stripped_lines.pop()
    if not stripped_lines:
        return b"\r\n"
    return b"\r\n".join(stripped_lines) + b"\r\n"


def _split_headers_and_body(raw_message_bytes: bytes) -> tuple[list[tuple[str, str]], bytes]:
    msg = message_from_bytes(raw_message_bytes, policy=SMTP_POLICY)
    headers = [(k, str(v)) for k, v in msg.items()]
    normalized = raw_message_bytes.replace(b"\r\n", b"\n")
    _, sep, body = normalized.partition("\n\n".encode("ascii"))
    return headers, body if sep else b""


def _markdown_to_safe_html(markdown: str) -> str:
    blocks: list[str] = []
    for raw_line in markdown.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        escaped = html.escape(line, quote=True)
        escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
        if escaped.startswith("### "):
            blocks.append(f"<h3>{escaped[4:]}</h3>")
        elif escaped.startswith("## "):
            blocks.append(f"<h2>{escaped[3:]}</h2>")
        elif escaped.startswith("# "):
            blocks.append(f"<h1>{escaped[2:]}</h1>")
        elif escaped.startswith("- "):
            blocks.append(f"<li>{escaped[2:]}</li>")
        else:
            blocks.append(f"<p>{escaped}</p>")
    inner = "\n".join(blocks) if blocks else f"<p>{html.escape(markdown)}</p>"
    return f"<!doctype html><html><body>\n{inner}\n</body></html>"


class RsaSha256DkimSignerAdapter:
    """RFC 6376 relaxed/relaxed RSA-SHA256 DKIM signer (no symmetric or hardcoded prod fallback)."""

    def __init__(
        self,
        *,
        selector: str = "den",
        private_key_pem: str = "",
        allow_ephemeral_dev_key: bool = False,
    ) -> None:
        self._selector = selector.strip() or "den"
        self._private_key: rsa.RSAPrivateKey | None = None
        pem = private_key_pem.strip()
        if pem:
            loaded = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
            if not isinstance(loaded, rsa.RSAPrivateKey):
                raise ValueError("DEN_MAIL_DKIM_PRIVATE_KEY_PEM must be an RSA private key.")
            self._private_key = loaded
        elif allow_ephemeral_dev_key:
            self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def is_configured(self) -> bool:
        return self._private_key is not None

    def public_key_pem(self) -> str:
        if self._private_key is None:
            raise ChannelDisabledDomainError(
                "DKIM RSA private key is not configured.",
                code="DKIM_KEY_UNCONFIGURED",
            )
        return (
            self._private_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("ascii")
        )

    def sign_message(self, *, sender_domain: str, raw_message_bytes: bytes) -> str:
        if self._private_key is None:
            raise ChannelDisabledDomainError(
                "DKIM RSA private key is not configured for live SMTP signing.",
                code="DKIM_KEY_UNCONFIGURED",
            )
        headers, body = _split_headers_and_body(raw_message_bytes)
        canon_body = _canonicalize_body_relaxed(body)
        bh_b64 = base64.b64encode(hashlib.sha256(canon_body).digest()).decode("ascii")

        header_map: dict[str, list[str]] = {}
        for name, val in headers:
            header_map.setdefault(name.lower(), []).append(val)

        selected_names: list[str] = []
        canon_header_lines: list[bytes] = []
        for h_name in DKIM_SIGNED_HEADERS:
            vals = header_map.get(h_name)
            if vals:
                selected_names.append(h_name)
                canon_header_lines.append(_canonicalize_header_relaxed(h_name, vals[-1]))

        h_tag = ":".join(selected_names)
        unsigned_dkim = (
            f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={sender_domain}; s={self._selector}; "
            f"h={h_tag}; bh={bh_b64}; b="
        )
        signing_input = b"\r\n".join(
            [*canon_header_lines, _canonicalize_header_relaxed("dkim-signature", unsigned_dkim)]
        )
        sig = self._private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        b_b64 = base64.b64encode(sig).decode("ascii")
        return f"{unsigned_dkim}{b_b64}"

    def sign_headers(self, *, sender_domain: str, subject: str, body_hash: str) -> str:
        msg = EmailMessage()
        msg["From"] = f"digest@{sender_domain}"
        msg["To"] = f"digest@{sender_domain}"
        msg["Subject"] = subject
        msg["List-Unsubscribe"] = f"<https://{sender_domain}/unsubscribe>"
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
        msg.set_content(body_hash)
        return self.sign_message(sender_domain=sender_domain, raw_message_bytes=msg.as_bytes())

    def verify_message(self, raw_message_bytes: bytes) -> bool:
        if self._private_key is None:
            return False
        headers, body = _split_headers_and_body(raw_message_bytes)
        dkim_values = [val for k, val in headers if k.lower() == "dkim-signature"]
        if not dkim_values:
            return False
        dkim_raw = dkim_values[-1]
        tags: dict[str, str] = {}
        for part in dkim_raw.split(";"):
            k, sep, v = part.strip().partition("=")
            if sep:
                tags[k.strip()] = v.strip()
        if tags.get("a") != "rsa-sha256" or "bh" not in tags or "b" not in tags or "h" not in tags:
            return False
        expected_bh = base64.b64encode(hashlib.sha256(_canonicalize_body_relaxed(body)).digest()).decode("ascii")
        if not hmac.compare_digest(tags["bh"], expected_bh):
            return False

        header_map: dict[str, list[str]] = {}
        for name, val in headers:
            header_map.setdefault(name.lower(), []).append(val)
        canon_lines: list[bytes] = []
        for h_name in tags["h"].split(":"):
            vals = header_map.get(h_name.strip().lower())
            if not vals:
                return False
            canon_lines.append(_canonicalize_header_relaxed(h_name.strip().lower(), vals[-1]))

        unsigned_dkim = re.sub(r"([;\s]b=)[^;]*", r"\1", dkim_raw)
        signing_input = b"\r\n".join(
            [*canon_lines, _canonicalize_header_relaxed("dkim-signature", unsigned_dkim)]
        )
        try:
            self._private_key.public_key().verify(
                base64.b64decode(tags["b"]),
                signing_input,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            return True
        except (InvalidSignature, ValueError):
            return False


class OssSmtpTransportAdapter:
    """Standard-library STARTTLS SMTP client with VERP Return-Path, HTML alternative & warm-up pacing."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 2525,
        use_starttls: bool = True,
        bounce_domain: str = "bounce.evnews.local",
        smtp_user: str = "",
        smtp_password: str = "",
        smtp_client_factory=smtplib.SMTP,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._host = host
        self._port = port
        self._use_starttls = use_starttls
        self._bounce_domain = bounce_domain
        self._smtp_user = smtp_user.strip()
        self._smtp_password = smtp_password
        self._smtp_factory = smtp_client_factory
        self._sleep = sleep_fn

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
        dkim_signer: DkimSignerPort | None = None,
    ) -> int:
        sent = 0
        batch_tag = verp_return_path.split("+")[1] if "+" in verp_return_path else "batch"
        _, _, sender_domain = sender.strip().lower().partition("@")
        html_rendered = _markdown_to_safe_html(markdown)

        try:
            with self._smtp_factory(self._host, self._port, timeout=10) as client:
                if hasattr(client, "ehlo"):
                    client.ehlo()
                if self._use_starttls:
                    client.starttls()
                    if hasattr(client, "ehlo"):
                        client.ehlo()
                if self._smtp_user and self._smtp_password and hasattr(client, "login"):
                    client.login(self._smtp_user, self._smtp_password)
                for idx, recipient in enumerate(recipients):
                    if idx > 0 and min_interval_seconds > 0:
                        self._sleep(float(min_interval_seconds))
                    msg = EmailMessage()
                    msg["From"] = sender
                    msg["To"] = recipient
                    msg["Subject"] = subject
                    msg["List-Unsubscribe"] = list_unsubscribe
                    msg["List-Unsubscribe-Post"] = list_unsubscribe_post
                    msg.set_content(text)
                    msg.add_alternative(html_rendered, subtype="html")
                    if dkim_signer is not None:
                        per_recipient_dkim = dkim_signer.sign_message(
                            sender_domain=sender_domain,
                            raw_message_bytes=msg.as_bytes(),
                        )
                    else:
                        per_recipient_dkim = dkim_signature
                    msg["DKIM-Signature"] = per_recipient_dkim
                    envelope_from = build_verp_return_path(batch_tag, recipient, self._bounce_domain)
                    client.send_message(msg, from_addr=envelope_from, to_addrs=[recipient])
                    sent += 1
        except Exception as exc:
            raise BatchPartialFailureError(sent_count=sent, cause=exc) from exc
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
        self._hmac_secret = hmac_secret.strip()
        self._operator_token = operator_token.strip()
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
        if not self._webhook_url or not self._hmac_secret:
            return False
        payload = {
            "eventType": event_type.value,
            "email": email,
            "providerEventId": provider_event_id,
            "reason": reason or event_type.value,
        }
        body_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._hmac_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
        idem_key = (
            provider_event_id
            if len(provider_event_id) >= 8
            else f"den_bnc_{provider_event_id}"
        )[:128]
        headers = {
            "Content-Type": "application/json",
            "Idempotency-Key": idem_key,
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
