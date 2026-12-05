"""DNS readiness verifier (SPF / DKIM / DMARC / PTR) backed by dnspython."""

from __future__ import annotations

import dns.resolver
import dns.reversename

from ...domain import DnsReadinessStatus


class DnspythonVerifierAdapter:
    def __init__(self, *, dkim_selector: str = "den", mx_ip: str | None = None, timeout: float = 2.0) -> None:
        self._selector = dkim_selector
        self._mx_ip = mx_ip
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout

    def _query_txt(self, qname: str) -> list[str]:
        try:
            answers = self._resolver.resolve(qname, "TXT")
            return ["".join(part.decode("utf-8", errors="ignore") for part in r.strings) for r in answers]
        except Exception:
            return []

    def _check_ptr(self, ip_or_domain: str) -> bool:
        try:
            if self._mx_ip:
                rev = dns.reversename.from_address(self._mx_ip)
                answers = self._resolver.resolve(rev, "PTR")
                return any(ip_or_domain in str(r).rstrip(".").lower() for r in answers)
            mx_records = self._resolver.resolve(ip_or_domain, "MX")
            return len(mx_records) > 0
        except Exception:
            return False

    def verify_domain(self, domain: str) -> DnsReadinessStatus:
        cleaned = domain.strip().lower()
        spf = any("v=spf1" in txt.lower() for txt in self._query_txt(cleaned))
        dkim = any("v=dkim1" in txt.lower() for txt in self._query_txt(f"{self._selector}._domainkey.{cleaned}"))
        dmarc = any("v=dmarc1" in txt.lower() for txt in self._query_txt(f"_dmarc.{cleaned}"))
        ptr = self._check_ptr(cleaned)
        return DnsReadinessStatus(
            domain=cleaned,
            spf_valid=spf,
            dkim_valid=dkim,
            dmarc_valid=dmarc,
            ptr_valid=ptr,
        )
