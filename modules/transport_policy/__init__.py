"""Transport policy checks (read-only).

Complements the generic headers module without repeating its findings:

- is plain HTTP forced to HTTPS?
- is HSTS preload-ready (includeSubDomains + preload)?
- is HTTP/3 advertised through Alt-Svc?

Only GET requests are sent.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


class TransportPolicyModule(BaseModule):
    """Check HTTPS enforcement and HSTS preload readiness."""

    name = "transport_policy"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        try:
            resp = self.http.get(self.target)
        except Exception:
            return findings
        if not resp:
            return findings

        try:
            findings.extend(self._check_hsts(resp))
        except Exception:
            pass
        try:
            findings.extend(self._check_alt_svc(resp))
        except Exception:
            pass
        try:
            findings.extend(self._check_https_redirect())
        except Exception:
            pass
        return findings

    # ------------------------------------------------------------ helpers
    def _finding(self, title: str, severity: Severity, endpoint: str,
                 description: str, evidence: str, recommendation: str,
                 confidence: int = 80) -> Finding:
        return Finding(
            title=title,
            severity=severity,
            confidence=confidence,
            target=self.target,
            endpoint=endpoint,
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            module=self.name,
        )

    # ------------------------------------------------------------- checks
    def _check_hsts(self, resp) -> List[Finding]:
        value = resp.header("Strict-Transport-Security")
        if not value:
            return [self._finding(
                "HSTS not enabled (preload not possible)",
                Severity.INFO,
                self.target,
                "The site does not send Strict-Transport-Security, so browsers "
                "cannot enforce HTTPS or accept it into the HSTS preload list.",
                "Strict-Transport-Security header absent",
                "Send Strict-Transport-Security: max-age=63072000; "
                "includeSubDomains; preload on HTTPS responses.",
                confidence=70,
            )]

        lower = value.lower()
        if "includesubdomains" in lower and "preload" in lower:
            return []
        missing = [token for token in ("includeSubDomains", "preload")
                   if token.lower() not in lower]
        return [self._finding(
            "HSTS not preload-ready",
            Severity.LOW,
            self.target,
            "HSTS is enabled but the policy cannot be submitted to the HSTS "
            "preload list: the directive(s) " + ", ".join(missing) + " are missing.",
            "Strict-Transport-Security: " + value[:200],
            "Use max-age=63072000; includeSubDomains; preload once every "
            "subdomain is HTTPS-only.",
        )]

    def _check_alt_svc(self, resp) -> List[Finding]:
        value = resp.header("Alt-Svc")
        if not value or "h3" not in value.lower():
            return []
        return [self._finding(
            "HTTP/3 advertised via Alt-Svc",
            Severity.INFO,
            self.target,
            "The server advertises an HTTP/3 endpoint through Alt-Svc.",
            "Alt-Svc: " + value[:200],
            "No action required; keep the HTTP/3 endpoint patched and monitored.",
            confidence=75,
        )]

    def _check_https_redirect(self) -> List[Finding]:
        parsed = urlparse(self.target)
        if parsed.scheme != "https" or not parsed.netloc:
            return []
        http_url = "http://" + parsed.netloc + "/"
        try:
            resp = self.http.get(http_url)
        except Exception:
            return []
        if not resp:
            return []
        final = (resp.final_url or "").lower()
        if final.startswith("https://"):
            return []
        return [self._finding(
            "Plain HTTP not redirected to HTTPS",
            Severity.LOW,
            http_url,
            "The HTTP endpoint answers without redirecting the client to "
            "HTTPS, so a first request can travel in clear text.",
            f"{http_url} -> {resp.final_url} (status {resp.status})",
            "Redirect every http:// request to the equivalent https:// URL "
            "with a 301/308 response before serving content.",
            confidence=85,
        )]
