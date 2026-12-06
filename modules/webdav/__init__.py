"""WebDAV exposure detection (read-only).

Sends OPTIONS and a single Depth: 0 PROPFIND to check whether WebDAV is
enabled. No PUT, MKCOL, DELETE or write of any kind is attempted.
"""
from __future__ import annotations

from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_DAV_METHODS = ("PROPFIND", "PUT", "MKCOL", "COPY", "MOVE", "LOCK")


class WebdavModule(BaseModule):
    """Detect an enabled WebDAV endpoint without modifying anything."""

    name = "webdav"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        evidence: List[str] = []
        detected = False

        try:
            resp = self.http.options(self.target)
        except Exception:
            resp = None
        if resp:
            dav = resp.header("DAV")
            allow = resp.header("Allow")
            if dav:
                detected = True
                evidence.append("DAV: " + dav[:200])
            if allow and any(method in allow.upper() for method in _DAV_METHODS):
                detected = True
                evidence.append("Allow: " + allow[:200])

        try:
            prop = self.http.request(
                "PROPFIND", self.target, headers={"Depth": "0"})
        except Exception:
            prop = None
        if prop is not None and prop.status == 207:
            detected = True
            evidence.append("PROPFIND Depth: 0 returned 207 Multi-Status")

        if not detected:
            return findings

        findings.append(Finding(
            title="WebDAV enabled",
            severity=Severity.MEDIUM,
            confidence=85,
            target=self.target,
            endpoint=self.target,
            description="The server answers WebDAV requests. If the endpoint "
                        "is not intended to be public, unauthenticated file "
                        "listing or upload may be reachable.",
            evidence="; ".join(evidence)[:400],
            impact="WebDAV can expose directory metadata and, when writable, "
                   "allow unauthorized file uploads.",
            recommendation="Disable WebDAV on public virtual hosts, or require "
                           "authentication and restrict methods at the reverse "
                           "proxy.",
            references=["https://owasp.org/www-project-web-security-testing-guide/"],
            module=self.name,
        ))
        return findings
