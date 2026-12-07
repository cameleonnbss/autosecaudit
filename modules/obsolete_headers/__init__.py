"""Obsolete or harmful legacy HTTP security headers.

Some headers that older scanners recommended are now obsolete, and one of
them (``X-XSS-Protection``) can actively introduce XSS in old browsers. This
module reviews the root response headers only.

Read-only: exactly one GET, no payload, no probing.
"""
from __future__ import annotations

from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


_MAX_EVIDENCE = 200


def _clip(value: str) -> str:
    value = str(value or "").replace("\n", " ").replace("\r", " ")
    if len(value) <= _MAX_EVIDENCE:
        return value
    return value[:_MAX_EVIDENCE - 3] + "..."


class ObsoleteHeadersModule(BaseModule):
    """Report deprecated or risky legacy security headers."""

    name = "obsolete_headers"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        url = self.target.rstrip("/") + "/"

        try:
            resp = self.http.get(url)
        except Exception:
            return findings
        if not resp:
            return findings

        def header(name: str) -> str:
            try:
                return (resp.header(name) or "").strip()
            except Exception:
                headers = getattr(resp, "headers", {}) or {}
                try:
                    return str(headers.get(name, "") or "").strip()
                except Exception:
                    return ""

        try:
            xss = header("X-XSS-Protection")
            hpkp = header("Public-Key-Pins")
            expect_ct = header("Expect-CT")

            if xss:
                if xss.strip() == "0":
                    findings.append(Finding(
                        title="Legacy header - X-XSS-Protection is obsolete",
                        severity=Severity.INFO,
                        confidence=50,
                        target=self.target,
                        endpoint=url,
                        description=(
                            "X-XSS-Protection is obsolete and ignored by "
                            "modern browsers. The value '0' is at least safe, "
                            "but the header no longer protects anything."
                        ),
                        evidence=_clip("X-XSS-Protection: " + xss),
                        recommendation=(
                            "Remove the header and rely on a Content-Security-"
                            "Policy instead."
                        ),
                        module=self.name,
                        cwe="CWE-79",
                    ))
                else:
                    findings.append(Finding(
                        title="Risky legacy header - X-XSS-Protection enabled",
                        severity=Severity.MEDIUM,
                        confidence=65,
                        target=self.target,
                        endpoint=url,
                        description=(
                            "An enabled X-XSS-Protection filter is obsolete and "
                            "has historically introduced XSS in old browsers "
                            "through its sanitising behaviour."
                        ),
                        evidence=_clip("X-XSS-Protection: " + xss),
                        recommendation=(
                            "Remove the header (or set it to '0') and deploy a "
                            "Content-Security-Policy."
                        ),
                        module=self.name,
                        cwe="CWE-79",
                    ))

            if hpkp:
                findings.append(Finding(
                    title="Deprecated header - Public-Key-Pins (HPKP)",
                    severity=Severity.LOW,
                    confidence=60,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "HPKP is deprecated and easy to misconfigure; a wrong "
                        "pin can make the site unreachable until the pin "
                        "expires."
                    ),
                    evidence=_clip("Public-Key-Pins: " + hpkp),
                    recommendation=(
                        "Remove HPKP; use Certificate Transparency monitoring "
                        "and a CAA record instead."
                    ),
                    module=self.name,
                    cwe="CWE-295",
                ))

            if expect_ct:
                findings.append(Finding(
                    title="Deprecated header - Expect-CT",
                    severity=Severity.INFO,
                    confidence=50,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Expect-CT is obsolete: Certificate Transparency "
                        "enforcement is now the default in browsers that "
                        "support it."
                    ),
                    evidence=_clip("Expect-CT: " + expect_ct),
                    recommendation="Remove the Expect-CT header.",
                    module=self.name,
                    cwe="CWE-295",
                ))
        except Exception:
            return findings

        return findings
