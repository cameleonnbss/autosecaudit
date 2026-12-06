"""Content-Security-Policy quality analysis.

Only analyses a CSP that is actually present: the headers module already
reports a missing policy.  Flags unsafe keywords, wildcard sources and
missing hardening directives.  Read-only: a single GET on the target root.
"""
from __future__ import annotations

from typing import Dict, List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


class CspQualityModule(BaseModule):
    """Assess the strength of an existing Content-Security-Policy."""

    name = "csp_quality"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    @staticmethod
    def parse_directives(policy: str) -> Dict[str, List[str]]:
        """Return ``{directive: [sources]}`` for a CSP string."""
        directives: Dict[str, List[str]] = {}
        for part in (policy or "").split(";"):
            tokens = part.strip().split()
            if tokens:
                directives[tokens[0].lower()] = tokens[1:]
        return directives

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
                return resp.header(name) or ""
            except Exception:
                headers = getattr(resp, "headers", {}) or {}
                return str(headers.get(name, "") or "")

        policy = header("Content-Security-Policy")
        if not policy:
            policy = header("Content-Security-Policy-Report-Only")
        if not policy:
            return findings

        directives = self.parse_directives(policy)
        script = directives.get("script-src", directives.get("default-src", []))
        script_lower = [source.lower() for source in script]

        try:
            if "'unsafe-inline'" in script_lower:
                findings.append(Finding(
                    title="CSP allows inline scripts ('unsafe-inline')",
                    severity=Severity.LOW,
                    confidence=85,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "The script policy allows inline JavaScript, which "
                        "removes most of the protection CSP provides against "
                        "reflected and stored XSS."
                    ),
                    evidence="script-src/default-src: 'unsafe-inline'",
                    recommendation=(
                        "Remove 'unsafe-inline' and use nonces or hashes for "
                        "the inline scripts that are required."
                    ),
                    module=self.name,
                    cwe="CWE-79",
                ))

            if "'unsafe-eval'" in script_lower:
                findings.append(Finding(
                    title="CSP allows eval ('unsafe-eval')",
                    severity=Severity.LOW,
                    confidence=85,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "The script policy allows eval() and similar dynamic "
                        "code execution, which can turn DOM sinks into XSS."
                    ),
                    evidence="script-src/default-src: 'unsafe-eval'",
                    recommendation="Remove 'unsafe-eval' from the script policy.",
                    module=self.name,
                    cwe="CWE-79",
                ))

            wildcard = any(
                source == "*" or source == "http:" or source == "https:"
                for source in script_lower
            )
            if wildcard:
                findings.append(Finding(
                    title="CSP uses a wildcard script source",
                    severity=Severity.LOW,
                    confidence=80,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "A wildcard scheme or host in the script policy lets "
                        "content be loaded from origins outside the site's "
                        "control."
                    ),
                    evidence="script-src/default-src contains a wildcard source",
                    recommendation=(
                        "List only the exact script origins that are needed."
                    ),
                    module=self.name,
                    cwe="CWE-79",
                ))

            missing = [
                name for name in ("object-src", "base-uri", "frame-ancestors")
                if name not in directives
            ]
            if missing:
                findings.append(Finding(
                    title="CSP is missing hardening directives",
                    severity=Severity.INFO,
                    confidence=75,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Some directives that restrict plugin content, base "
                        "URL hijacking and framing are not set."
                    ),
                    evidence="Missing directives: " + ", ".join(missing),
                    recommendation=(
                        "Add 'object-src 'none'', 'base-uri 'self'' and "
                        "'frame-ancestors 'none'' (or the required origins)."
                    ),
                    module=self.name,
                    cwe="CWE-693",
                ))
        except Exception:
            return findings

        return findings
