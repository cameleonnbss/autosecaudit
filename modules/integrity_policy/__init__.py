"""Subresource integrity enforcement review.

Checks whether the application enforces integrity for its own scripts and
styles using the ``Integrity-Policy`` header (or the legacy
``require-sri-for`` CSP directive). Missing enforcement is informational:
SRI is still advisable but not universally deployed.

Read-only: a single GET on the target root.
"""
from __future__ import annotations

from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


class IntegrityPolicyModule(BaseModule):
    """Check Integrity-Policy / require-sri-for coverage."""

    name = "integrity_policy"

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
                return str(headers.get(name, "") or "").strip()

        try:
            integrity = header("Integrity-Policy")
            csp = header("Content-Security-Policy").lower()
            require_sri = "require-sri-for" in csp

            if not integrity and not require_sri:
                findings.append(Finding(
                    title="Subresource integrity - no enforcement policy",
                    severity=Severity.INFO,
                    confidence=50,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Neither Integrity-Policy nor CSP require-sri-for is "
                        "set, so the browser will not refuse same-origin "
                        "scripts or styles whose bytes changed without an "
                        "integrity attribute."
                    ),
                    evidence=("Integrity-Policy: missing; "
                              "require-sri-for: missing"),
                    recommendation=(
                        "Once every same-origin script/style carries an "
                        "integrity attribute, send "
                        "'Integrity-Policy: blocked-destinations=(script style)'."
                    ),
                    module=self.name,
                    cwe="CWE-353",
                ))
        except Exception:
            return findings

        return findings
