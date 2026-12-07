"""Referrer-Policy header check.

Reports a missing ``Referrer-Policy`` and values that leak full URLs
(including query strings and fragments) to third-party origins.
Read-only: a single GET on the target root, no payload.
"""
from __future__ import annotations

from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_MAX_EVIDENCE = 200


def _first_policy(value: str) -> str:
    """First policy of a comma-separated header (browsers use the first)."""
    for part in (value or "").split(","):
        token = part.strip().lower()
        if token:
            return token
    return ""


class ReferrerPolicyModule(BaseModule):
    """Check the Referrer-Policy header on the target root."""

    name = "referrer_policy"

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
                return str(headers.get(name, "") or "").strip()

        try:
            raw = header("Referrer-Policy")
            policy = _first_policy(raw)

            if not raw:
                findings.append(Finding(
                    title="Referrer-Policy header missing",
                    severity=Severity.LOW,
                    confidence=65,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "No Referrer-Policy header is returned. The browser "
                        "default is applied, which can send the full URL "
                        "(path and query string) to third-party destinations "
                        "on navigation and subresource requests."
                    ),
                    evidence="Referrer-Policy: missing",
                    recommendation=(
                        "Send 'Referrer-Policy: strict-origin-when-cross-origin' "
                        "(the modern default) or 'no-referrer' on sensitive "
                        "pages."
                    ),
                    module=self.name,
                    cwe="CWE-200",
                ))
            elif policy == "unsafe-url":
                findings.append(Finding(
                    title="Referrer-Policy leaks full URLs to other origins",
                    severity=Severity.MEDIUM,
                    confidence=80,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Referrer-Policy is set to 'unsafe-url', so the full "
                        "URL - including path, query string and any token or "
                        "identifier in it - is sent as the Referer to "
                        "cross-origin destinations."
                    ),
                    evidence=("Referrer-Policy: "
                              + raw[:_MAX_EVIDENCE]),
                    recommendation=(
                        "Use 'strict-origin-when-cross-origin' (or "
                        "'no-referrer') instead of 'unsafe-url'."
                    ),
                    module=self.name,
                    cwe="CWE-200",
                ))
            elif policy == "no-referrer-when-downgrade":
                findings.append(Finding(
                    title="Referrer-Policy sends referrers on cross-origin requests",
                    severity=Severity.LOW,
                    confidence=70,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Referrer-Policy 'no-referrer-when-downgrade' still "
                        "sends the full URL to other HTTPS origins; only "
                        "downgrades to plain HTTP are stripped."
                    ),
                    evidence=("Referrer-Policy: "
                              + raw[:_MAX_EVIDENCE]),
                    recommendation=(
                        "Prefer 'strict-origin-when-cross-origin' so only the "
                        "origin is shared with other sites."
                    ),
                    module=self.name,
                    cwe="CWE-200",
                ))
        except Exception:
            return findings

        return findings
