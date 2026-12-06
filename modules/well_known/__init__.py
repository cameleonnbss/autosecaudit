"""Inventory of publicly reachable ``/.well-known`` files.

Read-only: reports files that answer HTTP 200 so the operator can confirm
they are intentionally public. 401/403 responses are ignored.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_FILES = (
    ("/.well-known/openid-configuration", "OpenID Connect configuration"),
    ("/.well-known/assetlinks.json", "Android asset links"),
    ("/.well-known/apple-app-site-association", "Apple app site association"),
    ("/.well-known/change-password", "password change endpoint"),
)
_MAX_EVIDENCE = 120


class WellKnownModule(BaseModule):
    """List reachable well-known metadata files."""

    name = "well_known"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        origin = self._origin()

        for path, label in _FILES:
            try:
                resp = self.http.get(origin + path)
            except Exception:
                continue
            if resp is None or getattr(resp, "status", 0) != 200:
                continue

            body = (getattr(resp, "body", "") or "").replace("\n", " ")
            findings.append(Finding(
                title=f"Public well-known file: {label}",
                severity=Severity.INFO,
                confidence=75,
                target=self.target,
                endpoint=origin + path,
                description=(
                    f"{label} is publicly reachable and may disclose "
                    "configuration or trust metadata."
                ),
                evidence=(
                    f"HTTP 200; first {_MAX_EVIDENCE} bytes: "
                    f"{body[:_MAX_EVIDENCE]}"
                ),
                recommendation=(
                    "Confirm this file is meant to be public and does not "
                    "expose sensitive metadata."
                ),
                module=self.name,
            ))

        return findings

    def _origin(self) -> str:
        parsed = urlparse(self.target)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
        return self.target.rstrip("/")
