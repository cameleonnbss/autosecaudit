"""Logout endpoint hardening: Clear-Site-Data.

After logout, browsers only discard what the application explicitly tells
them to. Without ``Clear-Site-Data``, cached pages, cookies and local storage
can survive the session, so a shared terminal or a back-button navigation can
still show authenticated content.

Read-only: one GET on a logout-like page discovered earlier.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urljoin

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_LOGOUT_HINTS = ("logout", "signout", "sign-out", "logoff", "log-out")


class ClearSiteDataModule(BaseModule):
    """Check that logout pages send Clear-Site-Data."""

    name = "clear_site_data"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        candidate = self._logout_candidate()
        if not candidate:
            # Nothing to check without discovery: no request is sent.
            return findings

        try:
            resp = self.http.get(candidate)
        except Exception:
            return findings
        if resp is None:
            return findings

        # Redirects to a login page are common and still meaningful: the
        # header belongs on the logout response itself.
        header = self._header(resp, "Clear-Site-Data")
        if header:
            return findings

        findings.append(Finding(
            title="Logout Missing Clear-Site-Data",
            severity=Severity.LOW,
            confidence=50,
            target=self.target,
            endpoint=candidate,
            description=(
                "The logout page does not send a Clear-Site-Data header, so "
                "cached pages, cookies and local storage may survive the "
                "session. On a shared device or after a back-button "
                "navigation, authenticated content can still be shown."
            ),
            evidence="Clear-Site-Data: missing",
            recommendation=(
                'Send `Clear-Site-Data: "cache", "cookies", "storage"` on the '
                "logout response, expire the session server-side, and make "
                "logout require POST with CSRF protection."
            ),
            module=self.name,
            cwe="CWE-613",
        ))
        return findings

    def _logout_candidate(self) -> str:
        """First logout-like page from discovery, joined to the target."""
        discovery = self.discovery
        if discovery is None:
            return ""
        pages = list(getattr(discovery, "pages", []) or [])
        endpoints = list(getattr(discovery, "api_endpoints", []) or [])
        for url in pages + endpoints:
            try:
                path = str(url).lower()
            except Exception:
                continue
            if any(hint in path for hint in _LOGOUT_HINTS):
                return urljoin(self.target.rstrip("/") + "/", str(url))
        return ""

    @staticmethod
    def _header(resp, name: str) -> str:
        try:
            return (resp.header(name) or "").strip()
        except Exception:
            headers = getattr(resp, "headers", {}) or {}
            for key, value in headers.items():
                if str(key).lower() == name.lower():
                    return str(value).strip()
        return ""
