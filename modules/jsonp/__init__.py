"""JSONP reflection detection module.

Adds a random ``callback`` parameter to discovered API endpoints and checks
whether the response wraps its body in that callback. This is reflection
detection only: no data modification, no XSS payload.
"""
from __future__ import annotations

import secrets
from typing import List
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

MAX_ENDPOINTS = 8
_CALLBACK_TYPES = ("javascript", "ecmascript", "json")


class JsonpModule(BaseModule):
    """Detect endpoints that reflect an arbitrary JSONP callback."""

    name = "jsonp"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        vulnerable: List[str] = []

        for endpoint in self._candidates()[:MAX_ENDPOINTS]:
            callback = "autosec" + secrets.token_hex(4)
            url = self._with_callback(endpoint, callback)
            try:
                resp = self.http.get(url)
            except Exception:
                continue
            if not resp or getattr(resp, "status", 0) != 200:
                continue

            ctype = (resp.header("Content-Type")
                     if hasattr(resp, "header") else "") or ""
            ctype = ctype.lower()
            if not any(kind in ctype for kind in _CALLBACK_TYPES):
                continue

            body = (getattr(resp, "body", "") or "").lstrip()
            if body.startswith(callback + "("):
                vulnerable.append(endpoint)

        if vulnerable:
            findings.append(Finding(
                title="JSONP Callback Reflection",
                severity=Severity.LOW,
                confidence=80,
                target=self.target,
                endpoint=vulnerable[0],
                description=(
                    "The endpoint wraps its response in an arbitrary callback "
                    "name. JSONP bypasses the same-origin policy and can expose "
                    "data when responses contain sensitive content."
                ),
                evidence="Reflected callback on:\n" + "\n".join(vulnerable),
                recommendation=(
                    "Prefer CORS-restricted JSON APIs; if JSONP is required, "
                    "validate callback names against an allowlist."
                ),
                module=self.name,
            ))

        return findings

    def _candidates(self) -> List[str]:
        urls: List[str] = []
        try:
            urls.extend(getattr(self.discovery, "api_endpoints", []) or [])
            if not urls:
                for page in getattr(self.discovery, "pages", []) or []:
                    if "?" in page:
                        urls.append(page)
        except Exception:
            pass
        if not urls:
            parsed = urlparse(self.target)
            if parsed.query:
                urls.append(self.target)
        unique: List[str] = []
        for url in urls:
            if url not in unique and urlparse(url).scheme in ("http", "https"):
                unique.append(url)
        return unique

    @staticmethod
    def _with_callback(url: str, callback: str) -> str:
        parsed = urlparse(url)
        query = parse_qsl(parsed.query, keep_blank_values=True)
        query.append(("callback", callback))
        return urlunparse(parsed._replace(query=urlencode(query)))
