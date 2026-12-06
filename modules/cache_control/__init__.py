"""Cache-Control checks on HTML responses.

Flags HTML pages that do not ask shared caches to store nothing
(``Cache-Control: no-store``/``private``).  This is informational and
read-only: it never attempts cache poisoning or cache deception.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_STATIC_SUFFIXES = (
    ".css", ".js", ".map", ".json", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz",
)


class CacheControlModule(BaseModule):
    """Detect HTML pages that are cacheable by shared caches."""

    name = "cache_control"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def _pages(self) -> List[str]:
        pages: List[str] = []
        root = self.target.rstrip("/") + "/"
        pages.append(root)
        if self.discovery is not None:
            for page in list(getattr(self.discovery, "pages", []) or [])[:10]:
                if isinstance(page, str):
                    pages.append(page)
        unique: List[str] = []
        seen = set()
        for page in pages:
            if page in seen:
                continue
            seen.add(page)
            unique.append(page)
        return unique[:10]

    @staticmethod
    def _is_html(resp) -> bool:
        try:
            ctype = (resp.header("Content-Type") or "").lower()
        except Exception:
            headers = getattr(resp, "headers", {}) or {}
            ctype = str(headers.get("Content-Type", "") or "").lower()
        if ctype:
            return "text/html" in ctype or "application/xhtml" in ctype
        body = (getattr(resp, "body", "") or "")[:200].lstrip().lower()
        return body.startswith(("<!doctype", "<html"))

    @staticmethod
    def _cacheable(resp) -> bool:
        def header(name: str) -> str:
            try:
                return resp.header(name) or ""
            except Exception:
                headers = getattr(resp, "headers", {}) or {}
                return str(headers.get(name, "") or "")

        cache_control = header("Cache-Control").lower()
        pragma = header("Pragma").lower()
        if "no-store" in cache_control or "private" in cache_control:
            return False
        if "no-cache" in pragma:
            return False
        return True

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        cacheable: List[str] = []

        for url in self._pages():
            path = urlparse(url).path.lower()
            if path.endswith(_STATIC_SUFFIXES):
                continue
            try:
                resp = self.http.get(url)
            except Exception:
                continue
            if not resp:
                continue
            try:
                if getattr(resp, "status", 0) != 200:
                    continue
                if not self._is_html(resp):
                    continue
                if self._cacheable(resp):
                    cacheable.append(url)
            except Exception:
                continue

        if cacheable:
            shown = cacheable[:5]
            try:
                findings.append(Finding(
                    title="HTML responses are cacheable by shared caches",
                    severity=Severity.LOW,
                    confidence=70,
                    target=self.target,
                    endpoint=cacheable[0],
                    description=(
                        "One or more HTML pages do not send Cache-Control: "
                        "no-store/private. Shared caches and proxies may store "
                        "and replay personalised content."
                    ),
                    evidence="Cacheable HTML: " + ", ".join(shown),
                    recommendation=(
                        "Send 'Cache-Control: no-store' (and 'Pragma: "
                        "no-cache' for legacy proxies) on authenticated or "
                        "personalised pages."
                    ),
                    module=self.name,
                    cwe="CWE-525",
                ))
            except Exception:
                return findings

        return findings
