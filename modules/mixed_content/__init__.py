"""Mixed content detection module.

Flags resources loaded over plaintext HTTP by HTTPS pages. Read-only: only
GET requests, no payloads and no state changes.
"""
from __future__ import annotations

from html.parser import HTMLParser
from typing import List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

MAX_PAGES = 10
MAX_EXAMPLES = 5
_RESOURCE_TAGS = {
    "script": "src",
    "img": "src",
    "link": "href",
    "iframe": "src",
}


class _MixedContentParser(HTMLParser):
    """Collect resource URLs from tags that can create mixed content."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: List[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        attr = _RESOURCE_TAGS.get(tag)
        if not attr:
            return
        values = dict(attrs)
        url = values.get(attr)
        if url:
            self.urls.append(url)


class MixedContentModule(BaseModule):
    """Detect HTTP resources embedded by HTTPS pages."""

    name = "mixed_content"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        if urlparse(self.target).scheme != "https":
            return findings

        insecure: List[str] = []
        seen = set()
        seen_pages = set()
        pages_checked = 0

        try:
            pages = list(getattr(self.discovery, "pages", []) or [])
        except Exception:
            pages = []
        if not pages:
            pages = [self.target + "/"]

        for page in pages[:MAX_PAGES]:
            if page in seen_pages or urlparse(page).scheme != "https":
                continue
            seen_pages.add(page)
            try:
                resp = self.http.get(page)
            except Exception:
                continue
            if not resp or getattr(resp, "status", 0) != 200:
                continue
            if not self._is_html(resp):
                continue
            pages_checked += 1

            parser = _MixedContentParser()
            try:
                parser.feed(getattr(resp, "body", "") or "")
            except Exception:
                continue

            for url in parser.urls:
                if not url.lower().startswith("http://"):
                    continue
                if not urlparse(url).hostname:
                    continue
                if self._is_local(url) or url in seen:
                    continue
                seen.add(url)
                insecure.append(url)

        if insecure:
            findings.append(Finding(
                title="Mixed Content - Insecure HTTP Resources on HTTPS Page",
                severity=Severity.MEDIUM,
                confidence=85,
                target=self.target,
                endpoint=self.target,
                description=(
                    "The HTTPS page loads resources over plaintext HTTP. These "
                    "requests can be intercepted or modified by a network attacker."
                ),
                evidence=(
                    f"{len(insecure)} insecure resource(s) across "
                    f"{pages_checked} page(s):\n"
                    + "\n".join(insecure[:MAX_EXAMPLES])
                ),
                recommendation=(
                    "Serve every resource over HTTPS and add a "
                    "Content-Security-Policy upgrade-insecure-requests directive."
                ),
                cwe="CWE-319",
                module=self.name,
            ))

        return findings

    @staticmethod
    def _is_local(url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        return host in ("localhost", "127.0.0.1", "::1", "[::1]")

    @staticmethod
    def _is_html(resp) -> bool:
        ctype = (resp.header("Content-Type") if hasattr(resp, "header") else "") or ""
        return not ctype or "html" in ctype.lower()
