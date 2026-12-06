"""Subresource Integrity (SRI) detection module.

Inspects up to 10 discovered HTML pages and flags cross-origin ``<script>``
and stylesheet resources loaded without an ``integrity`` attribute. Read-only:
only GET requests, no payloads and no state changes.
"""
from __future__ import annotations

from html.parser import HTMLParser
from typing import List, Tuple
from urllib.parse import urljoin, urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

MAX_PAGES = 10
MAX_EXAMPLES = 5


class _ResourceParser(HTMLParser):
    """Collect external scripts and stylesheets and their integrity flag."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.resources: List[Tuple[str, str, bool]] = []

    def handle_starttag(self, tag, attrs) -> None:
        values = dict(attrs)
        if tag == "script" and values.get("src"):
            self.resources.append(
                ("script", values["src"], "integrity" in values))
        elif tag == "link" and values.get("href"):
            rel = (values.get("rel") or "").lower().split()
            if "stylesheet" in rel:
                self.resources.append(
                    ("link", values["href"], "integrity" in values))


class SriModule(BaseModule):
    """Detect cross-origin resources loaded without Subresource Integrity."""

    name = "sri"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        missing: List[str] = []
        seen_pages = set()
        seen_resources = set()
        pages_checked = 0

        try:
            pages = list(getattr(self.discovery, "pages", []) or [])
        except Exception:
            pages = []
        if not pages:
            pages = [self.target + "/"]

        for page in pages[:MAX_PAGES]:
            if page in seen_pages:
                continue
            seen_pages.add(page)
            if urlparse(page).scheme not in ("http", "https"):
                continue
            try:
                resp = self.http.get(page)
            except Exception:
                continue
            if not resp or getattr(resp, "status", 0) != 200:
                continue
            if not self._is_html(resp):
                continue
            pages_checked += 1

            parser = _ResourceParser()
            try:
                parser.feed(getattr(resp, "body", "") or "")
            except Exception:
                continue

            page_host = urlparse(page).hostname
            for tag, src, has_integrity in parser.resources:
                if has_integrity:
                    continue
                absolute = urljoin(page, src)
                parsed = urlparse(absolute)
                if parsed.scheme not in ("http", "https"):
                    continue
                if parsed.hostname == page_host:
                    continue
                if absolute in seen_resources:
                    continue
                seen_resources.add(absolute)
                missing.append(f"<{tag}> {absolute}")

        if missing:
            examples = missing[:MAX_EXAMPLES]
            findings.append(Finding(
                title="Subresource Integrity Missing on Cross-Origin Resources",
                severity=Severity.LOW,
                confidence=80,
                target=self.target,
                endpoint=self.target,
                description=(
                    "Cross-origin scripts or stylesheets are loaded without an "
                    "integrity attribute. A compromised third-party host could "
                    "serve modified code to this page."
                ),
                evidence=(
                    f"{len(missing)} resource(s) without SRI "
                    f"across {pages_checked} page(s):\n" + "\n".join(examples)
                ),
                recommendation=(
                    "Add integrity and crossorigin attributes to third-party "
                    "resources, or self-host the assets."
                ),
                cwe="CWE-353",
                module=self.name,
            ))

        return findings

    @staticmethod
    def _is_html(resp) -> bool:
        ctype = (resp.header("Content-Type") if hasattr(resp, "header") else "") or ""
        return not ctype or "html" in ctype.lower()
