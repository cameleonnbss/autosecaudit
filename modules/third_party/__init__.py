"""Third-party resource inventory module.

Lists external hosts referenced by scripts, iframes and links on the
discovered pages. Informational: it maps the supply-chain surface without
fetching or executing the resources. Read-only GETs on same-scope pages.
"""
from __future__ import annotations

from html.parser import HTMLParser
from typing import List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


class _ResourceParser(HTMLParser):
    """Collect script/iframe/link URL attributes from one page."""

    def __init__(self) -> None:
        super().__init__()
        self.urls: List[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "script" and values.get("src"):
            self.urls.append(values["src"])
        elif tag == "iframe" and values.get("src"):
            self.urls.append(values["src"])
        elif tag == "link" and values.get("href"):
            self.urls.append(values["href"])


class ThirdPartyModule(BaseModule):
    """Inventory external hosts referenced by the application."""

    name = "third_party"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        try:
            timeout = self._timeout()
            pages = list(getattr(self.discovery, "pages", None) or [])
            if not pages:
                pages = [self.target]
            target_host = (urlparse(self.target).hostname or "").lower()

            hosts: List[str] = []
            seen = set()
            for page in pages[:10]:
                try:
                    resp = self.http.get(page, timeout=timeout)
                except Exception:
                    continue
                if not resp or getattr(resp, "status", 0) != 200:
                    continue
                parser = _ResourceParser()
                try:
                    parser.feed(getattr(resp, "body", "") or "")
                except Exception:
                    continue
                for url in parser.urls:
                    try:
                        host = (urlparse(url).hostname or "").lower()
                    except ValueError:
                        continue
                    if not host or host == target_host or host in seen:
                        continue
                    seen.add(host)
                    hosts.append(host)

            if hosts:
                findings.append(Finding(
                    title=(
                        f"Third-Party Resources from {len(hosts)} "
                        "External Host(s)"
                    ),
                    severity=Severity.INFO,
                    confidence=85,
                    target=self.target,
                    endpoint=self.target,
                    description=(
                        "Pages load scripts, frames or styles from external "
                        "hosts. Each host is part of the supply-chain and "
                        "privacy surface."
                    ),
                    evidence="External hosts:\n" + ", ".join(hosts[:10]),
                    recommendation=(
                        "Review every external host, pin versions where "
                        "possible, and ensure assets are covered by Subresource "
                        "Integrity when applicable."
                    ),
                    module=self.name,
                ))
        except Exception:
            return findings
        return findings

    def _timeout(self) -> int:
        if self.config is not None and hasattr(self.config, "timeout"):
            return self.config.timeout
        return 10
