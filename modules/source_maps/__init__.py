"""Detect exposed JavaScript source maps.

Read-only: inspects discovered JS files for a ``sourceMappingURL`` comment,
then checks whether the referenced ``.map`` file is publicly reachable.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urljoin

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
_MAX_JS = 10
_MAX_BODY = 20000
_MAX_LISTED = 5


class SourceMapsModule(BaseModule):
    """Report source maps that leak original JavaScript sources."""

    name = "source_maps"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        exposed: List[str] = []
        inline: List[str] = []

        for js_url in self._js_urls():
            try:
                resp = self.http.get(js_url)
                if resp is None or getattr(resp, "status", 0) != 200:
                    continue
                body = (getattr(resp, "body", "") or "")[:_MAX_BODY]
                match = _MAP_RE.search(body)
                if not match:
                    continue
                reference = match.group(1).strip().strip("'\"")
                if reference.startswith("data:"):
                    inline.append(js_url)
                    continue

                map_url = urljoin(js_url, reference)
                map_resp = self.http.get(map_url)
                if map_resp is None or getattr(map_resp, "status", 0) != 200:
                    continue
                map_body = (getattr(map_resp, "body", "") or "")[:_MAX_BODY]
                if "sources" in map_body or "mappings" in map_body:
                    exposed.append(map_url)
            except Exception:
                continue

        if exposed:
            unique = list(dict.fromkeys(exposed))[:_MAX_LISTED]
            findings.append(Finding(
                title="JavaScript source maps exposed",
                severity=Severity.LOW,
                confidence=85,
                target=self.target,
                endpoint=unique[0],
                description=(
                    "Published source maps let anyone recover original "
                    "source code, comments and internal paths."
                ),
                evidence="Exposed maps: " + ", ".join(unique),
                recommendation=(
                    "Do not publish .map files in production, or restrict "
                    "access to them."
                ),
                module=self.name,
            ))

        if inline:
            findings.append(Finding(
                title="Inline source map embedded in JavaScript",
                severity=Severity.INFO,
                confidence=75,
                target=self.target,
                endpoint=inline[0],
                description=(
                    "A JavaScript bundle embeds its source map inline, "
                    "exposing original sources."
                ),
                evidence=f"Inline sourceMappingURL data URI in {inline[0]}",
                recommendation="Strip inline source maps from production bundles.",
                module=self.name,
            ))

        return findings

    def _js_urls(self) -> List[str]:
        if not self.discovery:
            return []
        raw = getattr(self.discovery, "js_files", []) or []
        urls = [u for u in raw if isinstance(u, str) and u.startswith("http")]
        return urls[:_MAX_JS]
