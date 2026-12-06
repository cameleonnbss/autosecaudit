"""robots.txt disclosure module.

Collects paths that ``robots.txt`` asks crawlers not to visit. Such paths
often reveal administrative or internal areas. Read-only: GET only.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_SENSITIVE_KEYWORDS = (
    "admin", "backup", ".env", "config", "internal", "staging",
    "api", "dashboard", "private", "token", "secret",
)


class RobotsDisclosureModule(BaseModule):
    """Report sensitive paths disclosed through robots.txt."""

    name = "robots_disclosure"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        try:
            parsed = urlparse(self.target)
            base = (f"{parsed.scheme}://{parsed.netloc}"
                    if parsed.netloc else self.target.rstrip("/"))
            timeout = self._timeout()

            # Existence check only; the sitemap itself is handled by discovery.
            try:
                self.http.get(base + "/sitemap.xml", timeout=timeout)
            except Exception:
                pass

            try:
                resp = self.http.get(base + "/robots.txt", timeout=timeout)
            except Exception:
                return findings
            if not resp or getattr(resp, "status", 0) != 200:
                return findings

            body = getattr(resp, "body", "") or ""
            disclosed: List[str] = []
            sitemaps: List[str] = []
            for raw_line in body.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                lower = line.lower()
                if lower.startswith(("disallow:", "allow:")):
                    path = line.split(":", 1)[1].strip()
                    if path and any(k in path.lower()
                                    for k in _SENSITIVE_KEYWORDS):
                        disclosed.append(path)
                elif lower.startswith("sitemap:"):
                    value = line.split(":", 1)[1].strip()
                    if value:
                        sitemaps.append(value)

            if disclosed:
                unique = list(dict.fromkeys(disclosed))[:8]
                findings.append(Finding(
                    title="robots.txt Discloses Sensitive Paths",
                    severity=Severity.LOW,
                    confidence=80,
                    target=self.target,
                    endpoint=base + "/robots.txt",
                    description=(
                        "robots.txt lists paths with administrative or "
                        "internal names. Crawlers are asked to skip them, "
                        "but the paths remain public information."
                    ),
                    evidence="Disclosed paths:\n" + "\n".join(unique),
                    recommendation=(
                        "Do not rely on robots.txt for confidentiality. "
                        "Enforce authentication on sensitive paths and avoid "
                        "descriptive names in the file."
                    ),
                    module=self.name,
                    cwe="CWE-200",
                ))

            host = (parsed.hostname or "").lower()
            external = [u for u in sitemaps if self._is_external(u, host)][:3]
            if external:
                findings.append(Finding(
                    title="robots.txt References External Sitemap",
                    severity=Severity.INFO,
                    confidence=70,
                    target=self.target,
                    endpoint=base + "/robots.txt",
                    description=(
                        "robots.txt points crawlers to a sitemap hosted on "
                        "another domain, which expands the trust boundary."
                    ),
                    evidence="External sitemap URLs:\n" + "\n".join(external),
                    recommendation=(
                        "Serve the sitemap from the same origin unless an "
                        "external host is intentional and trusted."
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

    @staticmethod
    def _is_external(url: str, target_host: str) -> bool:
        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            return False
        return bool(host and target_host and host != target_host)
