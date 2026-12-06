"""Legacy cross-domain policy detection module.

Checks the Flash (``crossdomain.xml``) and Silverlight
(``clientaccesspolicy.xml``) policy files that can grant any origin access
to the site. Read-only: only GET requests are sent.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_ALLOW_ANY_FLASH = re.compile(
    r'<allow-access-from\s+domain\s*=\s*["\']\*["\']', re.IGNORECASE)
_ALLOW_ANY_SILVERLIGHT = re.compile(
    r'<domain\s+uri\s*=\s*["\']\*["\']', re.IGNORECASE)


class CrossdomainPolicyModule(BaseModule):
    """Detect permissive legacy cross-domain policy files."""

    name = "crossdomain_policy"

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

            findings.extend(self._check_policy(
                base + "/crossdomain.xml", _ALLOW_ANY_FLASH,
                "Flash cross-domain policy", timeout))
            findings.extend(self._check_policy(
                base + "/clientaccesspolicy.xml", _ALLOW_ANY_SILVERLIGHT,
                "Silverlight client access policy", timeout))
        except Exception:
            return findings
        return findings

    def _timeout(self) -> int:
        if self.config is not None and hasattr(self.config, "timeout"):
            return self.config.timeout
        return 10

    def _check_policy(self, url: str, wildcard_re, label: str,
                      timeout: int) -> List[Finding]:
        try:
            resp = self.http.get(url, timeout=timeout)
        except Exception:
            return []
        if not resp:
            return []
        if getattr(resp, "status", 0) != 200:
            return []
        body = getattr(resp, "body", "") or ""
        if not body.strip():
            return []

        if wildcard_re.search(body):
            return [Finding(
                title=f"Permissive {label}",
                severity=Severity.MEDIUM,
                confidence=85,
                target=self.target,
                endpoint=url,
                description=(
                    f"{label} allows access from any domain (wildcard). "
                    "Any site can load resources or read cross-domain data "
                    "through the legacy plugin policy."
                ),
                evidence=f'Wildcard entry found in {url}: domain="*"',
                recommendation=(
                    "Remove the file if legacy plugins are not used, or "
                    "replace the wildcard with an explicit allow-list of "
                    "trusted domains."
                ),
                module=self.name,
                cwe="CWE-942",
            )]

        return [Finding(
            title=f"Legacy {label} Present",
            severity=Severity.INFO,
            confidence=80,
            target=self.target,
            endpoint=url,
            description=(
                f"{label} is published but does not allow a wildcard "
                "origin. It still expands the legacy attack surface."
            ),
            evidence=f"{label} present at {url}",
            recommendation=(
                "Remove the file if Flash/Silverlight are no longer used."
            ),
            module=self.name,
        )]
