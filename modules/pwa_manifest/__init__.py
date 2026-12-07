"""Progressive Web App manifest review.

Reads ``/manifest.json`` (falling back to ``/site.webmanifest``) and reports
manifest fields that widen the application's origin boundary or downgrade
transport:

* ``scope`` / ``start_url`` pointing at another origin (or ``*``)
* an absolute ``http://`` ``start_url`` on an ``https`` target
* a missing ``start_url``

Read-only: at most two GET requests, no payloads.
"""
from __future__ import annotations

import json
from typing import List, Optional
from urllib.parse import urljoin, urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


def _origin(url: str) -> str:
    parsed = urlparse(url or "")
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}".lower()


class PwaManifestModule(BaseModule):
    """Check the PWA manifest scope and transport hints."""

    name = "pwa_manifest"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def _fetch(self):
        base = self.target.rstrip("/")
        for path in ("/manifest.json", "/site.webmanifest"):
            try:
                resp = self.http.get(base + path)
            except Exception:
                resp = None
            if resp is None:
                continue
            if getattr(resp, "status", 0) == 200:
                return resp, base + path
            if getattr(resp, "status", 0) not in (404, 410):
                return None, base + path
        return None, base + "/manifest.json"

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        resp, manifest_url = self._fetch()
        if resp is None:
            return findings

        try:
            data = json.loads(getattr(resp, "body", "") or "")
        except (TypeError, ValueError):
            return findings
        if not isinstance(data, dict):
            return findings

        base = self.target.rstrip("/") + "/"
        origin = _origin(base)

        def escapes(value: str) -> bool:
            value = (value or "").strip()
            if not value:
                return False
            if value == "*":
                return True
            absolute = urljoin(base, value)
            other = _origin(absolute)
            return bool(other and origin and other != origin)

        scope = str(data.get("scope", "") or "")
        start_url = str(data.get("start_url", "") or "")

        try:
            if escapes(scope) or escapes(start_url):
                findings.append(Finding(
                    title="PWA manifest - scope escapes the origin",
                    severity=Severity.MEDIUM,
                    confidence=80,
                    target=self.target,
                    endpoint=manifest_url,
                    description=(
                        "The manifest scope or start_url resolves outside the "
                        "manifest origin (or is '*'), so the installed app can "
                        "control navigation beyond the intended site."
                    ),
                    evidence=(
                        f"scope={scope or 'missing'} start_url="
                        f"{start_url or 'missing'}"[:200]
                    ),
                    recommendation=(
                        "Constrain 'scope' and 'start_url' to same-origin "
                        "paths (for example scope: \"/app/\"); never use '*'."
                    ),
                    module=self.name,
                    cwe="CWE-16",
                ))

            if not start_url:
                findings.append(Finding(
                    title="PWA manifest - missing start_url",
                    severity=Severity.INFO,
                    confidence=70,
                    target=self.target,
                    endpoint=manifest_url,
                    description=(
                        "The manifest has no start_url, so the browser picks "
                        "the launch URL. An explicit same-origin start_url "
                        "keeps installs predictable."
                    ),
                    evidence="start_url: missing",
                    recommendation="Set 'start_url' to a same-origin path.",
                    module=self.name,
                    cwe="CWE-16",
                ))

            parsed_start = urlparse(urljoin(base, start_url)) if start_url else None
            if (parsed_start is not None and parsed_start.scheme == "http"
                    and _origin(base).startswith("https://")):
                findings.append(Finding(
                    title="PWA manifest - start_url downgrades to HTTP",
                    severity=Severity.LOW,
                    confidence=75,
                    target=self.target,
                    endpoint=manifest_url,
                    description=(
                        "start_url is an absolute http:// URL while the target "
                        "is served over https, which sends installs through an "
                        "unencrypted hop."
                    ),
                    evidence=f"start_url={start_url}"[:200],
                    recommendation="Use an https:// or same-origin relative start_url.",
                    module=self.name,
                    cwe="CWE-319",
                ))
        except Exception:
            return findings

        return findings
