"""Cross-origin isolation header checks.

Reports missing or weak ``Cross-Origin-Opener-Policy`` (COOP),
``Cross-Origin-Embedder-Policy`` (COEP) and ``Cross-Origin-Resource-Policy``
(CORP) headers.  Read-only: a single GET on the target root.
"""
from __future__ import annotations

from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


class CoopCoepModule(BaseModule):
    """Check the browser cross-origin isolation headers."""

    name = "coop_coep"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        url = self.target.rstrip("/") + "/"

        try:
            resp = self.http.get(url)
        except Exception:
            return findings
        if not resp:
            return findings

        def header(name: str) -> str:
            try:
                return (resp.header(name) or "").strip()
            except Exception:
                headers = getattr(resp, "headers", {}) or {}
                return str(headers.get(name, "") or "").strip()

        coop = header("Cross-Origin-Opener-Policy")
        coep = header("Cross-Origin-Embedder-Policy")
        corp = header("Cross-Origin-Resource-Policy")

        try:
            if not coop or coop.lower() in ("unsafe-none", "unsafe none"):
                findings.append(Finding(
                    title="Cross-origin isolation - weak COOP",
                    severity=Severity.LOW,
                    confidence=80,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Cross-Origin-Opener-Policy is missing or set to "
                        "unsafe-none, so other origins can keep a window "
                        "reference to this page (cross-window scripting)."
                    ),
                    evidence="Cross-Origin-Opener-Policy: " + (coop or "missing"),
                    recommendation=(
                        "Set 'Cross-Origin-Opener-Policy: same-origin' on "
                        "application responses."
                    ),
                    module=self.name,
                    cwe="CWE-346",
                ))

            if not coep:
                findings.append(Finding(
                    title="Cross-origin isolation - missing COEP",
                    severity=Severity.LOW,
                    confidence=75,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Cross-Origin-Embedder-Policy is missing: the page is "
                        "not cross-origin isolated and cannot use powerful "
                        "APIs such as SharedArrayBuffer."
                    ),
                    evidence="Cross-Origin-Embedder-Policy: missing",
                    recommendation=(
                        "Set 'Cross-Origin-Embedder-Policy: require-corp' "
                        "once all subresources opt in with CORP/CORS."
                    ),
                    module=self.name,
                    cwe="CWE-346",
                ))

            if not corp:
                findings.append(Finding(
                    title="Cross-Origin-Resource-Policy - not set",
                    severity=Severity.INFO,
                    confidence=70,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "Cross-Origin-Resource-Policy is missing. The default "
                        "browser policy applies; setting it explicitly limits "
                        "which origins may embed these resources."
                    ),
                    evidence="Cross-Origin-Resource-Policy: missing",
                    recommendation=(
                        "Set 'Cross-Origin-Resource-Policy: same-origin' (or "
                        "'same-site') on responses that should not be embedded."
                    ),
                    module=self.name,
                    cwe="CWE-346",
                ))
        except Exception:
            return findings

        return findings
