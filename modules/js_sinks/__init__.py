"""Static review of discovered JavaScript for dangerous DOM sinks.

This is an informational module: finding ``eval`` or ``innerHTML`` in a file
does not prove a vulnerability.  It highlights files that deserve a manual
DOM-XSS review, and never executes or modifies anything.
"""
from __future__ import annotations

import re
from typing import List, Tuple

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_SINKS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("eval(", re.compile(r"\beval\s*\(")),
    ("innerHTML", re.compile(r"\.innerHTML\b")),
    ("document.write", re.compile(r"document\.write\s*\(")),
    ("new Function", re.compile(r"new\s+Function\s*\(")),
    ('setTimeout("', re.compile(r"setTimeout\s*\(\s*[\"']")),
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
)

MAX_FILES = 10
MAX_BODY = 20000
MAX_HITS = 5


class JsSinksModule(BaseModule):
    """List JavaScript files that contain dangerous DOM sinks."""

    name = "js_sinks"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        try:
            files = list(getattr(self.discovery, "js_files", []) or [])
        except Exception:
            return findings
        files = files[:MAX_FILES]
        if not files:
            return findings

        hits: List[str] = []
        for url in files:
            try:
                resp = self.http.get(url)
                if not resp or getattr(resp, "status", 0) != 200:
                    continue
                body = (getattr(resp, "body", "") or "")[:MAX_BODY]
            except Exception:
                continue
            for label, pattern in _SINKS:
                if pattern.search(body):
                    hits.append(f"{label} in {url}")
                    break
            if len(hits) >= MAX_HITS:
                break

        if hits:
            findings.append(Finding(
                title="JavaScript DOM sinks - manual review needed",
                severity=Severity.INFO,
                confidence=70,
                target=self.target,
                endpoint=self.target,
                description=(
                    "Discovered JavaScript files contain DOM sinks such as "
                    "eval, innerHTML or document.write. This is not proof of a "
                    "vulnerability; it indicates code paths to review for "
                    "DOM-based cross-site scripting."
                ),
                evidence="\n".join(hits),
                recommendation=(
                    "Review each file for untrusted data reaching these sinks; "
                    "prefer textContent and safe templating, and add a CSP."
                ),
                module=self.name,
            ))
        return findings
