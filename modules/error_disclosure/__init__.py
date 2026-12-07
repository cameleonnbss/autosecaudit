"""Verbose error page disclosure.

Requests one path that cannot exist and inspects the response for stack
traces, framework debug pages and database error text. A verbose error page
leaks file paths, framework versions and sometimes credentials, which gives
an attacker a map of the application.

Read-only: a single GET on a random, non-existent path.
"""
from __future__ import annotations

import os
import re
from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

# Case-insensitive signatures of debug/stack-trace pages. Kept specific to
# avoid flagging ordinary marketing pages that mention "exception".
_SIGNATURES = (
    "traceback (most recent call last)",
    "stack trace",
    "stacktrace",
    "django debug",
    "werkzeug debugger",
    "whoops",
    "laravel",
    "exception in thread",
    "at java.",
    "notice: undefined",
    "warning: mysql",
    "warning: mysqli",
    "ora-0",
    "syntax error at or near",
)

# Anything that looks like a credential or a long token is masked before it
# can end up in a report, a log or an issue tracker.
_MASK_PATTERNS = (
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"\b[A-Fa-f0-9]{24,}\b"),
)


def _mask(text: str) -> str:
    masked = text
    for pattern in _MASK_PATTERNS:
        masked = pattern.sub("[masked]", masked)
    return masked


class ErrorDisclosureModule(BaseModule):
    """Detect verbose error pages through a random non-existent path."""

    name = "error_disclosure"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        probe = (self.target.rstrip("/")
                 + "/autosec-404-" + os.urandom(4).hex())
        try:
            resp = self.http.get(probe)
        except Exception:
            return findings
        if resp is None:
            return findings

        status = int(getattr(resp, "status", 0) or 0)
        body = str(getattr(resp, "body", "") or "")

        lines = body.splitlines()
        match_line = ""
        for index, line in enumerate(lines):
            lowered = line.lower()
            if not any(signature in lowered for signature in _SIGNATURES):
                continue
            # Keep a short window: a stack trace is more convincing with the
            # frames that follow the header line.
            snippet = [
                f"line {index + 1 + offset}: {text.strip()}"
                for offset, text in enumerate(lines[index:index + 3])
            ]
            match_line = "\n".join(part for part in snippet if part)
            break

        if match_line:
            findings.append(Finding(
                title="Verbose Error Page Discloses Internals",
                severity=Severity.MEDIUM,
                confidence=70,
                target=self.target,
                endpoint=probe,
                description=(
                    "A non-existent path returned a stack trace or a framework "
                    "debug page. Error output like this exposes file paths, "
                    "framework and library versions, SQL fragments and "
                    "sometimes credentials, which helps an attacker map the "
                    "application and pick matching exploits."
                ),
                evidence=_mask(match_line)[:400],
                recommendation=(
                    "Disable debug mode in production, return a generic error "
                    "page, and log full details server-side only. Also add a "
                    "custom 404 handler so framework defaults are not exposed."
                ),
                module=self.name,
                cwe="CWE-209",
            ))
            return findings

        if status == 200:
            findings.append(Finding(
                title="Soft 404 - Unknown Paths Return 200",
                severity=Severity.LOW,
                confidence=55,
                target=self.target,
                endpoint=probe,
                description=(
                    "A random non-existent path returned HTTP 200 instead of "
                    "404. Soft-404 behaviour makes error pages, caching and "
                    "access-control tests unreliable and can expose a default "
                    "page to crawlers."
                ),
                evidence=f"HTTP {status} for a random path that should not exist",
                recommendation=(
                    "Return 404 (or 410) for unknown paths and keep the same "
                    "status code in the error handler."
                ),
                module=self.name,
                cwe="CWE-209",
            ))
        return findings
