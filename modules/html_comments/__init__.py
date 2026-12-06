"""Inspect HTML comments for development hints and leaked secrets.

Comments are read-only content already served to every visitor.  Secret-like
values are masked in the evidence so the report never repeats a credential.
"""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_TODO_RE = re.compile(r"\b(TODO|FIXME|HACK)\b", re.IGNORECASE)
_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|secret|api[_-]?key|token)\b\s*[:=]\s*([^\s<]{1,80})",
    re.IGNORECASE,
)
_INTERNAL_RE = re.compile(
    r"\b((?:staging|internal|dev)\.[a-z0-9][a-z0-9.-]{2,})", re.IGNORECASE
)

MAX_PAGES = 10
MAX_BODY = 50000
MAX_HITS = 5


def _mask_secrets(text: str) -> str:
    """Replace secret values with ``***`` while keeping the key name."""
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}=***", text)


class HtmlCommentsModule(BaseModule):
    """Detect TODO markers, secret-like pairs and internal hosts in comments."""

    name = "html_comments"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def _pages(self) -> List[str]:
        try:
            pages = list(getattr(self.discovery, "pages", []) or [])
        except Exception:
            pages = []
        if not pages:
            pages = [self.target]
        unique: List[str] = []
        for page in pages:
            if page and page not in unique:
                unique.append(page)
        return unique[:MAX_PAGES]

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        hits: List[str] = []
        for page in self._pages():
            try:
                resp = self.http.get(page)
                if not resp or getattr(resp, "status", 0) != 200:
                    continue
                body = (getattr(resp, "body", "") or "")[:MAX_BODY]
            except Exception:
                continue
            for match in _COMMENT_RE.finditer(body):
                comment = match.group(1)
                todo = _TODO_RE.search(comment)
                secret = _SECRET_RE.search(comment)
                internal = _INTERNAL_RE.search(comment)
                if todo:
                    snippet = _mask_secrets(comment.strip())[:80]
                    hits.append(f"{page}: development marker '{todo.group(1)}' "
                                f"({snippet})")
                elif secret:
                    hits.append(f"{page}: '{secret.group(1)}=***' in comment")
                elif internal:
                    hits.append(f"{page}: internal host "
                                f"'{internal.group(1)}' in comment")
                if len(hits) >= MAX_HITS:
                    break
            if len(hits) >= MAX_HITS:
                break

        if hits:
            findings.append(Finding(
                title="Sensitive information in HTML comments",
                severity=Severity.LOW,
                confidence=75,
                target=self.target,
                endpoint=self.target,
                description=(
                    "HTML comments disclose development markers, secret-like "
                    "pairs or internal hostnames. Values are masked in this "
                    "report; rotate anything that was a real credential."
                ),
                evidence="\n".join(hits),
                recommendation=(
                    "Strip comments from production builds and never place "
                    "credentials or internal hostnames in client-side markup."
                ),
                module=self.name,
            ))
        return findings
