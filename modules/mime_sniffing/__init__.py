"""MIME sniffing and ``X-Content-Type-Options`` checks.

Browsers may ignore a declared ``Content-Type`` and sniff the body instead.
This module reports the missing / weak ``nosniff`` opt-out, and the case where
the root is served with a non-HTML type although the body is HTML (the classic
rendering-mismatch setup behind some content-injection bugs).

Read-only: exactly one GET on the target root, no payload, no probing.
"""
from __future__ import annotations

from typing import List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


_MAX_EVIDENCE = 200


def _clip(value: str) -> str:
    value = str(value or "").replace("\n", " ").replace("\r", " ")
    if len(value) <= _MAX_EVIDENCE:
        return value
    return value[:_MAX_EVIDENCE - 3] + "..."


def _looks_like_html(body: str) -> bool:
    head = (body or "").lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


class MimeSniffingModule(BaseModule):
    """Check ``X-Content-Type-Options`` and root ``Content-Type`` handling."""

    name = "mime_sniffing"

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
                try:
                    return str(headers.get(name, "") or "").strip()
                except Exception:
                    return ""

        try:
            options = header("X-Content-Type-Options")
            content_type = header("Content-Type")
            body = getattr(resp, "body", "") or ""

            tokens = [part.strip().lower() for part in options.split(",") if part.strip()]
            if not options:
                findings.append(Finding(
                    title="MIME sniffing - X-Content-Type-Options missing",
                    severity=Severity.LOW,
                    confidence=70,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "The response does not opt out of MIME sniffing. A "
                        "browser may render a resource as HTML or script even "
                        "when the server declares another type, which turns "
                        "some upload or download paths into content injection."
                    ),
                    evidence="X-Content-Type-Options: missing",
                    recommendation=(
                        "Send 'X-Content-Type-Options: nosniff' on every "
                        "response, and declare an accurate Content-Type."
                    ),
                    module=self.name,
                    cwe="CWE-693",
                ))
            elif "nosniff" not in tokens:
                findings.append(Finding(
                    title="MIME sniffing - weak X-Content-Type-Options value",
                    severity=Severity.LOW,
                    confidence=60,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "X-Content-Type-Options is present but does not carry "
                        "the 'nosniff' token, so MIME sniffing is still "
                        "permitted by the browser."
                    ),
                    evidence=_clip("X-Content-Type-Options: " + options),
                    recommendation=(
                        "Use the exact value 'X-Content-Type-Options: nosniff'."
                    ),
                    module=self.name,
                    cwe="CWE-693",
                ))

            declared = content_type.split(";", 1)[0].strip().lower()
            if declared and not declared.startswith("text/html") \
                    and _looks_like_html(body):
                findings.append(Finding(
                    title="Content-Type mismatch - HTML body served as non-HTML",
                    severity=Severity.MEDIUM,
                    confidence=65,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "The root is declared as '{}' while the body is an "
                        "HTML document. Depending on the browser and the "
                        "context, the page may be rendered, downloaded or "
                        "re-interpreted in an unexpected way.".format(
                            _clip(declared))
                    ),
                    evidence=_clip(
                        "Content-Type: " + content_type
                        + " | body starts: " + body.lstrip()[:60]),
                    recommendation=(
                        "Serve HTML documents as 'text/html; charset=utf-8' "
                        "and keep 'X-Content-Type-Options: nosniff'."
                    ),
                    module=self.name,
                    cwe="CWE-436",
                ))
        except Exception:
            return findings

        return findings
