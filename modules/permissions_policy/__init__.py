"""Permissions-Policy header check.

Reports a missing ``Permissions-Policy`` header and policies that grant
powerful browser features (camera, microphone, geolocation, payment, USB) to
every origin.  Read-only: a single GET on the target root, no payload.
"""
from __future__ import annotations

from typing import Dict, List

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

# Features whose blanket delegation is worth flagging.
_POWERFUL_FEATURES = (
    "camera",
    "microphone",
    "geolocation",
    "payment",
    "usb",
)

_MAX_EVIDENCE = 200


def _parse_directives(value: str) -> Dict[str, str]:
    """Split a ``feature=allowlist, feature=allowlist`` policy into a dict."""
    directives: Dict[str, str] = {}
    for part in (value or "").split(","):
        name, sep, allowlist = part.partition("=")
        name = name.strip().lower()
        if name and sep:
            directives[name] = allowlist.strip()
    return directives


def _allowlist_tokens(value: str) -> List[str]:
    """Tokens of an allowlist, without parentheses or quotes."""
    cleaned = (value or "").replace("(", " ").replace(")", " ")
    cleaned = cleaned.replace('"', " ").replace("'", " ")
    return [token.strip().lower() for token in cleaned.split() if token.strip()]


def _wildcard_features(value: str) -> List[str]:
    """Powerful features the policy delegates to ``*`` (any origin)."""
    directives = _parse_directives(value)
    offending: List[str] = []
    for feature in _POWERFUL_FEATURES:
        if feature not in directives:
            continue
        tokens = _allowlist_tokens(directives[feature])
        if "*" in tokens:
            offending.append(feature)
    return offending


class PermissionsPolicyModule(BaseModule):
    """Check the Permissions-Policy header on the target root."""

    name = "permissions_policy"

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

        try:
            policy = header("Permissions-Policy")
            if not policy:
                findings.append(Finding(
                    title="Permissions-Policy header missing",
                    severity=Severity.LOW,
                    confidence=65,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "No Permissions-Policy header is returned, so embedded "
                        "third-party frames inherit the browser defaults for "
                        "powerful features (camera, microphone, geolocation, "
                        "payment, USB)."
                    ),
                    evidence="Permissions-Policy: missing",
                    recommendation=(
                        "Send an explicit policy such as "
                        "'Permissions-Policy: geolocation=(), camera=(), "
                        "microphone=(), payment=(), usb=()' and re-enable only "
                        "the features the application actually needs."
                    ),
                    module=self.name,
                    cwe="CWE-693",
                ))
            else:
                wildcard = _wildcard_features(policy)
                if wildcard:
                    findings.append(Finding(
                        title="Permissions-Policy grants powerful features to any origin",
                        severity=Severity.MEDIUM,
                        confidence=75,
                        target=self.target,
                        endpoint=url,
                        description=(
                            "The Permissions-Policy delegates powerful browser "
                            "features to every origin ('*'): "
                            + ", ".join(wildcard)
                            + ". Any framed or embedded document can use them."
                        ),
                        evidence=("Permissions-Policy: "
                                  + policy[:_MAX_EVIDENCE]),
                        recommendation=(
                            "Replace '*' with 'self' (or an explicit origin "
                            "list) for these features, e.g. "
                            "'camera=(self)'."
                        ),
                        module=self.name,
                        cwe="CWE-693",
                    ))
        except Exception:
            return findings

        return findings
