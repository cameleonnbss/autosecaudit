"""RFC 9116 security.txt presence and freshness checks.

Read-only: fetches ``/.well-known/security.txt`` then ``/security.txt`` and
reports whether the file exists, has a Contact field and is not expired.
"""
from __future__ import annotations

import re
from datetime import date
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

_WELL_KNOWN_PATH = "/.well-known/security.txt"
_ROOT_PATH = "/security.txt"
_FIELD_RE = re.compile(r"^([A-Za-z][A-Za-z-]*)\s*:\s*(.*)$")
_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")
_MAX_BODY = 20000


class SecurityTxtModule(BaseModule):
    """Check for a published, current security.txt file."""

    name = "security_txt"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        try:
            url, body = self._fetch()
        except Exception:
            return findings

        if body is None:
            findings.append(Finding(
                title="No security.txt published",
                severity=Severity.INFO,
                confidence=80,
                target=self.target,
                endpoint=url,
                description=(
                    "Neither /.well-known/security.txt nor /security.txt "
                    "returned HTTP 200."
                ),
                evidence="Checked both paths; no 200 response.",
                recommendation=(
                    "Publish an RFC 9116 security.txt with Contact and "
                    "Expires fields."
                ),
                module=self.name,
            ))
            return findings

        try:
            fields = self._parse(body)
        except Exception:
            return findings

        contacts = fields.get("contact", [])
        if not contacts:
            findings.append(Finding(
                title="security.txt has no Contact field",
                severity=Severity.LOW,
                confidence=85,
                target=self.target,
                endpoint=url,
                description=(
                    "security.txt is published without a Contact field, so "
                    "researchers cannot report vulnerabilities."
                ),
                evidence="Expires: " + "; ".join(fields.get("expires", []))[:200]
                if fields.get("expires") else "No Contact field found.",
                recommendation="Add at least one Contact: mailto: or https: entry.",
                module=self.name,
            ))

        expires_values = fields.get("expires", [])
        if not expires_values:
            findings.append(Finding(
                title="security.txt has no Expires field",
                severity=Severity.INFO,
                confidence=75,
                target=self.target,
                endpoint=url,
                description=(
                    "security.txt does not declare an Expires field, so its "
                    "freshness cannot be assessed."
                ),
                evidence="Contact: " + "; ".join(contacts[:3]) if contacts
                else "No Expires field found.",
                recommendation="Add an Expires field (ISO 8601 date/time).",
                module=self.name,
            ))
        else:
            parsed = self._parse_date(expires_values[0])
            if parsed is not None and parsed < date.today():
                findings.append(Finding(
                    title="security.txt is expired",
                    severity=Severity.LOW,
                    confidence=85,
                    target=self.target,
                    endpoint=url,
                    description=(
                        "The published security.txt has an Expires date in "
                        "the past, so it is considered stale."
                    ),
                    evidence="Expires: " + expires_values[0][:120],
                    recommendation="Refresh the Expires field and review the file.",
                    module=self.name,
                ))

        return findings

    # ------------------------------------------------------------ helpers
    def _origin(self) -> str:
        parsed = urlparse(self.target)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
        return self.target.rstrip("/")

    def _fetch(self) -> Tuple[str, Optional[str]]:
        origin = self._origin()
        for path in (_WELL_KNOWN_PATH, _ROOT_PATH):
            url = origin + path
            resp = self.http.get(url)
            if resp is not None and getattr(resp, "status", 0) == 200:
                body = getattr(resp, "body", "") or ""
                return url, body[:_MAX_BODY]
        return origin + _WELL_KNOWN_PATH, None

    @staticmethod
    def _parse(body: str) -> Dict[str, List[str]]:
        fields: Dict[str, List[str]] = {}
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = _FIELD_RE.match(line)
            if not match:
                continue
            key = match.group(1).lower()
            value = match.group(2).strip()
            if value:
                fields.setdefault(key, []).append(value)
        return fields

    @staticmethod
    def _parse_date(value: str) -> Optional[date]:
        match = _DATE_RE.match((value or "").strip())
        if not match:
            return None
        try:
            return date.fromisoformat(match.group(1))
        except ValueError:
            return None
