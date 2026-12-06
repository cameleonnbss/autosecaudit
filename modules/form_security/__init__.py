"""Audit HTML forms for credential-handling mistakes.

Checks are read-only and based on the markup served to visitors:

- a GET form with a password input (credentials end up in the URL),
- an HTTPS page posting to a plaintext http:// action,
- a password input without an explicit autocomplete policy.
"""
from __future__ import annotations

from html.parser import HTMLParser
from typing import Dict, List, Optional
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity

MAX_PAGES = 10
MAX_FINDINGS = 5
GOOD_AUTOCOMPLETE = {"current-password", "new-password"}


class _FormParser(HTMLParser):
    """Collect forms, their method/action and password input attributes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict] = []
        self._current: Optional[Dict] = None

    def handle_starttag(self, tag, attrs):
        attributes = {name.lower(): (value or "") for name, value in attrs}
        if tag.lower() == "form":
            self._current = {
                "method": (attributes.get("method") or "get").lower(),
                "action": attributes.get("action") or "",
                "password": False,
                "autocomplete": "",
            }
            self.forms.append(self._current)
        elif tag.lower() == "input" and self._current is not None:
            if (attributes.get("type") or "text").lower() == "password":
                self._current["password"] = True
                self._current["autocomplete"] = (
                    attributes.get("autocomplete") or "").lower()

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._current = None


class FormSecurityModule(BaseModule):
    """Report insecure form markup (one finding per form, capped)."""

    name = "form_security"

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
        for page in self._pages():
            if len(findings) >= MAX_FINDINGS:
                break
            try:
                resp = self.http.get(page)
                if not resp or getattr(resp, "status", 0) != 200:
                    continue
                body = getattr(resp, "body", "") or ""
            except Exception:
                continue

            parser = _FormParser()
            try:
                parser.feed(body)
                parser.close()
            except Exception:
                continue

            page_is_https = urlparse(page).scheme.lower() == "https"
            for form in parser.forms:
                if len(findings) >= MAX_FINDINGS:
                    break
                finding = self._check_form(page, page_is_https, form)
                if finding is not None:
                    findings.append(finding)
        return findings

    def _check_form(self, page: str, page_is_https: bool,
                    form: Dict) -> Optional[Finding]:
        action = form.get("action", "")
        method = form.get("method", "get")
        has_password = bool(form.get("password"))
        autocomplete = form.get("autocomplete", "")

        if has_password and method == "get":
            return Finding(
                title="Password Submitted in URL (GET form)",
                severity=Severity.MEDIUM,
                confidence=85,
                target=self.target,
                endpoint=page,
                description=(
                    "A form with a password input uses method=GET, so "
                    "credentials are sent in the query string and can leak "
                    "through logs, proxies and browser history."
                ),
                evidence=f"form action={action or page!r} method=GET",
                recommendation="Submit credentials with method=POST over HTTPS.",
                module=self.name,
            )

        if page_is_https and action.lower().startswith("http://"):
            return Finding(
                title="Form Posts to Plaintext HTTP",
                severity=Severity.LOW,
                confidence=80,
                target=self.target,
                endpoint=page,
                description=(
                    "An HTTPS page contains a form whose action points to "
                    "http://, downgrading submitted data to plaintext."
                ),
                evidence=f"action={action}",
                recommendation="Use an https:// action or a relative URL.",
                module=self.name,
            )

        if has_password and autocomplete not in GOOD_AUTOCOMPLETE:
            return Finding(
                title="Password Field Without Autocomplete Policy",
                severity=Severity.LOW,
                confidence=70,
                target=self.target,
                endpoint=page,
                description=(
                    "A password input does not declare "
                    "autocomplete=current-password or new-password, so password "
                    "managers may behave inconsistently."
                ),
                evidence=(f"autocomplete={autocomplete or '(missing)'} "
                          f"action={action or page}"),
                recommendation=(
                    "Set autocomplete=current-password on login forms and "
                    "autocomplete=new-password on registration forms."
                ),
                module=self.name,
            )

        return None
