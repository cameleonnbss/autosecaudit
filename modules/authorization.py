"""Proof-of-ownership verification for scan targets.

AutoSecAudit only scans infrastructure the operator controls.  A hash of a
local file is *not* proof of ownership (anyone can hash any file), so this
module verifies control over the target itself using two portable,
read-only proofs:

1. DNS TXT record ``_autosecaudit.<domain>`` containing the token.
2. File ``/.well-known/autosecaudit-verification.txt`` served by the target
   origin containing the token (also works for bare IPs).

Nothing here writes to, or attacks, the target: it only reads public data.
"""
from __future__ import annotations

import ipaddress
import secrets
from dataclasses import dataclass
from typing import Callable, Optional, Tuple
from urllib.parse import urlparse

TOKEN_PREFIX = "autosecaudit-verify-"
TOKEN_BYTES = 16  # 32 hex characters
WELL_KNOWN_PATH = "/.well-known/autosecaudit-verification.txt"
DNS_RECORD_PREFIX = "_autosecaudit."


def generate_token() -> str:
    """Return a fresh, unguessable verification token."""
    return TOKEN_PREFIX + secrets.token_hex(TOKEN_BYTES)


def is_ip_address(host: str) -> bool:
    """Return True when *host* is an IPv4/IPv6 literal (no DNS record)."""
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def normalize_target(raw: str) -> str:
    """Accept ``https://…``, ``example.com``, ``example.com:8443`` or an IP.

    A missing scheme defaults to HTTPS; a non-HTTP scheme is left untouched
    so the user sees the unsupported value instead of a silently changed one.
    """
    target = (raw or "").strip()
    if not target:
        return ""
    if target.startswith("//"):
        return "https:" + target
    if "://" not in target:
        return "https://" + target
    return target


def extract_host(target: str) -> str:
    """Return the hostname/IP of a normalized target ('' when unparsable)."""
    try:
        parsed = urlparse(normalize_target(target))
    except ValueError:
        return ""
    return parsed.hostname or ""


@dataclass
class VerificationResult:
    """Outcome of a proof-of-ownership check."""

    verified: bool
    method: str = ""
    detail: str = ""
    token: str = ""
    target: str = ""


def verification_instructions(target: str, token: str) -> str:
    """Human-readable setup steps for publishing *token* on *target*."""
    normalized = normalize_target(target)
    parsed = urlparse(normalized)
    host = parsed.hostname or normalized
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else normalized
    dns_name = DNS_RECORD_PREFIX + host

    return f"""
PROOF OF OWNERSHIP - {host}

Publish this token in either place, then run the scan with --require-proof.

Option A - DNS TXT record (domains)
  Name  : {dns_name}
  Type  : TXT
  Value : {token}

Option B - HTTPS file (domains and bare IPs)
  Create the file {WELL_KNOWN_PATH}
  on the web root served by {origin}, with exactly this content:

  {token}

Verify it yourself:
  python3 autosecaudit.py {origin} --verify-ownership --ownership-token {token}

Then scan:
  python3 autosecaudit.py {origin} --mode standard --require-proof --ownership-token {token}
"""


class OwnershipVerifier:
    """Check that the target operator actually published the token."""

    def __init__(
        self,
        target: str,
        token: str,
        *,
        timeout: int = 10,
        logger=None,
        fetch_text: Optional[Callable[[str], Optional[str]]] = None,
        check_dns: bool = True,
    ) -> None:
        self.target = normalize_target(target)
        self.token = (token or "").strip()
        self.timeout = max(1, int(timeout))
        self.logger = logger
        self._fetch_text = fetch_text or self._default_fetch_text
        self.check_dns = check_dns

    # ------------------------------------------------------------- public
    def verify(self) -> VerificationResult:
        host = extract_host(self.target)
        if not self.token:
            return VerificationResult(
                False, "", "no ownership token provided", self.token, self.target)
        if not host:
            return VerificationResult(
                False, "", f"cannot parse a host from {self.target!r}",
                self.token, self.target)

        attempts = []

        if self.check_dns and not is_ip_address(host):
            ok, detail = self._check_dns(host)
            if ok:
                return VerificationResult(
                    True, "dns", detail, self.token, self.target)
            attempts.append(detail)

        ok, detail = self._check_http()
        if ok:
            return VerificationResult(
                True, "http", detail, self.token, self.target)
        attempts.append(detail)

        return VerificationResult(
            False, "", " | ".join(attempts), self.token, self.target)

    # -------------------------------------------------------------- DNS
    def _check_dns(self, host: str) -> Tuple[bool, str]:
        name = DNS_RECORD_PREFIX + host
        try:
            import dns.resolver  # dnspython
        except ImportError:  # pragma: no cover - dependency is declared
            return False, "dnspython is not installed; DNS check skipped"

        try:
            answers = dns.resolver.resolve(name, "TXT")
        except Exception as exc:  # NXDOMAIN, NoAnswer, timeout...
            return False, f"no usable TXT record at {name} ({exc.__class__.__name__})"

        for rdata in answers:
            value = self._txt_value(rdata)
            if self.token and self.token in value:
                return True, f"token found in TXT record {name}"
        return False, f"TXT record {name} does not contain the token"

    @staticmethod
    def _txt_value(rdata) -> str:
        chunks = getattr(rdata, "strings", None)
        if chunks:
            return b"".join(chunks).decode("utf-8", "ignore")
        return str(rdata).strip('"')

    # ------------------------------------------------------------- HTTP
    def _check_http(self) -> Tuple[bool, str]:
        parsed = urlparse(self.target)
        scheme = parsed.scheme if parsed.scheme in ("http", "https") else "https"
        netloc = parsed.netloc
        if not netloc:
            return False, f"no origin to fetch from {self.target!r}"

        urls = [f"{scheme}://{netloc}{WELL_KNOWN_PATH}"]
        if scheme == "https":
            urls.append(f"http://{netloc}{WELL_KNOWN_PATH}")

        details = []
        for url in urls:
            text = self._fetch_text(url)
            if text and self.token in text:
                return True, f"token found at {url}"
            details.append(f"{url}: token not found")
        return False, "; ".join(details)

    def _default_fetch_text(self, url: str) -> Optional[str]:
        """Fetch a small public file; never raises, never writes."""
        try:
            import requests
        except ImportError:  # pragma: no cover - dependency is declared
            return None
        try:
            response = requests.get(url, timeout=self.timeout, allow_redirects=True)
        except Exception:
            return None
        if response.status_code != 200:
            return None
        return response.content[:4096].decode("utf-8", "ignore")
