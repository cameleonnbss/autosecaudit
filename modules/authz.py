"""Authorization records: attestation, signing, scope and audit trail.

Why this module exists
----------------------
A scanner is a weapon if it can be pointed anywhere. AutoSecAudit therefore
refuses to send a single request to a host until the operator has registered an
explicit authorization record for that host.

Properties
----------
* **Attestation required** — the operator must state, in their own words, that
  they own the target or hold written permission to test it.
* **Signed** — each record is HMAC-SHA256 signed with a per-install key
  (``authorizations/.secret.key``, mode 0600). Editing the JSON by hand
  invalidates the record.
* **Expiring** — 30 days by default; expired records are refused.
* **Host-bound** — a record covers exactly one apex host (optionally its
  subdomains). It can never cover an unrelated domain.
* **Auditable** — authorization, revocation and scan starts are appended to
  ``authorizations/audit.log`` (JSONL, each line HMAC-signed).
* **Optional proof of control** — a DNS TXT record or a
  ``/.well-known/autosecaudit-<token>.txt`` file proves domain control.

:class:`Scope` is what the HTTP client uses to confine every request, including
redirect hops, to the authorized hosts.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Overridable so tests never touch a real installation's records.
AUTHZ_DIR = os.environ.get("AUTOSECAUDIT_AUTHZ_DIR") or os.path.join(
    ROOT, "authorizations")

KEY_PATH = os.path.join(AUTHZ_DIR, ".secret.key")
AUDIT_PATH = os.path.join(AUTHZ_DIR, "audit.log")

RECORD_VERSION = 1
MIN_STATEMENT = 30
DEFAULT_TTL_DAYS = 30
MAX_TTL_DAYS = 365

_TXT_PREFIX = "_autosecaudit"
_WELL_KNOWN = "/.well-known/autosecaudit-{token}.txt"


class AuthorizationError(RuntimeError):
    """Raised when a target is not (or no longer) authorized."""


# --------------------------------------------------------------------------- utils
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _parse_iso(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def normalize_host(value: str) -> str:
    """Return a lowercase bare hostname (or IP) from a URL or host string."""
    value = (value or "").strip()
    if not value:
        return ""
    if "://" in value:
        value = urlparse(value).hostname or ""
    else:
        value = urlparse("//" + value).hostname or value
    return value.strip().strip("[]").rstrip(".").lower()


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_local_host(host: str) -> bool:
    """True for loopback / private / link-local targets (lab use)."""
    host = normalize_host(host)
    if not host:
        return False
    if host == "localhost":
        return True
    if is_ip(host):
        return _address_is_local(ipaddress.ip_address(host))
    return False


def _address_is_local(addr) -> bool:
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified)


def resolve_ips(host: str) -> List[str]:
    """Resolve a hostname to its IP addresses (best effort, cached per call)."""
    host = normalize_host(host)
    if not host:
        return []
    if is_ip(host):
        return [host]
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    ips: List[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    return ips


def host_is_private(host: str) -> bool:
    """True when the host resolves to a non-public address (incl. metadata)."""
    if is_local_host(host):
        return True
    for addr in resolve_ips(host):
        try:
            if _address_is_local(ipaddress.ip_address(addr)):
                return True
        except ValueError:
            continue
    return False


# ------------------------------------------------------------------------ storage
def _ensure_dir() -> None:
    os.makedirs(AUTHZ_DIR, exist_ok=True)


def _load_key() -> bytes:
    """Load (or create) the per-installation signing key."""
    _ensure_dir()
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as handle:
            key = handle.read().strip()
        if len(key) >= 32:
            return key
        raise AuthorizationError(
            f"Signing key at {KEY_PATH} is corrupt; delete it and re-authorize.")
    key = secrets.token_hex(32).encode()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(KEY_PATH, flags, 0o600)
    except FileExistsError:  # another process won the race
        with open(KEY_PATH, "rb") as handle:
            return handle.read().strip()
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
    return key


def _canonical(payload: Dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign_payload(payload: Dict) -> str:
    """HMAC-SHA256 over the canonical JSON of ``payload`` (no 'signature' key)."""
    body = {k: v for k, v in payload.items() if k != "signature"}
    return hmac.new(_load_key(), _canonical(body), hashlib.sha256).hexdigest()


def _audit(event: str, **fields) -> None:
    """Append a signed JSONL audit entry (best effort, never raises)."""
    try:
        _ensure_dir()
        entry = {
            "ts": _iso(utcnow()),
            "event": event,
            "pid": os.getpid(),
            **fields,
        }
        entry["signature"] = sign_payload(entry)
        with open(AUDIT_PATH, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError as exc:  # pragma: no cover - disk problems only
        sys.stderr.write(f"[authz] cannot write audit log: {exc}\n")


# ----------------------------------------------------------------------- records
@dataclass
class AuthorizationRecord:
    """A signed attestation that the operator may test ``host``."""

    host: str
    target_url: str = ""
    operator: str = ""
    engagement: str = ""
    statement: str = ""
    created_at: str = ""
    expires_at: str = ""
    ttl_days: int = DEFAULT_TTL_DAYS
    extra_hosts: List[str] = field(default_factory=list)
    local: bool = False
    method: str = "attestation"
    verified_at: str = ""
    token_hash: str = ""
    signature: str = ""
    version: int = RECORD_VERSION

    # -- serialization -----------------------------------------------------
    def payload(self) -> Dict:
        data = asdict(self)
        data.pop("signature", None)
        return data

    def seal(self) -> "AuthorizationRecord":
        self.signature = sign_payload(self.payload())
        return self

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)

    @classmethod
    def from_dict(cls, data: Dict) -> "AuthorizationRecord":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    # -- state -------------------------------------------------------------
    @property
    def verified(self) -> bool:
        return bool(self.verified_at)

    @property
    def expires(self) -> Optional[datetime]:
        return _parse_iso(self.expires_at)

    def expired(self, now: Optional[datetime] = None) -> bool:
        expires = self.expires
        if expires is None:
            return True
        return (now or utcnow()) >= expires

    def days_left(self, now: Optional[datetime] = None) -> int:
        expires = self.expires
        if expires is None:
            return 0
        return max(0, (expires - (now or utcnow())).days)

    def covers(self, host: str) -> bool:
        return Scope(self.host, self.extra_hosts, self.local).allows(host)

    def signature_valid(self) -> bool:
        return hmac.compare_digest(self.signature or "", sign_payload(self.payload()))

    def fingerprint(self) -> str:
        """Stable SHA-256 of the record body, printed in every report."""
        return hashlib.sha256(_canonical(self.payload())).hexdigest()

    def summary(self) -> str:
        verified = f"verified {self.verified_at}" if self.verified else "not verified"
        return (f"{self.host}  operator={self.operator!r}  "
                f"expires={self.expires_at}  ({self.days_left()}d left, {verified})")


def record_path(host: str) -> str:
    safe = normalize_host(host).replace(":", "_").replace("/", "_") or "unknown"
    return os.path.join(AUTHZ_DIR, f"{safe}.json")


def load_record(target: str) -> Optional[AuthorizationRecord]:
    """Load the record file for ``target`` (URL or host) without verifying."""
    host = normalize_host(target)
    path = record_path(host)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return AuthorizationRecord.from_dict(json.load(handle))
    except (OSError, ValueError, TypeError):
        return None


def verify_record(target: str, now: Optional[datetime] = None,
                  require_proof: bool = False) -> AuthorizationRecord:
    """Return a valid record for ``target`` or raise :class:`AuthorizationError`."""
    host = normalize_host(target)
    if not host:
        raise AuthorizationError("No host in target.")

    record = load_record(host)
    if record is None:
        shown = target if "://" in target else f"https://{host}"
        raise AuthorizationError(
            f"No authorization record for '{host}'.\n"
            f"Register one first:  python3 autosecaudit.py --authorize {shown}")

    if not record.signature_valid():
        raise AuthorizationError(
            f"Authorization record for '{host}' failed signature verification "
            "(hand-edited or copied from another install). Re-authorize.")

    if record.version > RECORD_VERSION:
        raise AuthorizationError(
            f"Authorization record for '{host}' was written by a newer version.")

    if not record.covers(host):
        raise AuthorizationError(
            f"Authorization record for '{host}' does not cover that host.")

    if record.expired(now):
        raise AuthorizationError(
            f"Authorization for '{host}' expired on {record.expires_at}. "
            "Re-authorize with --authorize.")

    if require_proof and not record.verified:
        raise AuthorizationError(
            f"Authorization for '{host}' is not proof-verified and the policy "
            f"requires it. Run:  python3 autosecaudit.py --authorize "
            f"https://{host} --proof")

    return record


def authorize(target: str, operator: str, statement: str,
              engagement: str = "", ttl_days: int = DEFAULT_TTL_DAYS,
              extra_hosts: Optional[Iterable[str]] = None,
              local: bool = False) -> AuthorizationRecord:
    """Create (or renew) a signed authorization record for ``target``."""
    host = normalize_host(target)
    if not host:
        raise AuthorizationError("Cannot authorize: no host in target.")

    operator = (operator or "").strip()
    statement = " ".join((statement or "").split())
    if not operator:
        raise AuthorizationError("An operator name is required.")
    if len(statement) < MIN_STATEMENT:
        raise AuthorizationError(
            f"The attestation must be at least {MIN_STATEMENT} characters and "
            "state who owns the target or who granted permission.")

    ttl_days = max(1, min(int(ttl_days or DEFAULT_TTL_DAYS), MAX_TTL_DAYS))
    extras = sorted({normalize_host(h) for h in (extra_hosts or []) if normalize_host(h)})
    for extra in extras:
        # An extra host may only be the apex itself or one of its subdomains:
        # the record must never silently widen to an unrelated domain.
        if not (extra == host or extra.endswith("." + host)):
            raise AuthorizationError(
                f"Extra host '{extra}' is outside '{host}'. A record cannot "
                "cover unrelated domains.")

    target_url = target if "://" in target else f"https://{host}"
    now = utcnow()
    record = AuthorizationRecord(
        host=host,
        target_url=target_url,
        operator=operator,
        engagement=(engagement or "").strip(),
        statement=statement,
        created_at=_iso(now),
        expires_at=_iso(now + timedelta(days=ttl_days)),
        ttl_days=ttl_days,
        extra_hosts=extras,
        local=bool(local or is_local_host(host)),
        method="attestation",
    ).seal()

    _ensure_dir()
    path = record_path(host)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(record.to_json() + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover - Windows
        pass

    _audit("authorize", host=host, operator=operator,
           engagement=record.engagement, statement=statement,
           expires_at=record.expires_at, extra_hosts=extras,
           record_signature=record.signature)
    return record


def log_scan_start(record: AuthorizationRecord, mode: str,
                   aggressive: bool = False) -> None:
    """Record that a scan actually started (and under which record)."""
    _audit("scan-start", host=record.host, mode=mode,
           aggressive=bool(aggressive), operator=record.operator,
           record_signature=record.signature)


def revoke(target: str, operator: str = "") -> None:
    """Delete the record for ``target`` and log the revocation."""
    host = normalize_host(target)
    path = record_path(host)
    _audit("revoke", host=host, operator=operator or "unknown",
           existed=os.path.exists(path))
    if os.path.exists(path):
        os.remove(path)


def list_records() -> List[AuthorizationRecord]:
    """All stored records (valid or not), newest first."""
    if not os.path.isdir(AUTHZ_DIR):
        return []
    records: List[AuthorizationRecord] = []
    for name in os.listdir(AUTHZ_DIR):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(AUTHZ_DIR, name), "r", encoding="utf-8") as handle:
                records.append(AuthorizationRecord.from_dict(json.load(handle)))
        except (OSError, ValueError, TypeError):
            continue
    records.sort(key=lambda r: r.expires_at, reverse=True)
    return records


# ------------------------------------------------------------ proof of control
def create_challenge(target: str) -> Tuple[str, str]:
    """Attach a fresh challenge to the record and return (token, instructions)."""
    host = normalize_host(target)
    record = load_record(host)
    if record is None:
        raise AuthorizationError(f"No authorization record for '{host}'.")
    token = "asa-" + secrets.token_hex(16)
    record.token_hash = hashlib.sha256(token.encode()).hexdigest()
    record.verified_at = ""
    record.seal()
    with open(record_path(host), "w", encoding="utf-8") as handle:
        handle.write(record.to_json() + "\n")
    _audit("challenge", host=host, token_hash=record.token_hash)

    instructions = (
        f"Prove control of {host} with ONE of:\n"
        f"  DNS : create a TXT record named {_TXT_PREFIX}.{host} "
        f"with the value {token}\n"
        f"  HTTP: publish {_WELL_KNOWN.format(token=token)} on https://{host} "
        f"containing exactly {token}\n"
        f"Then run: python3 autosecaudit.py --authorize https://{host} "
        f"--verify-control {token}"
    )
    return token, instructions


def verify_control(target: str, token: str, method: str = "auto") -> bool:
    """Verify a challenge via DNS TXT and/or the well-known file."""
    host = normalize_host(target)
    record = load_record(host)
    if record is None:
        raise AuthorizationError(f"No authorization record for '{host}'.")
    digest = hashlib.sha256(token.encode()).hexdigest()
    if not record.token_hash or not hmac.compare_digest(record.token_hash, digest):
        raise AuthorizationError("Challenge token does not match the record.")

    ok = False
    if method in ("auto", "dns"):
        ok = ok or _check_dns_txt(host, token)
    if method in ("auto", "http") and not ok:
        ok = _check_well_known(host, token)

    if ok:
        record.verified_at = _iso(utcnow())
        record.method = "proof-of-control"
        record.seal()
        with open(record_path(host), "w", encoding="utf-8") as handle:
            handle.write(record.to_json() + "\n")
        _audit("verify-control", host=host, method=method)
    return ok


def _check_dns_txt(host: str, token: str) -> bool:
    try:
        import dns.resolver  # type: ignore
    except ImportError:  # pragma: no cover - dnspython is in requirements
        return False
    try:
        answers = dns.resolver.resolve(f"{_TXT_PREFIX}.{host}", "TXT", lifetime=5)
    except Exception:
        return False
    for answer in answers:
        value = b"".join(answer.strings).decode("utf-8", "ignore").strip()
        if hmac.compare_digest(value, token):
            return True
    return False


def _check_well_known(host: str, token: str) -> bool:
    try:
        import requests
    except ImportError:  # pragma: no cover
        return False
    scheme = "http" if is_local_host(host) else "https"
    url = f"{scheme}://{host}{_WELL_KNOWN.format(token=token)}"
    try:
        resp = requests.get(url, timeout=8, allow_redirects=False)
    except requests.RequestException:
        return False
    if resp.status_code != 200:
        return False
    return hmac.compare_digest(resp.text.strip(), token)


# ------------------------------------------------------------------------- scope
class Scope:
    """The set of hosts a scan may touch.

    ``apex`` covers itself and, unless it is an IP address, any subdomain.
    ``extra_hosts`` are exact matches only, and are validated at authorization
    time to stay inside the apex namespace.
    """

    def __init__(self, apex: str, extra_hosts: Optional[Iterable[str]] = None,
                 local: bool = False):
        self.apex = normalize_host(apex)
        self.local = bool(local or is_local_host(self.apex))
        self.allow_subdomains = bool(self.apex) and not is_ip(self.apex)
        self.extra = {normalize_host(h) for h in (extra_hosts or []) if normalize_host(h)}
        self.hosts = {self.apex} | self.extra

    def allows(self, host: str) -> bool:
        host = normalize_host(host)
        if not host:
            return False
        if host in self.hosts:
            return True
        if self.allow_subdomains and host.endswith("." + self.apex):
            return True
        return False

    def allows_url(self, url: str) -> bool:
        return self.allows(urlparse(url).hostname or "")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Scope(apex={self.apex!r}, extra={sorted(self.extra)!r})"


def scope_for(record: AuthorizationRecord) -> Scope:
    return Scope(record.host, record.extra_hosts, record.local)
