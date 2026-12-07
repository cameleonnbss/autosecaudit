"""HTTP client wrapper with rate limiting, retry, caching, auth and scope.

All scanner modules use :class:`HttpClient`, so this is also the single choke
point where the authorization scope is enforced: a request (or a redirect hop)
aimed at a host outside the authorized scope is refused before it leaves the
process, and private / loopback / link-local destinations are refused unless the
target itself is a declared local lab.

Authenticated scans are supported through HTTP Basic auth and/or a session
cookie, both applied to every request the client sends.
"""
from __future__ import annotations

import hashlib
import sys
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from modules.authz import Scope, host_is_private, normalize_host

_MAX_REDIRECTS = 5


@dataclass
class HttpResponse:
    """Normalized response object."""
    url: str
    status: int
    headers: Dict[str, str]
    body: str
    elapsed: float
    redirected: bool
    final_url: str

    def header(self, name: str) -> str:
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return ""


class HttpClient:
    """Thread-safe HTTP client with rate limiting, retry, caching and scope."""

    def __init__(self, timeout: int = 10, rate_limit: int = 2,
                 retries: int = 2, cache: bool = True,
                 user_agent: str = "AutoSecAudit/2.0 (+authorized-testing)",
                 auth_username: str = "", auth_password: str = "",
                 auth_cookie: str = "",
                 scope: Optional[Scope] = None,
                 allow_private: Optional[bool] = None,
                 max_requests: int = 0):
        self.timeout = timeout
        self.rate_limit = max(1, rate_limit)
        self.retries = max(0, retries)
        self.cache_enabled = cache
        self.scope = scope
        # Local lab targets are private by construction; anything else must
        # never be able to pivot the scanner into an internal network.
        self.allow_private = (scope.local if scope is not None else False) \
            if allow_private is None else bool(allow_private)
        self._cache: Dict[str, HttpResponse] = {}
        self._lock = threading.Lock()
        self._last_request_time = 0.0
        self._min_interval = 1.0 / self.rate_limit
        self.requests_count = 0
        self.failures_count = 0
        self.blocked_count = 0
        # Hard ceiling on outbound requests (0 = unlimited). Once reached,
        # every further request is refused, so a widening scan can never keep
        # hammering the target by accident.
        self.max_requests = max(0, int(max_requests))
        self.budget_exhausted = False
        self.blocked_hosts: List[str] = []
        self._private_cache: Dict[str, bool] = {}

        self._session = requests.Session()
        self._session.headers.update({
            "User-Agent": user_agent,
            "Accept": "*/*",
        })
        # Authenticated scans: HTTP Basic auth and/or a session cookie.
        if auth_username:
            self._session.auth = (auth_username, auth_password)
        cookies = self.parse_cookie_header(auth_cookie)
        if cookies:
            self._session.cookies.update(cookies)
        retry = Retry(
            total=self.retries,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "POST", "HEAD", "OPTIONS"],
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

    @staticmethod
    def parse_cookie_header(value: str) -> Dict[str, str]:
        """Parse a ``a=1; b=2`` cookie string into session cookie values."""
        cookies: Dict[str, str] = {}
        for part in (value or "").split(";"):
            name, sep, val = part.partition("=")
            if sep and name.strip():
                cookies[name.strip()] = val.strip()
        return cookies

    # ------------------------------------------------------------------ guard
    def _refuse(self, url: str, reason: str) -> None:
        host = normalize_host(url)
        with self._lock:
            self.blocked_count += 1
            if host not in self.blocked_hosts:
                self.blocked_hosts.append(host)
                sys.stderr.write(
                    f"[scope] refused {host or url!r}: {reason}\n")

    def check_url(self, url: str) -> bool:
        """True only if ``url`` may be requested under the current policy."""
        host = normalize_host(url)
        if not host:
            self._refuse(url, "no host")
            return False
        if self.scope is not None and not self.scope.allows(host):
            self._refuse(url, "outside the authorized scope")
            return False
        if not self.allow_private:
            cached = self._private_cache.get(host)
            if cached is None:
                cached = host_is_private(host)
                self._private_cache[host] = cached
            if cached:
                self._refuse(url, "private/loopback/link-local destination")
                return False
        return True

    @staticmethod
    def _cache_key(method: str, url: str) -> str:
        return hashlib.sha256(f"{method}:{url}".encode()).hexdigest()

    def _throttle(self) -> None:
        with self._lock:
            elapsed = time.monotonic() - self._last_request_time
            if elapsed < self._min_interval:
                time.sleep(self._min_interval - elapsed)
            self._last_request_time = time.monotonic()

    def _send(self, method: str, url: str, follow: bool, **kwargs):
        """Send one request, following redirects only inside the scope."""
        resp = self._session.request(
            method, url, allow_redirects=False,
            **{**kwargs, "timeout": kwargs.get("timeout", self.timeout)})
        hops = 0
        while follow and resp.is_redirect and hops < _MAX_REDIRECTS:
            location = resp.headers.get("Location", "")
            if not location:
                break
            target = urljoin(resp.url, location)
            if not self.check_url(target):
                break
            hops += 1
            if resp.status_code in (307, 308):
                next_method = method
                next_kwargs = kwargs
            else:
                next_method = "GET" if method != "HEAD" else "HEAD"
                next_kwargs = {"headers": kwargs.get("headers"),
                               "timeout": kwargs.get("timeout", self.timeout)}
            resp = self._session.request(
                next_method, target, allow_redirects=False, **next_kwargs)
        return resp

    def request(self, method: str, url: str, **kwargs) -> Optional[HttpResponse]:
        """Perform an HTTP request with throttling, retry, caching and scope."""
        method = method.upper()
        if not self.check_url(url):
            return None

        key = self._cache_key(method, url)
        if self.cache_enabled and method == "GET" and key in self._cache:
            return self._cache[key]

        if self.max_requests and self.requests_count >= self.max_requests:
            with self._lock:
                if not self.budget_exhausted:
                    self.budget_exhausted = True
                    sys.stderr.write(
                        f"[budget] {self.max_requests} request(s) reached; "
                        "further requests refused\n")
            return None

        follow = kwargs.pop("allow_redirects", True)
        self._throttle()
        kwargs.setdefault("timeout", self.timeout)
        try:
            resp = self._send(method, url, follow, **kwargs)
        except requests.RequestException:
            with self._lock:
                self.requests_count += 1
                self.failures_count += 1
            return None

        with self._lock:
            self.requests_count += 1

        result = HttpResponse(
            url=url,
            status=resp.status_code,
            headers=dict(resp.headers),
            body=resp.text,
            elapsed=resp.elapsed.total_seconds(),
            redirected=(resp.url != url),
            final_url=resp.url,
        )

        if self.cache_enabled and method == "GET":
            with self._lock:
                self._cache[key] = result
        return result

    def get(self, url: str, **kwargs) -> Optional[HttpResponse]:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> Optional[HttpResponse]:
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs) -> Optional[HttpResponse]:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs) -> Optional[HttpResponse]:
        return self.request("OPTIONS", url, **kwargs)

    def close(self) -> None:
        self._session.close()
