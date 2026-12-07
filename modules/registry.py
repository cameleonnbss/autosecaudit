"""Module inventory, module filtering and CI exit-code policy.

All scan modules are described here so the CLI can answer, without touching
the network, *what would run*:

* ``--list-modules`` prints this inventory (category, safety class, default
  state for a mode).
* ``--only`` / ``--skip`` restrict a scan to or exclude named modules.
* ``--fail-on`` turns the scan into a CI gate: the process exits non-zero
  when a finding at or above the given severity is present.

Safety classes
--------------
``passive``     reads public resources (pages, headers, DNS, robots.txt).
``active``      sends crafted but non-destructive probes (markers only).
``intrusive``   credential tests, concurrency or load probes; these also
                require an explicit ``--aggressive`` opt-in.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence

from modules.reporting.models import Finding, Severity


@dataclass(frozen=True)
class ModuleInfo:
    category: str
    safety: str
    description: str


MODULE_INFO: Dict[str, ModuleInfo] = {
    # --- recon -----------------------------------------------------------
    "discovery": ModuleInfo("recon", "passive", "Crawl pages, forms, API endpoints and parameters"),
    "subdomains": ModuleInfo("recon", "passive", "Enumerate subdomains from public sources and DNS"),
    "siteinfo": ModuleInfo("recon", "passive", "Hosting, geolocation, registrar, domain age, DNS records"),
    "waf": ModuleInfo("recon", "passive", "WAF / CDN fingerprinting"),
    "deps": ModuleInfo("recon", "passive", "JavaScript library versions and known-vulnerable releases"),
    "takeover": ModuleInfo("recon", "passive", "Dangling CNAME / subdomain takeover fingerprints"),
    # --- transport & headers --------------------------------------------
    "headers": ModuleInfo("config", "passive", "Security headers and TLS configuration"),
    "tls": ModuleInfo("config", "passive", "TLS version, cipher and certificate checks"),
    "cookies": ModuleInfo("config", "passive", "Secure / HttpOnly / SameSite cookie flags"),
    "clickjacking": ModuleInfo("config", "passive", "X-Frame-Options and CSP frame-ancestors"),
    "cors": ModuleInfo("config", "passive", "CORS origin reflection and wildcard policies"),
    "csp_quality": ModuleInfo("config", "passive", "CSP directive quality (unsafe-inline, wildcards)"),
    "permissions_policy": ModuleInfo("config", "passive", "Permissions-Policy presence and wildcard grants"),
    "referrer_policy": ModuleInfo("config", "passive", "Referrer-Policy presence and unsafe-url leakage"),
    "mime_sniffing": ModuleInfo("config", "passive", "X-Content-Type-Options and content-type mismatches"),
    "obsolete_headers": ModuleInfo("config", "passive", "Deprecated or harmful legacy security headers"),
    "integrity_policy": ModuleInfo("config", "passive", "Integrity-Policy / require-sri-for coverage"),
    "coop_coep": ModuleInfo("config", "passive", "COOP / COEP / CORP isolation headers"),
    "cache_control": ModuleInfo("config", "passive", "Cache-Control on HTML and sensitive pages"),
    "transport_policy": ModuleInfo("config", "passive", "HSTS preload, HTTP->HTTPS, Alt-Svc h3"),
    "mixed_content": ModuleInfo("config", "passive", "HTTP resources loaded by HTTPS pages"),
    "sri": ModuleInfo("config", "passive", "Subresource Integrity on cross-origin assets"),
    "crossdomain_policy": ModuleInfo("config", "passive", "Legacy crossdomain.xml / clientaccesspolicy.xml"),
    "http_methods": ModuleInfo("config", "active", "Dangerous methods advertised (TRACE, PUT, DELETE)"),
    # --- content / policy files -----------------------------------------
    "security_txt": ModuleInfo("policy", "passive", "RFC 9116 security.txt presence and freshness"),
    "well_known": ModuleInfo("policy", "passive", ".well-known inventory (OIDC, assetlinks, ...)"),
    "robots_disclosure": ModuleInfo("policy", "passive", "Sensitive paths disclosed in robots.txt"),
    "source_maps": ModuleInfo("policy", "passive", "Exposed JavaScript source maps"),
    "pwa_manifest": ModuleInfo("policy", "passive", "PWA manifest scope and start_url boundaries"),
    "clear_site_data": ModuleInfo("policy", "passive", "Clear-Site-Data on logout endpoints"),
    "html_comments": ModuleInfo("policy", "passive", "Secrets and TODOs in HTML comments (masked)"),
    "third_party": ModuleInfo("policy", "passive", "Third-party script and iframe inventory"),
    "form_security": ModuleInfo("policy", "passive", "Form transport and password-field checks"),
    "dns_security": ModuleInfo("policy", "passive", "DNSSEC, CAA, MTA-STS and TLS-RPT records"),
    "webdav": ModuleInfo("policy", "passive", "WebDAV exposure (OPTIONS/PROPFIND, read-only)"),
    "jsonp": ModuleInfo("policy", "passive", "JSONP callback reflection"),
    "js_sinks": ModuleInfo("policy", "passive", "Dangerous JS sinks (DOM-XSS review signal)"),
    # --- injection -------------------------------------------------------
    "xss": ModuleInfo("injection", "active", "Cross-site scripting with inert markers"),
    "sqli": ModuleInfo("injection", "active", "SQL injection (error and boolean based)"),
    "nosqli": ModuleInfo("injection", "active", "NoSQL injection operators"),
    "command_injection": ModuleInfo("injection", "active", "OS command injection with safe markers"),
    "ldap_injection": ModuleInfo("injection", "active", "LDAP filter injection"),
    "ssti": ModuleInfo("injection", "active", "Server-side template injection (arithmetic probe)"),
    "xpath_injection": ModuleInfo("injection", "active", "XPath injection"),
    "path_traversal": ModuleInfo("injection", "active", "Path traversal / LFI"),
    "xxe": ModuleInfo("injection", "active", "XML external entity processing"),
    "ssrf": ModuleInfo("injection", "active", "Server-side request forgery on URL-like parameters"),
    "redirect": ModuleInfo("injection", "active", "Open redirect"),
    "deserialization": ModuleInfo("injection", "active", "Unsafe deserialization markers"),
    "prototype_pollution": ModuleInfo("injection", "active", "JavaScript prototype pollution"),
    "http_smuggling": ModuleInfo("injection", "active", "HTTP request smuggling (can affect shared front ends)"),
    # --- access & API ----------------------------------------------------
    "access_control": ModuleInfo("access", "active", "Broken access control / IDOR signals"),
    "csrf": ModuleInfo("access", "active", "Cross-site request forgery token handling"),
    "api": ModuleInfo("access", "active", "API surface, schema and verb handling"),
    "files": ModuleInfo("access", "active", "Exposed files, backups and directories"),
    "cve": ModuleInfo("access", "passive", "CVE correlation against the built-in knowledge base"),
    "jwt": ModuleInfo("access", "active", "JWT algorithm and claim handling"),
    "oauth": ModuleInfo("access", "active", "OAuth / OIDC misconfigurations"),
    "saml": ModuleInfo("access", "active", "SAML / SSO configuration signals"),
    "mass_assignment": ModuleInfo("access", "active", "Mass assignment in API endpoints"),
    "upload": ModuleInfo("access", "active", "File upload handling (no file is stored)"),
    "business_logic": ModuleInfo("access", "active", "Quantity / price parameter anomalies"),
    "param_mining": ModuleInfo("access", "active", "Hidden parameter discovery"),
    # --- platform --------------------------------------------------------
    "infrastructure": ModuleInfo("platform", "passive", "Infrastructure services on in-scope hosts"),
    "cloud": ModuleInfo("platform", "passive", "Cloud provider signatures and storage endpoints"),
    "graphql": ModuleInfo("platform", "active", "GraphQL introspection and query limits"),
    "websocket": ModuleInfo("platform", "active", "WebSocket endpoint checks"),
    # --- resilience ------------------------------------------------------
    "ddos_protection": ModuleInfo("resilience", "active", "Availability resilience (non-destructive)"),
    "rate_limiting": ModuleInfo("resilience", "intrusive", "Rate limiting on sensitive endpoints"),
    "race_condition": ModuleInfo("resilience", "intrusive", "Concurrent-request race detection"),
    # --- confirmation / secrets -----------------------------------------
    "info_disclosure": ModuleInfo("secrets", "passive", "Stack traces, debug modes, version info"),
    "error_disclosure": ModuleInfo("secrets", "active", "Verbose error pages and soft-404 masking (one harmless probe)"),
    "secrets_exposure": ModuleInfo("secrets", "passive", "API keys, tokens and private keys in responses"),
    "cache": ModuleInfo("secrets", "active", "Web cache poisoning / deception signals"),
    "host_header": ModuleInfo("secrets", "active", "Host header injection and reset poisoning"),
    # --- confirmation ----------------------------------------------------
    "exploit": ModuleInfo("confirm", "intrusive", "Safe PoC confirmation of HIGH/CRITICAL findings"),
}

SAFETY_ORDER = {"passive": 0, "active": 1, "intrusive": 2}
VALID_FAIL_ON = ("none", "info", "low", "medium", "high", "critical")


class UnknownModule(ValueError):
    """Raised when ``--only`` / ``--skip`` name an unknown module."""

    def __init__(self, names: Sequence[str]):
        self.names = list(names)
        super().__init__(
            "unknown module(s): " + ", ".join(self.names)
            + " (see --list-modules)")


def filter_modules(modules: Dict[str, bool], only: Iterable[str] = (),
                   skip: Iterable[str] = ()) -> Dict[str, bool]:
    """Apply ``--only`` / ``--skip`` to an effective module map.

    ``discovery`` always stays enabled: every other module consumes its
    output, so dropping it would silently turn the scan into a no-op.
    Unknown names raise :class:`UnknownModule` instead of being ignored, so a
    typo never widens a scan.
    """
    only_list = [n.strip() for n in only if n and n.strip()]
    skip_list = [n.strip() for n in skip if n and n.strip()]
    unknown = sorted({n for n in only_list + skip_list if n not in MODULE_INFO})
    if unknown:
        raise UnknownModule(unknown)

    effective = dict(modules)
    if only_list:
        keep = set(only_list) | {"discovery"}
        for key in list(effective):
            if key not in keep:
                effective[key] = False
        for key in only_list:
            if key == "exploit":
                # never force the intrusive pass on — it needs --exploit
                effective.setdefault("exploit", False)
            else:
                effective[key] = True
    for key in skip_list:
        effective[key] = False
    effective["discovery"] = True
    return effective


def describe_modules(modules: Optional[Dict[str, bool]] = None) -> str:
    """Render the module inventory, grouped by category.

    ``modules`` is an effective module map (as returned by
    :func:`config.resolve_modules_for_mode`): when given, each row shows
    whether the module would run in that mode.
    """
    rows: List[tuple] = []
    for name, info in MODULE_INFO.items():
        state = "-" if modules is None else ("on" if modules.get(name) else "off")
        rows.append((info.category, SAFETY_ORDER.get(info.safety, 9),
                     name, state, info.safety, info.description))
    rows.sort(key=lambda r: (r[0], r[1], r[2]))

    lines = [
        f"{'MODULE':<22}{'MODE':<6}{'SAFETY':<11}DESCRIPTION",
        f"{'-' * 22}{'-' * 6}{'-' * 11}{'-' * 40}",
    ]
    current = ""
    for category, _order, name, state, safety, description in rows:
        if category != current:
            current = category
            lines.append(f"[{category}]")
        lines.append(f"  {name:<20}{state:<6}{safety:<11}{description}")
    lines.append("")
    lines.append("safety: passive = reads public resources, active = non-destructive "
                 "probes, intrusive = needs --aggressive")
    if modules is not None:
        lines.append("mode: on/off in the selected scan mode; `--only` and "
                     "`--skip` override it")
    return "\n".join(lines)


def exit_code_for(findings: List[Finding], fail_on: str) -> int:
    """CI gate: 3 when a finding at or above ``fail_on`` exists, else 0.

    ``none`` (or an invalid level) never fails the build. INFO is the lowest
    failing level; CRITICAL is the strictest.
    """
    level = (fail_on or "none").strip().lower()
    if level not in VALID_FAIL_ON or level == "none":
        return 0
    threshold = Severity(level.upper()).weight
    return 3 if any(f.severity.weight >= threshold for f in findings) else 0
