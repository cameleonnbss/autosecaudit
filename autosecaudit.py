#!/usr/bin/env python
"""AutoSecAudit — main entry point.

Orchestrates the full scan workflow:
1. confirm authorization
2. load config
3. resolve target & scope
4. run discovery
5. run detection modules (per mode)
6. validate & score findings
7. generate reports
8. log everything (without secrets)
"""
from __future__ import annotations

import os
import sys
import time
import signal
import threading
from datetime import datetime
from typing import List, Optional
from urllib.parse import urlparse

# allow running both as `python autosecaudit.py` and `python -m autosecaudit`
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from config import load_config, resolve_modules_for_mode, ScanConfig
from modules import authz
from modules.authz import normalize_host
from modules.paths import prepare_environment
from modules.authorization import (
    OwnershipVerifier, generate_token, normalize_target,
    verification_instructions,
)
from modules.coop_coep import CoopCoepModule
from modules.csp_quality import CspQualityModule
from modules.cache_control import CacheControlModule
from modules.security_txt import SecurityTxtModule
from modules.well_known import WellKnownModule
from modules.source_maps import SourceMapsModule
from modules.dns_security import DnsSecurityModule
from modules.transport_policy import TransportPolicyModule
from modules.webdav import WebdavModule
from modules.sri import SriModule
from modules.mixed_content import MixedContentModule
from modules.jsonp import JsonpModule
from modules.crossdomain_policy import CrossdomainPolicyModule
from modules.robots_disclosure import RobotsDisclosureModule
from modules.third_party import ThirdPartyModule
from modules.js_sinks import JsSinksModule
from modules.html_comments import HtmlCommentsModule
from modules.form_security import FormSecurityModule
from modules.permissions_policy import PermissionsPolicyModule
from modules.referrer_policy import ReferrerPolicyModule
from modules.mime_sniffing import MimeSniffingModule
from modules.obsolete_headers import ObsoleteHeadersModule
from modules.pwa_manifest import PwaManifestModule
from modules.integrity_policy import IntegrityPolicyModule
from modules.error_disclosure import ErrorDisclosureModule
from modules.clear_site_data import ClearSiteDataModule


# Modules that share the standard (http, logger, target, config, discovery)
# constructor and run through a single branch in Scanner._run_module.
_SIMPLE_MODULES = {
    "coop_coep": CoopCoepModule,
    "csp_quality": CspQualityModule,
    "cache_control": CacheControlModule,
    "security_txt": SecurityTxtModule,
    "well_known": WellKnownModule,
    "source_maps": SourceMapsModule,
    "dns_security": DnsSecurityModule,
    "transport_policy": TransportPolicyModule,
    "webdav": WebdavModule,
    "sri": SriModule,
    "mixed_content": MixedContentModule,
    "jsonp": JsonpModule,
    "crossdomain_policy": CrossdomainPolicyModule,
    "robots_disclosure": RobotsDisclosureModule,
    "third_party": ThirdPartyModule,
    "js_sinks": JsSinksModule,
    "html_comments": HtmlCommentsModule,
    "form_security": FormSecurityModule,
    "permissions_policy": PermissionsPolicyModule,
    "referrer_policy": ReferrerPolicyModule,
    "mime_sniffing": MimeSniffingModule,
    "obsolete_headers": ObsoleteHeadersModule,
    "pwa_manifest": PwaManifestModule,
    "integrity_policy": IntegrityPolicyModule,
    "error_disclosure": ErrorDisclosureModule,
    "clear_site_data": ClearSiteDataModule,
}

# Relative value of each passive module in the attack queue (0-1).
_NEW_MODULE_SURFACE = {
    "coop_coep": 0.8,
    "csp_quality": 0.85,
    "cache_control": 0.6,
    "security_txt": 0.4,
    "well_known": 0.4,
    "source_maps": 0.5,
    "dns_security": 0.5,
    "transport_policy": 0.9,
    "webdav": 0.4,
    "sri": 0.6,
    "mixed_content": 0.7,
    "jsonp": 0.4,
    "crossdomain_policy": 0.5,
    "robots_disclosure": 0.4,
    "third_party": 0.5,
    "js_sinks": 0.5,
    "html_comments": 0.5,
    "form_security": 0.6,
    "permissions_policy": 0.7,
    "referrer_policy": 0.7,
    "mime_sniffing": 0.75,
    "obsolete_headers": 0.6,
    "pwa_manifest": 0.5,
    "integrity_policy": 0.5,
    "error_disclosure": 0.8,
    "clear_site_data": 0.5,
}
from modules.http_client import HttpClient
from modules.logger import ScanLogger
from modules.ui import (
    print_banner, info, warn, error, finding as print_finding,
    progress_bar, prompt, prompt_options, Dashboard,
    animate_scan_start, animate_discovery, animate_testing,
    animate_exploitation, animate_report, print_run_summary,
    module_start, module_done,
)
from modules.reporting.models import Finding, Severity
from modules.reporting import ReportGenerator
from modules.registry import (
    MODULE_INFO, VALID_FAIL_ON, UnknownModule, describe_modules,
    exit_code_for, filter_modules,
)
from modules.baseline import (
    BaselineError, compare as compare_baseline, finding_fingerprint,
    load_baseline,
)
from modules.dryrun import build_plan, render_plan
from modules.discovery import DiscoveryModule
from modules.headers import HeadersTlsModule
from modules.injection import InjectionModule
from modules.access_control import AccessControlModule
from modules.auth import AuthSessionModule
from modules.api import ApiModule
from modules.files import FilesModule
from modules.infrastructure import InfrastructureModule
from modules.cve import CveModule
# --- Red-team adaptive & advanced modules ---
from modules.adaptive import plan_adaptive_modules, red_team_summary
from modules.ssrf import SsrfModule
from modules.xxe import XxeModule
from modules.redirect import OpenRedirectModule
from modules.graphql import GraphQLModule
from modules.websocket import WebSocketModule
from modules.jwt import JwtModule
from modules.cloud import CloudModule
from modules.waf import WafModule
from modules.deps import DepsModule
from modules.business_logic import BusinessLogicModule
from modules.param_mining import ParamMiningModule
from modules.takeover import TakeoverModule
from modules.subdomains import SubdomainModule
from modules.siteinfo import SiteInfoModule
from modules.exploit import ExploitModule
from modules.csrf import CSRFModule
from modules.cors import CORSModule
from modules.cookies import CookieModule
from modules.clickjacking import ClickjackingModule
from modules.host_header import HostHeaderModule
from modules.cache import CacheModule
from modules.deserialization import DeserializationModule
from modules.prototype_pollution import PrototypePollutionModule
from modules.race_condition import RaceConditionModule
from modules.rate_limiting import RateLimitModule
from modules.info_disclosure import InfoDisclosureModule
from modules.secrets_exposure import SecretsExposureModule
from modules.http_smuggling import HTTPSmugglingModule
from modules.upload import UploadModule
from modules.oauth import OAuthModule
from modules.saml import SAMModule
from modules.http_methods import HTTPMethodsModule
from modules.mass_assignment import MassAssignmentModule
from modules.ddos import DdosProtectionModule


# (module_key, class, requires_discovery, is_infra_only)
MODULE_REGISTRY = [
    ("discovery", DiscoveryModule, False, False),
    ("headers", HeadersTlsModule, False, False),
    ("tls", HeadersTlsModule, False, False),  # covered by headers module
    ("xss", None, True, False),  # handled by injection
    ("sqli", None, True, False),
    ("nosqli", None, True, False),
    ("command_injection", None, True, False),
    ("ldap_injection", None, True, False),
    ("ssti", None, True, False),
    ("xpath_injection", None, True, False),
    ("path_traversal", None, True, False),
    ("csrf", None, True, False),  # handled by auth module
    ("access_control", AccessControlModule, True, False),
    ("api", ApiModule, True, False),
    ("files", FilesModule, True, False),
    ("infrastructure", InfrastructureModule, False, True),
    ("cve", CveModule, True, False),
]


class Scanner:
    """Orchestrates the scan workflow."""

    def __init__(self, cfg: ScanConfig):
        self.cfg = cfg
        self.record: Optional[authz.AuthorizationRecord] = None
        self.scope = None
        self.aggressive = False
        self.http = HttpClient(
            timeout=cfg.timeout,
            rate_limit=cfg.rate_limit,
            retries=cfg.retries,
            cache=cfg.cache,
            auth_username=cfg.auth_username,
            auth_password=cfg.auth_password,
            auth_cookie=cfg.auth_cookie,
            max_requests=cfg.max_requests,
        )
        self.logger = ScanLogger()
        self.findings: List[Finding] = []
        self.discovery = None
        self.siteinfo = None
        self.brute_force_enabled = False
        self.graph = None
        self.events = None
        self.rules = None
        self.queue = None
        self.chains = []
        self._stop = False
        self.dashboard = Dashboard()

    def confirm_authorization(self) -> bool:
        """Load the signed authorization record; no record means no scan.

        There is no flag that skips this check. ``--yes`` only silences the
        interactive reconfirmation below, never the record requirement.
        """
        try:
            record = authz.verify_record(
                self.cfg.target_url,
                require_proof=self.cfg.require_proof_of_control,
            )
        except authz.AuthorizationError as exc:
            print()
            error(str(exc))
            print()
            info("Authorization is per host and expires. Commands:")
            info("  python3 autosecaudit.py --authorize https://example.com")
            info("  python3 autosecaudit.py --authz-list")
            info("  python3 autosecaudit.py --revoke https://example.com")
            return False

        self.record = record
        self.scope = authz.scope_for(record)
        self.http.scope = self.scope
        self.http.allow_private = self.scope.local

        info(f"Authorization: {record.summary()}")
        if not record.verified and not record.local:
            warn("Attestation only (not proof-verified). Re-run --authorize ... "
                 "--proof for a DNS/well-known challenge.")

        if not self.cfg.confirm_authorization:
            return True

        print()
        warn("AUTHORIZED TEST ONLY")
        print("Unauthorized use is illegal - see DISCLAIMER.md.")
        print(f"  Operator    : {record.operator}")
        if record.engagement:
            print(f"  Engagement  : {record.engagement}")
        print(f"  Attestation : {record.statement}")
        print(f"  Expires     : {record.expires_at}")
        answer = prompt("Type YES to confirm this scope:")
        if answer.strip().upper() != "YES":
            error("Authorization not reconfirmed. Aborting.")
            return False
        authz.log_scan_start(record, self.cfg.mode, self.aggressive)
        info("Authorization confirmed.")
        return True

    def authorization_summary(self) -> dict:
        """Authorization facts embedded in every generated report."""
        rec = self.record
        if rec is None:
            return {}
        return {
            "host": rec.host,
            "operator": rec.operator,
            "engagement": rec.engagement,
            "statement": rec.statement,
            "created_at": rec.created_at,
            "expires_at": rec.expires_at,
            "verified": rec.verified,
            "verified_at": rec.verified_at,
            "method": rec.method,
            "extra_hosts": rec.extra_hosts,
            "fingerprint": rec.fingerprint(),
            "signature": rec.signature,
            "scope_guard_blocked": self.http.blocked_count,
            "scope_guard_hosts": list(self.http.blocked_hosts),
        }

    def check_authorization(self) -> bool:
        """Re-verify the record without prompting (used before menu actions)."""
        try:
            record = authz.verify_record(
                self.cfg.target_url,
                require_proof=self.cfg.require_proof_of_control,
            )
        except authz.AuthorizationError as exc:
            error(str(exc))
            return False
        self.record = record
        self.scope = authz.scope_for(record)
        self.http.scope = self.scope
        self.http.allow_private = self.scope.local
        return True

    def validate_scope(self) -> bool:
        """Ensure an authorization scope is loaded and covers the target."""
        if not self.cfg.target_url:
            error("No target URL set.")
            return False
        if self.scope is None:
            error("No authorization scope loaded — refusing to scan.")
            return False
        host = normalize_host(self.cfg.target_url)
        if not self.scope.allows(host):
            error(f"Target '{host}' is outside the authorized scope "
                  f"({self.scope!r}).")
            return False
        info(f"Scope locked to {self.scope.apex}"
             + (" (+ subdomains)" if self.scope.allow_subdomains else ""))
        return True

    def _is_explicitly_in_scope(self) -> bool:
        host = normalize_host(self.cfg.target_url)
        return self.scope.allows(host) if self.scope else False

    def verify_ownership(self, token: str = "") -> bool:
        """Refuse to scan unless control of the target is proven.

        Accepts a token published as a DNS TXT record
        (``_autosecaudit.<domain>``) or at
        ``/.well-known/autosecaudit-verification.txt`` on the target origin.
        A record already proof-verified through ``--authorize ... --proof``
        is accepted without republishing anything.
        """
        if self.record is not None and self.record.verified:
            info("Ownership already verified in the authorization record "
                 f"({self.record.verified_at}).")
            return True
        verifier = OwnershipVerifier(
            self.cfg.target_url, token, timeout=self.cfg.timeout,
            logger=self.logger,
        )
        result = verifier.verify()
        if result.verified:
            info(f"Ownership verified via {result.method}: {result.detail}")
            self.logger.logger.info(
                f"ownership verified method={result.method} "
                f"target={self.cfg.target_url}")
            return True
        error("Ownership verification FAILED - no scan will be performed.")
        if result.detail:
            warn(result.detail)
        print(verification_instructions(self.cfg.target_url, token))
        self.logger.logger.warning(
            f"ownership verification failed: {result.detail}")
        return False

    def run(self) -> None:
        """Run the adaptive attack-engine scan."""
        if self.scope is None:
            error("No authorization scope loaded — refusing to scan.")
            return
        from modules.engine.graph import AttackGraph, classify_parameter
        from modules.engine.events import EventBus
        from modules.engine.rules import RulesEngine
        from modules.engine.queue import AttackQueue
        from modules.engine.chains import build_chains

        self.logger.start(self.cfg.target_url, self.cfg.mode)
        started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_time = time.monotonic()

        signal.signal(signal.SIGINT, self._handle_sigint)

        # Initialize dashboard
        self.dashboard.set_target(self.cfg.target_url, self.cfg.mode)

        info(f"Target accepted: {self.cfg.target_url}")
        info(f"Mode: {self.cfg.mode}")
        info(f"Scope validated")

        modules = filter_modules(
            resolve_modules_for_mode(self.cfg),
            self.cfg.only_modules, self.cfg.skip_modules,
        )

        # --- attack knowledge graph + event bus + rules ---
        host = urlparse(self.cfg.target_url).hostname or self.cfg.target_url
        self.graph = AttackGraph(root=host)
        self.events = EventBus()
        self.rules = RulesEngine(self.graph, self.events)
        self.queue = AttackQueue()

        # ---------- Phase 1: discovery + site OSINT ----------
        animate_discovery()
        if modules.get("discovery"):
            module_start("discovery")
            info("Starting discovery...")
            infra_mode = modules.get("infrastructure", False)
            disc = DiscoveryModule(
                self.http, self.logger, self.cfg.target_url,
                self.cfg, infrastructure_mode=bool(infra_mode),
            )
            disc.scan()
            self.discovery = disc.result
            module_done("discovery")
            info(f"Technologies discovered: {len(self.discovery.technologies)}")
            info(f"Endpoints discovered: {len(self.discovery.pages) + len(self.discovery.api_endpoints)}")
            info(f"Parameters discovered: {len(self.discovery.url_params)}")
            # Update dashboard
            self.dashboard.set_surface(
                endpoints=len(self.discovery.pages) + len(self.discovery.api_endpoints),
                parameters=len(self.discovery.url_params),
                techs=self.discovery.technologies,
            )
            # build the graph + events
            self.graph.ingest_discovery(self.discovery)
            self.events.publish_discovery_events(self.discovery)

            # --- red-team adaptive analysis ---
            adaptive = plan_adaptive_modules(self.discovery)
            if adaptive:
                info("Red-team adaptive engine: analyzing discovery...")
                summary = red_team_summary(self.discovery, adaptive)
                for line in summary.splitlines():
                    self.logger.logger.info(line)
                    info(f"  {line}")
                for mod_key in adaptive:
                    if self._module_allowed(mod_key):
                        modules[mod_key] = True

        if modules.get("siteinfo"):
            module_start("siteinfo")
            info("Gathering site OSINT (hosting, geolocation, domain age)...")
            mod = SiteInfoModule(self.http, self.logger, self.cfg.target_url, self.cfg)
            self.siteinfo = mod.info
            self.findings.extend(mod.scan())
            module_done("siteinfo")
            if self.siteinfo:
                info(f"Hosting: {self.siteinfo.isp or 'unknown'}")
                info(f"Location: {self.siteinfo.city or '?'}, {self.siteinfo.country or '?'}")
                info(f"Domain age: {self.siteinfo.days_since_created or '?'} days")

        if self._stop:
            self._finish(start_time, started_at)
            return

        # ---------- Phase 2: build the prioritized attack queue ----------
        animate_testing()
        self._build_queue(modules)

        # apply rules + parameter-class implications
        for mod_key, mult in self.rules.action_to_modules(
                self.rules.evaluate()).items():
            if not self._module_allowed(mod_key):
                continue
            self.queue.add(mod_key, relevance=mult,
                           impact=self.rules.impact_for(mod_key))
        for mod_key, mult in self.rules.implications_from_parameters().items():
            self.queue.boost(mod_key, mult)

        # Update dashboard queue
        self.dashboard.update_queue(self.queue.sorted())
        info("\n" + self.queue.render())

        # ---------- Phase 3: learning loop ----------
        max_iterations = 3
        for iteration in range(1, max_iterations + 1):
            if self._stop:
                break
            info(f"\n=== Learning iteration {iteration}/{max_iterations} ===")
            ran_any = False
            changed = False
            ran_groups: set = set()
            self.dashboard.set_iteration(iteration, max_iterations)
            self.dashboard.render_dashboard()
            for item in self.queue.sorted():
                if self._stop:
                    break
                key = item["module"]
                if key in ("discovery", "siteinfo", "exploit"):
                    continue
                # --only / --skip stay authoritative even when the rules
                # engine or the adaptive planner queued extra work.
                if not self._module_allowed(key):
                    continue
                # group module keys that share one runner (injection, headers/tls)
                if key in self._INJECTION_KEYS:
                    group = "injection"
                elif key in ("headers", "tls"):
                    group = "headers"
                elif key == "csrf":
                    group = "auth_session"
                else:
                    group = key
                if group in ran_groups:
                    continue
                if item.get("ran") and not item.get("rerun"):
                    continue
                item["rerun"] = False
                findings_before = len(self.findings)
                module_start(key)
                self.dashboard.module_started(key)
                self._run_module(key, modules)
                new_findings = len(self.findings) - findings_before
                module_done(key, new_findings)
                self.dashboard.module_finished(key)
                # Add findings to dashboard and print immediately
                for f in self.findings[findings_before:]:
                    self.dashboard.add_finding(f)
                    print_finding(f.severity.value, f.title)
                    if f.endpoint:
                        info(f"    Endpoint: {f.endpoint}")
                ran_groups.add(group)
                # mark every queue item in the same group as run
                for other in self.queue._items.values():
                    ok = other["module"]
                    other_group = ("injection" if ok in self._INJECTION_KEYS
                                   else "headers" if ok in ("headers", "tls")
                                   else "auth_session" if ok == "csrf" else ok)
                    if other_group == group:
                        other["ran"] = True
                item["ran"] = True
                ran_any = True
                if new_findings:
                    changed = True
                    for f in self.findings[findings_before:]:
                        self.graph.add_finding_node(f)
                        self.events.finding_event(f)

            # stop conditions
            if self._check_stop_conditions():
                warn("SCAN PAUSED — target returned an abnormal error rate.")
                warn("No further tests executed.")
                break

            # re-evaluate rules: new discoveries -> only *new* tests are added;
            # modules already executed this scan are never re-run (avoids loops)
            new_added = False
            for mod_key, mult in self.rules.action_to_modules(
                    self.rules.evaluate()).items():
                if mod_key in ("discovery", "siteinfo", "exploit"):
                    continue
                if mod_key not in self.queue.keys() and \
                        self._module_allowed(mod_key):
                    self.queue.add(mod_key, relevance=mult,
                                   impact=self.rules.impact_for(mod_key))
                    new_added = True

            if not changed and not new_added:
                break  # attack surface is stable

        # ---------- Phase 4: auto-exploitation pass ----------
        if modules.get("exploit"):
            info("\nAuto-exploitation: confirming findings with safe PoCs...")
            mod = ExploitModule(
                self.http, self.logger, self.cfg.target_url, self.cfg,
                discovery=self.discovery, findings=self.findings,
                brute_force=self.brute_force_enabled,
            )
            self.findings.extend(mod.scan())

        # ---------- attack chains ----------
        self.chains = build_chains(self.findings)
        if self.chains:
            info(f"\nIdentified {len(self.chains)} logical attack path(s):")
            for c in self.chains:
                info(f"  {c.overall_risk.value} risk path: " +
                     " -> ".join(f.title for f in c.findings[:4]))

        progress_bar(100)
        self._finish(start_time, started_at)

    # ------------------------------------------------------------------ engine helpers
    _INJECTION_KEYS = ("xss", "sqli", "nosqli", "command_injection",
                       "ldap_injection", "ssti", "xpath_injection",
                       "path_traversal")

    def _run_module(self, key: str, modules: dict) -> None:
        """Instantiate and run one detection module by key."""
        target = self.cfg.target_url
        simple = _SIMPLE_MODULES.get(key)
        if simple is not None:
            self.findings.extend(simple(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
            return
        if key in ("headers", "tls"):
            self.findings.extend(HeadersTlsModule(
                self.http, self.logger, target, self.cfg).scan())
        elif key in self._INJECTION_KEYS:
            self.findings.extend(InjectionModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "access_control":
            self.findings.extend(AccessControlModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key in ("csrf", "auth_session"):
            self.findings.extend(AuthSessionModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "api":
            self.findings.extend(ApiModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "files":
            self.findings.extend(FilesModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "infrastructure":
            self.findings.extend(InfrastructureModule(
                self.http, self.logger, target, self.cfg).scan())
        elif key == "cve":
            self.findings.extend(CveModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "waf":
            self.findings.extend(WafModule(
                self.http, self.logger, target, self.cfg).scan())
        elif key == "deps":
            self.findings.extend(DepsModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "ssrf":
            self.findings.extend(SsrfModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "xxe":
            self.findings.extend(XxeModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "redirect":
            self.findings.extend(OpenRedirectModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "graphql":
            self.findings.extend(GraphQLModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "websocket":
            self.findings.extend(WebSocketModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "jwt":
            self.findings.extend(JwtModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "cloud":
            self.findings.extend(CloudModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "business_logic":
            self.findings.extend(BusinessLogicModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "param_mining":
            self.findings.extend(ParamMiningModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "takeover":
            self.findings.extend(TakeoverModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "subdomains":
            self.findings.extend(SubdomainModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "csrf":
            self.findings.extend(CSRFModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "cors":
            self.findings.extend(CORSModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "cookies":
            self.findings.extend(CookieModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "clickjacking":
            self.findings.extend(ClickjackingModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "host_header":
            self.findings.extend(HostHeaderModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "cache":
            self.findings.extend(CacheModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "deserialization":
            self.findings.extend(DeserializationModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "prototype_pollution":
            self.findings.extend(PrototypePollutionModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "race_condition":
            self.findings.extend(RaceConditionModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "rate_limiting":
            self.findings.extend(RateLimitModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "info_disclosure":
            self.findings.extend(InfoDisclosureModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "secrets_exposure":
            self.findings.extend(SecretsExposureModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "http_smuggling":
            self.findings.extend(HTTPSmugglingModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "upload":
            self.findings.extend(UploadModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "oauth":
            self.findings.extend(OAuthModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "saml":
            self.findings.extend(SAMModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "http_methods":
            self.findings.extend(HTTPMethodsModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "mass_assignment":
            self.findings.extend(MassAssignmentModule(
                self.http, self.logger, target, self.cfg,
                discovery=self.discovery).scan())
        elif key == "ddos_protection":
            self.findings.extend(DdosProtectionModule(
                self.http, self.logger, target, self.cfg).scan())

    def _count_params(self, cls_name: str) -> int:
        from modules.engine.graph import classify_parameter
        return sum(1 for n in self.graph.nodes.values()
                   if n["type"] == "parameter"
                   and classify_parameter(n["label"]) == cls_name)

    def _surface_for(self, key: str) -> float:
        """How much attack surface the graph gives this module (0-1)."""
        if key in _NEW_MODULE_SURFACE:
            return _NEW_MODULE_SURFACE[key]
        g = self.graph
        base = 0.25
        if key in ("access_control", "api"):
            return min(1.0, base + (g.count_type("api") + self._count_params("id")) / 3.0)
        if key in ("ssrf", "redirect"):
            return min(1.0, base + self._count_params("url") / 2.0)
        if key in ("xss", "sqli"):
            return min(1.0, base + (self._count_params("search") + g.count_type("endpoint")) / 4.0)
        if key == "ssti":
            return min(1.0, base + self._count_params("template"))
        if key in ("auth_session", "jwt"):
            return min(1.0, base + (g.count_type("cookie") + self._count_params("auth")) / 2.0)
        if key == "deps":
            return min(1.0, base + g.count_type("file") / 4.0)
        if key == "business_logic":
            return min(1.0, base + self._count_params("numeric") / 2.0)
        if key == "graphql":
            return min(1.0, base + sum(
                1 for n in g.nodes.values()
                if n["type"] == "api" and "graphql" in n["label"].lower()))
        if key == "cloud":
            return min(1.0, base + sum(
                1 for t in g.tech_names()
                if any(c in t.lower() for c in ("aws", "azure", "gcp", "s3"))))
        if key == "files":
            return 0.8
        if key == "headers" or key == "tls" or key == "waf":
            return 0.9
        if key == "cve":
            return min(1.0, base + g.count_type("technology") / 3.0)
        if key == "takeover":
            return 0.4
        if key == "websocket":
            return min(1.0, base + g.count_type("file") / 6.0)
        if key == "csrf":
            return min(1.0, base + (g.count_type("cookie") + self._count_params("auth")) / 2.0)
        if key == "cors":
            return 0.7
        if key == "cookies":
            return min(1.0, base + g.count_type("cookie") / 3.0)
        if key == "clickjacking":
            return 0.6
        if key == "host_header":
            return 0.5
        if key == "cache":
            return 0.5
        if key == "deserialization":
            return min(1.0, base + self._count_params("auth") / 3.0)
        if key == "prototype_pollution":
            return min(1.0, base + g.count_type("file") / 5.0)
        if key == "race_condition":
            return min(1.0, base + self._count_params("numeric") / 3.0)
        if key == "rate_limiting":
            return 0.7
        if key == "info_disclosure":
            return 0.8
        if key == "secrets_exposure":
            return min(1.0, base + g.count_type("file") / 4.0)
        if key == "upload":
            return 0.4
        if key == "oauth":
            return 0.5
        if key == "saml":
            return 0.4
        if key == "http_methods":
            return 0.4
        if key == "mass_assignment":
            return min(1.0, base + g.count_type("api") / 3.0)
        if key == "ddos_protection":
            return 0.9  # always relevant — availability check
        return base

    def _module_allowed(self, key: str) -> bool:
        """``--only`` / ``--skip`` are binding for every code path."""
        if key == "discovery":
            return True
        if key in (self.cfg.skip_modules or []):
            return False
        only = self.cfg.only_modules or []
        return not only or key in only

    def _build_queue(self, modules: dict) -> None:
        """Populate the attack queue from the enabled module map."""
        for key, enabled in modules.items():
            if not enabled or key in ("discovery", "siteinfo", "exploit"):
                continue
            surf = self._surface_for(key)
            impact = self.rules.impact_for(key)
            self.queue.add(key, relevance=0.5, surface=surf,
                           confidence=0.6, impact=impact,
                           exploitability=0.6)

    def _check_stop_conditions(self) -> bool:
        """Return True if the scan should pause (safety)."""
        reqs = self.http.requests_count
        fails = self.http.failures_count
        if reqs >= 10 and fails / max(reqs, 1) > 0.5:
            self.logger.logger.warning(
                f"stop-condition: error rate {fails}/{reqs}")
            return True
        return False

    def _handle_sigint(self, signum, frame) -> None:
        warn("\nCTRL+C received — stopping after current module...")
        self._stop = True

    def _finish(self, start_time: float, started_at: str) -> None:
        duration = time.monotonic() - start_time
        finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # deduplicate findings by (title, endpoint, parameter)
        seen = set()
        unique: List[Finding] = []
        for f in self.findings:
            key = (f.title, f.endpoint, f.parameter)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique

        # Final dashboard render
        self.dashboard.render_dashboard()

        # print findings summary with validation status
        print()
        info("FINAL FINDINGS SUMMARY")
        info("-" * 40)
        for f in sorted(self.findings, key=lambda x: x.severity.weight, reverse=True):
            status = f.status
            color = {"CONFIRMED": "green", "VALIDATED": "green",
                     "DETECTED": "yellow", "POTENTIAL": "gray"}.get(status, "gray")
            from modules.ui import _wrap as _w
            sev = f.severity.value.upper()
            print(f"  {_w(sev.ljust(8), '')} {_w(f.title, 'bold')}  "
                  f"{_w(f'[{status}]', color)}  conf={f.confidence}%")

        if self.graph:
            info(f"Attack graph: {self.graph.node_count} nodes")

        # generate reports
        gen = ReportGenerator(self.cfg.output_dir)
        report_paths = []
        if self.cfg.formats_html:
            path = gen.generate_html(
                self.cfg.target_url, self.cfg.mode, duration,
                self.findings, self.discovery, self.siteinfo, started_at, finished_at,
                graph=self.graph, chains=self.chains,
                authorization=self.authorization_summary(),
            )
            report_paths.append(path)
        if self.cfg.formats_json:
            path = gen.generate_json(
                self.cfg.target_url, self.cfg.mode, duration,
                self.findings, self.discovery, self.siteinfo, started_at, finished_at,
                graph=self.graph, chains=self.chains,
                authorization=self.authorization_summary(),
            )
            report_paths.append(path)
        if self.cfg.formats_markdown:
            path = gen.generate_markdown(
                self.cfg.target_url, self.cfg.mode, duration,
                self.findings, self.discovery, self.siteinfo, started_at, finished_at,
                graph=self.graph, chains=self.chains,
                authorization=self.authorization_summary(),
            )
            report_paths.append(path)
        if self.cfg.formats_sarif:
            path = gen.generate_sarif(
                self.cfg.target_url, self.cfg.mode, duration,
                self.findings, self.discovery, self.siteinfo, started_at, finished_at,
                graph=self.graph, chains=self.chains,
                authorization=self.authorization_summary(),
            )
            report_paths.append(path)

        # Print final boxed summary with reports
        critical = sum(1 for f in self.findings
                       if f.severity == Severity.CRITICAL)
        high = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        print_run_summary(
            self.cfg.target_url, self.cfg.mode, len(self.findings),
            critical, high, duration, report_paths,
        )
        info(f"Log: {self.logger.log_path}")
        if self.http.blocked_count:
            warn(f"Scope guard refused {self.http.blocked_count} request(s): "
                 f"{', '.join(self.http.blocked_hosts[:5])}")
        if self.http.budget_exhausted:
            warn(f"Request budget reached ({self.http.max_requests}); the "
                 "scan stopped sending requests early.")

        # interactive post-scan menu (only when stdin is a real terminal)
        if self.cfg.interactive_menu and sys.stdin.isatty():
            try:
                from modules.menu import PostScanMenu
                PostScanMenu(self).render()
            except (KeyboardInterrupt, EOFError):
                info("Menu closed.")
            except Exception as exc:
                warn(f"Menu unavailable: {exc}")

        self.http.close()


def interactive_select_mode() -> str:
    """Show the CLI mode menu and return the chosen mode."""
    modes = ["quick", "standard", "deep", "infrastructure", "full"]
    labels = [
        "Quick        — fastest, safest checks only",
        "Standard     — balanced web checks",
        "Deep         — thorough, all injection vectors",
        "Infrastructure — ports & services on in-scope hosts",
        "Full Audit   — every module",
    ]
    chosen = prompt_options("Scan mode:", labels)
    # map label back to mode key
    return modes[labels.index(chosen)]


def _print_help() -> None:
    print("""Usage: py autosecaudit.py [URL] [OPTIONS]

Authorization (required, per host, signed and expiring):
  --authorize URL      Create/renew the authorization record for a target
  --operator NAME      Operator name stored in the record
  --engagement REF     Contract / ticket / permission reference (optional)
  --attest TEXT        Attestation: who owns the target or authorized the test
  --ttl-days N         Record lifetime, 1-365 days (default 30)
  --scope H1,H2        Extra exact hosts inside the same domain namespace
  --proof              Start a proof-of-control challenge (DNS TXT / well-known)
  --verify-control T   Verify a challenge token and mark the record verified
  --authz-list         List stored authorization records
  --revoke URL         Delete the record for a target

Scanning:
  URL|HOST|IP      Target (https://example.com, example.com, 192.0.2.10:8443)
  --mode MODE      Scan mode: quick, standard, deep, infrastructure, full
  --yes            Skip the interactive YES reconfirmation (the signed record
                   is still mandatory; there is no way to bypass it)
  --exploit        Auto-exploit: confirm each HIGH/CRITICAL finding with a safe PoC
  --aggressive     Explicit opt-in required for credential tests / load probes
  --brute-force    Controlled, rate-limited password test (needs --aggressive)
  --verify-ownership   Print an ownership token and where to publish it
  --require-proof      Abort unless ownership is proven before scanning
  --ownership-token T  Token published on the target (DNS TXT or well-known)
  --username USER      HTTP Basic auth username (authenticated scans)
  --password PASS      HTTP Basic auth password (prefer config.yaml)
  --cookie STR         Session cookie, e.g. "session=abc" (prefer config.yaml)
  --no-menu        Skip the interactive post-scan action menu (non-TTY friendly)

Selection & CI:
  --list-modules   Print every module with its category and safety class,
                   and whether it runs in the selected --mode
  --only MODS      Comma-separated modules to run (discovery always runs)
  --skip MODS      Comma-separated modules to skip
  --max-requests N Hard ceiling on outbound requests (0 = unlimited)
  --fail-on LEVEL  CI gate: exit 3 when a finding at or above LEVEL exists
                   (none, info, low, medium, high, critical)
  --baseline PATH  Diff against a previous JSON report; the gate then only
                   counts findings that are new since that baseline
  --dry-run        Print the scan plan (modules, gates, warnings) and exit
                   without sending a single request
  --help, -h       Show this help message

Examples:
  py autosecaudit.py --authorize https://staging.example.com --operator "Cam" \\
      --attest "I own staging.example.com and authorize this assessment"
  py autosecaudit.py staging.example.com --verify-ownership
  py autosecaudit.py staging.example.com --mode standard --yes
  py autosecaudit.py staging.example.com --require-proof \\
      --ownership-token autosecaudit-verify-... --yes
  py autosecaudit.py --authz-list

Note: You MUST own the target or hold explicit written permission to test it.
""")


def _opt(argv: list, name: str, default: str = "") -> str:
    """Value of ``--flag value`` or ``--flag=value`` (``default`` if absent)."""
    for i, arg in enumerate(argv):
        if arg == name and i + 1 < len(argv) and not argv[i + 1].startswith("--"):
            return argv[i + 1]
        if arg.startswith(name + "="):
            return arg.split("=", 1)[1].strip()
    return default


def _positionals(argv: list) -> list:
    """Positional arguments, skipping values that belong to known flags."""
    valued = {"--mode", "--operator", "--engagement", "--attest",
              "--ttl-days", "--scope", "--authorize", "--revoke",
              "--verify-control", "--ownership-token", "--username",
              "--password", "--cookie", "--only", "--skip",
              "--fail-on", "--max-requests", "--baseline"}
    out: list = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in valued:
            i += 2
            continue
        if not arg.startswith("-"):
            out.append(arg)
        i += 1
    return out


def _handle_authz_cli(argv: list) -> Optional[int]:
    """Handle --authorize / --revoke / --authz-list.

    Returns an exit code when one of those commands ran, otherwise ``None``.
    """
    if "--authz-list" in argv:
        records = authz.list_records()
        if not records:
            info("No authorization records stored.")
            return 0
        print()
        for rec in records:
            valid = rec.signature_valid() and not rec.expired()
            print(f"  [{'VALID' if valid else 'INVALID'}] {rec.summary()}")
            print(f"             {rec.statement}")
        print()
        return 0

    if "--revoke" in argv:
        target = _opt(argv, "--revoke")
        if not target:
            error("Usage: --revoke https://example.com")
            return 1
        authz.revoke(target, _opt(argv, "--operator"))
        info(f"Authorization revoked for {normalize_host(target)}.")
        return 0

    if "--authorize" not in argv:
        return None

    target = _opt(argv, "--authorize")
    if not target:
        target = prompt("Target to authorize (URL or host):")
    if not target:
        error("No target provided.")
        return 1

    operator = _opt(argv, "--operator")
    engagement = _opt(argv, "--engagement")
    statement = _opt(argv, "--attest")
    ttl = _opt(argv, "--ttl-days")
    extra = [h for h in _opt(argv, "--scope").split(",") if h.strip()]

    print()
    warn("AUTHORIZATION RECORD")
    print("  You are recording a declaration that you own the target or hold")
    print("  written permission to test it. It is stored locally, signed with a")
    print("  per-install key, and logged. Use --proof to prove domain control.")
    print()
    interactive = sys.stdin.isatty()
    try:
        if not operator:
            if not interactive:
                error("--operator is required in non-interactive mode.")
                return 1
            operator = prompt("Your name / operator:")
        # engagement is optional: never block a scripted authorization on it
        if not engagement and interactive:
            engagement = prompt(
                "Engagement or permission reference (optional):")
        if not statement:
            if not interactive:
                error("--attest is required in non-interactive mode.")
                return 1
            statement = prompt(
                "Attestation (who owns it / who authorized the test):")
    except (EOFError, KeyboardInterrupt):
        error("Authorization cancelled.")
        return 1

    try:
        record = authz.authorize(
            target, operator, statement,
            engagement=engagement,
            ttl_days=int(ttl) if ttl.isdigit() else authz.DEFAULT_TTL_DAYS,
            extra_hosts=extra,
        )
    except authz.AuthorizationError as exc:
        error(str(exc))
        return 1

    info(f"Authorization recorded: {record.summary()}")
    info(f"Stored in {authz.record_path(record.host)}")

    if "--proof" in argv:
        token, instructions = authz.create_challenge(record.host)
        print()
        info("Proof-of-control challenge")
        print(instructions)
        supplied = _opt(argv, "--verify-control")
        if supplied:
            if authz.verify_control(record.host, supplied):
                info("Control verified — record marked verified.")
            else:
                warn("Verification failed: token not found yet "
                     "(DNS propagation can take a few minutes).")
    return 0


def main(argv: list | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    # In a frozen build, keep reports/, logs/ and authorizations/ next to the
    # executable (the one-file extraction directory is temporary).
    prepare_environment()
    print_banner()

    # help flag
    if "--help" in argv or "-h" in argv:
        _print_help()
        return 0

    authz_exit = _handle_authz_cli(argv)
    if authz_exit is not None:
        return authz_exit

    cfg = load_config()

    # module inventory — no network, no authorization record needed
    if "--list-modules" in argv:
        cfg.mode = (_opt(argv, "--mode") or cfg.mode).strip().lower()
        print()
        info(f"Module inventory (mode: {cfg.mode})")
        print(describe_modules(resolve_modules_for_mode(cfg)))
        print()
        return 0

    # parse flags
    skip_prompt = "--yes" in argv
    exploit_enabled = "--exploit" in argv
    brute_force_enabled = "--brute-force" in argv
    aggressive = "--aggressive" in argv
    verify_ownership_flag = "--verify-ownership" in argv
    require_proof_flag = "--require-proof" in argv
    ownership_token = _opt(argv, "--ownership-token")
    cli_username = _opt(argv, "--username")
    cli_password = _opt(argv, "--password")
    cli_cookie = _opt(argv, "--cookie")
    if cli_username:
        cfg.auth_username = cli_username
    if cli_password:
        cfg.auth_password = cli_password
    if cli_cookie:
        cfg.auth_cookie = cli_cookie
    if cli_password or cli_cookie:
        warn("Credentials on the command line are visible in shell history; "
             "prefer target.auth in config.yaml.")
    # post-scan interactive menu (default on for TTY; disable with --no-menu)
    cfg.interactive_menu = "--no-menu" not in argv
    positionals = _positionals(argv)

    # module selection, request budget and CI gate
    only_opt = _opt(argv, "--only")
    if only_opt:
        cfg.only_modules = [m.strip() for m in only_opt.split(",") if m.strip()]
    skip_opt = _opt(argv, "--skip")
    if skip_opt:
        cfg.skip_modules = [m.strip() for m in skip_opt.split(",") if m.strip()]
    max_requests_opt = _opt(argv, "--max-requests")
    if max_requests_opt:
        if not max_requests_opt.isdigit():
            error("--max-requests expects a non-negative integer.")
            return 1
        cfg.max_requests = int(max_requests_opt)
    fail_on = (_opt(argv, "--fail-on") or "none").strip().lower()
    if fail_on not in VALID_FAIL_ON:
        error("--fail-on expects one of: " + ", ".join(VALID_FAIL_ON))
        return 1
    try:
        # validate names early, before any scan work starts
        filter_modules({}, cfg.only_modules, cfg.skip_modules)
    except UnknownModule as exc:
        error(str(exc))
        return 1

    if brute_force_enabled and not aggressive:
        error("--brute-force requires --aggressive (explicit, audited opt-in).")
        return 1

    # allow CLI args: autosecaudit.py <target> [--mode X] [--yes]
    if positionals:
        cfg.target_url = normalize_target(positionals[0])
    if "--mode" in argv:
        idx = argv.index("--mode")
        if idx + 1 < len(argv):
            cfg.mode = argv[idx + 1].lower()

    # dry run: show exactly what would run, offline, before any prompt
    if "--dry-run" in argv:
        modules = filter_modules(
            resolve_modules_for_mode(cfg),
            cfg.only_modules, cfg.skip_modules,
        )
        record = None
        if cfg.target_url:
            try:
                record = authz.verify_record(
                    cfg.target_url,
                    require_proof=cfg.require_proof_of_control,
                )
            except authz.AuthorizationError:
                record = None
        print()
        print(render_plan(build_plan(cfg, modules, record)))
        return 0

    # interactive target entry if not provided
    if not cfg.target_url:
        print()
        target = prompt("Target URL / IP :")
        if not target:
            error("No target provided. Exiting.")
            return 1
        cfg.target_url = normalize_target(target)

    # proof-of-ownership helper: print setup steps, or verify one token
    if verify_ownership_flag:
        if not ownership_token:
            token = generate_token()
            print(verification_instructions(cfg.target_url, token))
            info("Publish the token above, then re-run with "
                 "--require-proof --ownership-token <token>.")
            return 0
        result = OwnershipVerifier(
            cfg.target_url, ownership_token, timeout=cfg.timeout
        ).verify()
        if result.verified:
            info(f"Ownership verified via {result.method}: {result.detail}")
            return 0
        error("Ownership verification failed.")
        if result.detail:
            warn(result.detail)
        print(verification_instructions(cfg.target_url, ownership_token))
        return 1

    # interactive mode selection if running interactively
    if "--mode" not in argv:
        print()
        cfg.mode = interactive_select_mode()

    scanner = Scanner(cfg)
    scanner.aggressive = aggressive

    # enable siteinfo / exploit via flags (config flags can only disable)
    if exploit_enabled or brute_force_enabled:
        cfg.modules["exploit"] = True
        cfg.modules["siteinfo"] = True
        if brute_force_enabled:
            cfg.brute_force = True
            scanner.brute_force_enabled = True

    # authorization check — a signed record is mandatory, --yes only skips
    # the interactive reconfirmation
    if skip_prompt:
        cfg.confirm_authorization = False
        info("--yes: interactive reconfirmation skipped; the signed "
             "authorization record is still required.")
    if not scanner.confirm_authorization():
        return 1
    if not scanner.validate_scope():
        return 1

    # proof-of-ownership gate (config flag or --require-proof). An
    # authorization record already proof-verified satisfies it.
    token = ownership_token or cfg.ownership_token
    require_proof = require_proof_flag or cfg.require_ownership_proof
    record_verified = bool(scanner.record and scanner.record.verified)
    if require_proof and not token and not record_verified:
        if sys.stdin.isatty() and not skip_prompt:
            print()
            info("This target requires proof of ownership.")
            token = prompt("Ownership verification token:").strip()
    if (require_proof or token) and not record_verified:
        if not token:
            error("Ownership proof is required but no token is configured.")
            info("Run: python3 autosecaudit.py <target> --verify-ownership")
            info("Or verify it once with: --authorize <target> --proof")
            return 1
        if not scanner.verify_ownership(token):
            return 1

    if aggressive:
        warn("AGGRESSIVE mode enabled — credential tests and load probes "
             "are logged in the audit trail.")

    try:
        scanner.run()
    except Exception as exc:
        error(f"Scan failed: {exc}")
        scanner.logger.error(str(exc))
        return 2

    # optional baseline diff: the gate only counts findings that are new
    # since the reference report, so a known backlog does not block CI.
    gate_findings = scanner.findings
    baseline = _opt(argv, "--baseline") or cfg.baseline_path
    if baseline:
        try:
            items = load_baseline(baseline)
        except BaselineError as exc:
            error(f"Baseline: {exc}")
            return 1
        diff = compare_baseline(scanner.findings, items)
        known_fingerprints = set()
        for item in items:
            known_fingerprints.add(
                str(item.get("fingerprint") or finding_fingerprint(item)))
        gate_findings = [
            f for f in scanner.findings
            if finding_fingerprint(f) not in known_fingerprints
        ]
        print()
        info(f"Baseline {baseline}: {diff.summary()}")
        for f in gate_findings[:10]:
            warn(f"  NEW    {f.severity.value:<8} {f.title}")
        for item in diff.resolved[:10]:
            info(f"  FIXED  {str(item.get('severity', '?')):<8} "
                 f"{item.get('title', '?')}")

    gate = exit_code_for(gate_findings, fail_on)
    if fail_on != "none":
        scope_note = " (new vs baseline)" if baseline else ""
        info(f"CI gate (--fail-on {fail_on}{scope_note}): "
             + ("FAIL" if gate else "pass"))
    return gate


if __name__ == "__main__":
    sys.exit(main())
