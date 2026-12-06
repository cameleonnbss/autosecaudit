"""DNS security posture checks (read-only).

Looks at records that harden a domain's DNS and email transport:

- CAA (which CAs may issue certificates)
- DNSSEC (DNSKEY present)
- MTA-STS policy announcement (TXT at ``_mta-sts``)
- SMTP TLS reporting (TXT at ``_smtp._tls``)

Only DNS queries are performed; nothing is sent to the target itself.
"""
from __future__ import annotations

import ipaddress
from typing import List, Tuple
from urllib.parse import urlparse

from modules.base import BaseModule
from modules.reporting.models import Finding, Severity


class DnsSecurityModule(BaseModule):
    """Report missing DNS-level hardening records."""

    name = "dns_security"

    def __init__(self, http, logger, target, config=None, discovery=None):
        super().__init__(http, logger, target, config)
        self.discovery = discovery

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        try:
            host = urlparse(self.target).hostname or ""
        except Exception:
            return findings
        if not host or self._is_ip(host):
            return findings

        try:
            findings.extend(self._check_caa(host))
            findings.extend(self._check_dnssec(host))
            findings.extend(self._check_mta_sts(host))
            findings.extend(self._check_tls_rpt(host))
        except Exception:
            # A DNS module must never break the scan.
            return findings
        return findings

    # ------------------------------------------------------------ helpers
    @staticmethod
    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host.strip("[]"))
            return True
        except ValueError:
            return False

    @staticmethod
    def _resolve(name: str, rtype: str) -> Tuple[List, str]:
        """Resolve *name*; return (answers, status).

        status is ``ok`` (records found), ``absent`` (NXDOMAIN/NoAnswer) or
        ``error`` (timeout, no nameserver...). Only ``absent`` is evidence
        that a record is really missing.
        """
        try:
            import dns.resolver
        except Exception:
            return [], "error"
        try:
            answers = dns.resolver.resolve(name, rtype)
            return list(answers), "ok"
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return [], "absent"
        except Exception:
            return [], "error"

    def _finding(self, title: str, severity: Severity, host: str,
                 description: str, evidence: str, recommendation: str,
                 confidence: int = 75) -> Finding:
        return Finding(
            title=title,
            severity=severity,
            confidence=confidence,
            target=self.target,
            endpoint=host,
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            module=self.name,
        )

    # ------------------------------------------------------------- checks
    def _check_caa(self, host: str) -> List[Finding]:
        answers, status = self._resolve(host, "CAA")
        if status != "absent":
            return []
        return [self._finding(
            "No CAA record published",
            Severity.LOW,
            host,
            "The domain publishes no CAA record, so any public CA may "
            "issue a certificate for it.",
            f"No CAA RRset for {host}",
            "Publish CAA records listing the certificate authorities you use "
            "(for example: 0 issue \"letsencrypt.org\").",
        )]

    def _check_dnssec(self, host: str) -> List[Finding]:
        answers, status = self._resolve(host, "DNSKEY")
        if status != "absent":
            return []
        return [self._finding(
            "DNSSEC not enabled",
            Severity.INFO,
            host,
            "No DNSKEY record was found, so responses for this zone are not "
            "cryptographically signed.",
            f"No DNSKEY RRset for {host}",
            "Enable DNSSEC at the registrar and publish a DS record at the "
            "parent zone.",
            confidence=70,
        )]

    def _check_mta_sts(self, host: str) -> List[Finding]:
        name = "_mta-sts." + host
        answers, status = self._resolve(name, "TXT")
        if status != "absent":
            return []
        return [self._finding(
            "MTA-STS policy not published",
            Severity.INFO,
            name,
            "No MTA-STS TXT record was found; inbound SMTP can be downgraded "
            "to plaintext by an active attacker.",
            f"No TXT record at {name}",
            "Publish an MTA-STS TXT record (v=STSv1; id=...) and serve the "
            "policy at https://mta-sts.<domain>/.well-known/mta-sts.txt.",
            confidence=70,
        )]

    def _check_tls_rpt(self, host: str) -> List[Finding]:
        name = "_smtp._tls." + host
        answers, status = self._resolve(name, "TXT")
        if status != "absent":
            return []
        return [self._finding(
            "SMTP TLS reporting not configured",
            Severity.INFO,
            name,
            "No TLS-RPT record was found; SMTP TLS failures are not reported "
            "to an address you control.",
            f"No TXT record at {name}",
            "Publish a TLS-RPT TXT record (v=TLSRPTv1; rua=mailto:...).",
            confidence=70,
        )]
