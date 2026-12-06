"""Tests for the DNS security module (offline)."""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.dns_security import DnsSecurityModule


class TestDnsSecurity(unittest.TestCase):
    def _module(self, target="https://example.com"):
        return DnsSecurityModule(MagicMock(), MagicMock(), target)

    @patch("dns.resolver.resolve")
    def test_ip_target_skips_dns(self, mock_resolve):
        findings = self._module("https://192.0.2.10").scan()
        self.assertEqual(findings, [])
        mock_resolve.assert_not_called()

    @patch("dns.resolver.resolve")
    def test_missing_records_are_reported(self, mock_resolve):
        import dns.resolver
        mock_resolve.side_effect = dns.resolver.NXDOMAIN

        findings = self._module().scan()
        titles = [f.title for f in findings]
        self.assertEqual(len(findings), 4)
        self.assertIn("No CAA record published", titles)
        self.assertIn("DNSSEC not enabled", titles)
        self.assertIn("MTA-STS policy not published", titles)
        self.assertIn("SMTP TLS reporting not configured", titles)
        self.assertTrue(all(f.module == "dns_security" for f in findings))

    @patch("dns.resolver.resolve")
    def test_present_records_produce_no_findings(self, mock_resolve):
        mock_resolve.return_value = [object()]
        self.assertEqual(self._module().scan(), [])

    @patch("dns.resolver.resolve")
    def test_resolver_errors_are_not_findings(self, mock_resolve):
        # A timeout or missing nameserver is not evidence of a missing record.
        mock_resolve.side_effect = RuntimeError("timeout")
        self.assertEqual(self._module().scan(), [])

    @patch("dns.resolver.resolve")
    def test_caa_check_queries_the_domain(self, mock_resolve):
        mock_resolve.return_value = [object()]
        self._module().scan()
        queried = {call.args[0] for call in mock_resolve.call_args_list}
        self.assertIn("example.com", queried)
        self.assertIn("_mta-sts.example.com", queried)
        self.assertIn("_smtp._tls.example.com", queried)


if __name__ == "__main__":
    unittest.main()
