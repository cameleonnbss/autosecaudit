"""Tests for the CSP quality module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.csp_quality import CspQualityModule
from modules.reporting.models import Severity


class FakeResponse:
    def __init__(self, status=200, body="<html></html>", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.final_url = "https://example.com/"

    def header(self, name, default=""):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


class FakeHttp:
    def __init__(self, response):
        self.response = response

    def get(self, url, **kwargs):
        return self.response


class TestCspQuality(unittest.TestCase):
    def test_parse_directives(self):
        parsed = CspQualityModule.parse_directives(
            "default-src 'self'; script-src 'self' cdn.example.com")
        self.assertEqual(parsed["default-src"], ["'self'"])
        self.assertEqual(parsed["script-src"], ["'self'", "cdn.example.com"])

    def test_absent_policy_is_ignored(self):
        module = CspQualityModule(FakeHttp(FakeResponse()), None,
                                  "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_weak_policy_is_flagged(self):
        response = FakeResponse(headers={
            "Content-Security-Policy":
                "script-src 'self' 'unsafe-inline' 'unsafe-eval' *",
        })
        module = CspQualityModule(FakeHttp(response), None, "https://example.com")
        findings = module.scan()
        titles = " ".join(f.title.lower() for f in findings)
        self.assertIn("unsafe-inline", titles)
        self.assertIn("unsafe-eval", titles)
        self.assertIn("wildcard", titles)
        missing = [f for f in findings if f.severity == Severity.INFO]
        self.assertEqual(len(missing), 1)

    def test_hardened_policy_produces_no_findings(self):
        response = FakeResponse(headers={
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; object-src 'none'; "
                "base-uri 'self'; frame-ancestors 'none'"
            ),
        })
        module = CspQualityModule(FakeHttp(response), None, "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_report_only_policy_is_analysed(self):
        response = FakeResponse(headers={
            "Content-Security-Policy-Report-Only": "script-src *",
        })
        module = CspQualityModule(FakeHttp(response), None, "https://example.com")
        self.assertTrue(any("wildcard" in f.title.lower()
                            for f in module.scan()))


if __name__ == "__main__":
    unittest.main()
