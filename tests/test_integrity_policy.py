"""Tests for the Integrity-Policy module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.integrity_policy import IntegrityPolicyModule
from modules.reporting.models import Severity


class FakeResponse:
    def __init__(self, headers=None):
        self.status = 200
        self.body = "<html></html>"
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


class TestIntegrityPolicy(unittest.TestCase):
    def test_missing_policy_is_informational(self):
        module = IntegrityPolicyModule(FakeHttp(FakeResponse()), None,
                                       "https://example.com")
        findings = module.scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)
        self.assertEqual(findings[0].cwe, "CWE-353")

    def test_integrity_policy_header_silences(self):
        response = FakeResponse(headers={
            "Integrity-Policy": "blocked-destinations=(script style)",
        })
        module = IntegrityPolicyModule(FakeHttp(response), None,
                                       "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_require_sri_csp_silences(self):
        response = FakeResponse(headers={
            "Content-Security-Policy": "require-sri-for script style",
        })
        module = IntegrityPolicyModule(FakeHttp(response), None,
                                       "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_unreachable_target_is_silent(self):
        module = IntegrityPolicyModule(FakeHttp(None), None,
                                       "https://example.com")
        self.assertEqual(module.scan(), [])


if __name__ == "__main__":
    unittest.main()
