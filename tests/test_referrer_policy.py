"""Tests for the Referrer-Policy header module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.referrer_policy import ReferrerPolicyModule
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


class TestReferrerPolicy(unittest.TestCase):
    def test_missing_header_is_reported(self):
        findings = ReferrerPolicyModule(
            FakeHttp(FakeResponse()), None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertEqual(findings[0].module, "referrer_policy")
        self.assertEqual(findings[0].cwe, "CWE-200")

    def test_strict_policy_produces_no_findings(self):
        response = FakeResponse(headers={
            "Referrer-Policy": "strict-origin-when-cross-origin",
        })
        self.assertEqual(
            ReferrerPolicyModule(
                FakeHttp(response), None, "https://example.com").scan(),
            [],
        )

    def test_no_referrer_produces_no_findings(self):
        response = FakeResponse(headers={"Referrer-Policy": "no-referrer"})
        self.assertEqual(
            ReferrerPolicyModule(
                FakeHttp(response), None, "https://example.com").scan(),
            [],
        )

    def test_unsafe_url_is_medium(self):
        response = FakeResponse(headers={"Referrer-Policy": "unsafe-url"})
        findings = ReferrerPolicyModule(
            FakeHttp(response), None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertIn("unsafe-url", findings[0].evidence)

    def test_first_token_of_a_list_is_evaluated(self):
        response = FakeResponse(headers={
            "Referrer-Policy": "unsafe-url, no-referrer",
        })
        findings = ReferrerPolicyModule(
            FakeHttp(response), None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_no_referrer_when_downgrade_is_low(self):
        response = FakeResponse(headers={
            "Referrer-Policy": "no-referrer-when-downgrade",
        })
        findings = ReferrerPolicyModule(
            FakeHttp(response), None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_unreachable_target_produces_no_findings(self):
        self.assertEqual(
            ReferrerPolicyModule(
                FakeHttp(None), None, "https://example.com").scan(),
            [],
        )

    def test_title_is_stable(self):
        module = ReferrerPolicyModule(
            FakeHttp(FakeResponse()), None, "https://example.com")
        self.assertEqual(
            module.scan()[0].title,
            "Referrer-Policy header missing",
        )


if __name__ == "__main__":
    unittest.main()
