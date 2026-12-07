"""Tests for the Permissions-Policy header module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.permissions_policy import PermissionsPolicyModule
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
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.response


class TestPermissionsPolicy(unittest.TestCase):
    def test_missing_header_is_reported(self):
        module = PermissionsPolicyModule(
            FakeHttp(FakeResponse()), None, "https://example.com")
        findings = module.scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertEqual(findings[0].module, "permissions_policy")
        self.assertEqual(findings[0].cwe, "CWE-693")
        self.assertIn("Permissions-Policy", findings[0].evidence)

    def test_restrictive_policy_produces_no_findings(self):
        response = FakeResponse(headers={
            "Permissions-Policy": (
                "geolocation=(), camera=(), microphone=(), payment=(), usb=()"),
        })
        module = PermissionsPolicyModule(
            FakeHttp(response), None, "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_self_only_policy_produces_no_findings(self):
        response = FakeResponse(headers={
            "Permissions-Policy": "camera=(self), microphone=(self)",
        })
        module = PermissionsPolicyModule(
            FakeHttp(response), None, "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_wildcard_grant_is_medium(self):
        response = FakeResponse(headers={
            "Permissions-Policy": "camera=*, microphone=(self)",
        })
        module = PermissionsPolicyModule(
            FakeHttp(response), None, "https://example.com")
        findings = module.scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertIn("camera", findings[0].description)

    def test_several_wildcards_are_aggregated(self):
        response = FakeResponse(headers={
            "Permissions-Policy": "camera=*, geolocation=*, usb=()",
        })
        findings = PermissionsPolicyModule(
            FakeHttp(response), None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("camera", findings[0].description)
        self.assertIn("geolocation", findings[0].description)
        self.assertNotIn("usb", findings[0].description)

    def test_quoted_wildcard_is_detected(self):
        response = FakeResponse(headers={
            "Permissions-Policy": 'camera=("self" "*")',
        })
        findings = PermissionsPolicyModule(
            FakeHttp(response), None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)

    def test_unreachable_target_produces_no_findings(self):
        module = PermissionsPolicyModule(
            FakeHttp(None), None, "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_only_one_request_is_sent(self):
        http = FakeHttp(FakeResponse())
        PermissionsPolicyModule(http, None, "https://example.com").scan()
        self.assertEqual(http.calls, ["https://example.com/"])

    def test_evidence_is_truncated(self):
        response = FakeResponse(headers={
            "Permissions-Policy": "camera=*" + " " * 400,
        })
        findings = PermissionsPolicyModule(
            FakeHttp(response), None, "https://example.com").scan()
        self.assertTrue(len(findings[0].evidence) <= 220)

    def test_title_is_stable(self):
        module = PermissionsPolicyModule(
            FakeHttp(FakeResponse()), None, "https://example.com")
        self.assertEqual(
            module.scan()[0].title,
            "Permissions-Policy header missing",
        )


if __name__ == "__main__":
    unittest.main()
