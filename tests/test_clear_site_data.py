"""Tests for the Clear-Site-Data logout module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.clear_site_data import ClearSiteDataModule
from modules.reporting.models import Severity


class FakeResponse:
    def __init__(self, status=200, body="", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}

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


class FakeDiscovery:
    def __init__(self, pages=None, api_endpoints=None):
        self.pages = pages or []
        self.api_endpoints = api_endpoints or []


class TestClearSiteData(unittest.TestCase):
    def test_logout_without_header_is_reported(self):
        http = FakeHttp(FakeResponse(status=200, body="<h1>Bye</h1>"))
        discovery = FakeDiscovery(pages=["https://example.com/logout"])
        findings = ClearSiteDataModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertEqual(findings[0].cwe, "CWE-613")
        self.assertIn("/logout", findings[0].endpoint)

    def test_logout_with_header_produces_no_findings(self):
        http = FakeHttp(FakeResponse(headers={
            "Clear-Site-Data": '"cache", "cookies", "storage"',
        }))
        discovery = FakeDiscovery(pages=["/signout"])
        findings = ClearSiteDataModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(findings, [])

    def test_no_discovery_sends_no_request(self):
        http = FakeHttp(FakeResponse())
        findings = ClearSiteDataModule(
            http, None, "https://example.com", discovery=None).scan()
        self.assertEqual(findings, [])
        self.assertEqual(http.calls, [])

    def test_no_logout_page_sends_no_request(self):
        http = FakeHttp(FakeResponse())
        discovery = FakeDiscovery(pages=["/about", "/pricing"])
        findings = ClearSiteDataModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(findings, [])
        self.assertEqual(http.calls, [])

    def test_api_endpoint_is_used_when_page_is_absent(self):
        http = FakeHttp(FakeResponse(status=204))
        discovery = FakeDiscovery(api_endpoints=["/api/v1/logout"])
        findings = ClearSiteDataModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("/api/v1/logout", findings[0].endpoint)

    def test_unreachable_target_produces_no_findings(self):
        http = FakeHttp(None)
        discovery = FakeDiscovery(pages=["/logout"])
        findings = ClearSiteDataModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
