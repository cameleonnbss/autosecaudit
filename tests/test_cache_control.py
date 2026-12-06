"""Tests for the Cache-Control module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.cache_control import CacheControlModule
from modules.reporting.models import Severity


class FakeResponse:
    def __init__(self, status=200, body="<html><body>hi</body></html>",
                 headers=None):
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
    def __init__(self, responses):
        self.responses = responses
        self.requested = []

    def get(self, url, **kwargs):
        self.requested.append(url)
        return self.responses.get(url)


class FakeDiscovery:
    def __init__(self, pages):
        self.pages = pages


class TestCacheControl(unittest.TestCase):
    def test_cacheable_html_is_reported(self):
        http = FakeHttp({
            "https://example.com/": FakeResponse(
                headers={"Content-Type": "text/html"}),
        })
        findings = CacheControlModule(http, None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertIn("https://example.com/", findings[0].evidence)

    def test_no_store_is_not_reported(self):
        http = FakeHttp({
            "https://example.com/": FakeResponse(headers={
                "Content-Type": "text/html",
                "Cache-Control": "no-store, private",
            }),
        })
        self.assertEqual(
            CacheControlModule(http, None, "https://example.com").scan(), [])

    def test_static_assets_are_ignored(self):
        http = FakeHttp({
            "https://example.com/": FakeResponse(
                headers={"Content-Type": "text/css"}, body="body{}"),
        })
        self.assertEqual(
            CacheControlModule(http, None, "https://example.com").scan(), [])

    def test_discovered_pages_are_checked(self):
        http = FakeHttp({
            "https://example.com/": FakeResponse(
                headers={"Content-Type": "text/html",
                         "Cache-Control": "no-store"}),
            "https://example.com/login": FakeResponse(
                headers={"Content-Type": "text/html"}),
        })
        discovery = FakeDiscovery(["https://example.com/login"])
        findings = CacheControlModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("https://example.com/login", findings[0].evidence)

    def test_unreachable_page_is_skipped(self):
        http = FakeHttp({})
        self.assertEqual(
            CacheControlModule(http, None, "https://example.com").scan(), [])


if __name__ == "__main__":
    unittest.main()
