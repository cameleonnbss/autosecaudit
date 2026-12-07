"""Tests for the PWA manifest module (offline)."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.pwa_manifest import PwaManifestModule
from modules.reporting.models import Severity


class FakeResponse:
    def __init__(self, status=200, body="", headers=None):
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
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.routes.get(url)


def _manifest(**fields):
    return FakeResponse(body=json.dumps(fields))


class TestPwaManifest(unittest.TestCase):
    def _module(self, routes):
        return PwaManifestModule(FakeHttp(routes), None, "https://example.com")

    def test_safe_manifest_has_no_findings(self):
        routes = {
            "https://example.com/manifest.json": _manifest(
                scope="/app/", start_url="/app/"),
        }
        self.assertEqual(self._module(routes).scan(), [])

    def test_scope_escape_is_medium(self):
        routes = {
            "https://example.com/manifest.json": _manifest(
                scope="https://cdn.example.net/", start_url="/"),
        }
        findings = self._module(routes).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertIn("escapes", findings[0].title)

    def test_wildcard_scope_is_reported(self):
        routes = {
            "https://example.com/manifest.json": _manifest(scope="*",
                                                           start_url="/"),
        }
        findings = self._module(routes).scan()
        self.assertTrue(any("escapes" in f.title for f in findings))

    def test_http_start_url_is_low(self):
        routes = {
            "https://example.com/manifest.json": _manifest(
                scope="/", start_url="http://example.com/app"),
        }
        findings = self._module(routes).scan()
        self.assertTrue(any(f.severity == Severity.LOW for f in findings))

    def test_missing_start_url_is_info(self):
        routes = {"https://example.com/manifest.json": _manifest(scope="/")}
        findings = self._module(routes).scan()
        self.assertTrue(any(f.severity == Severity.INFO for f in findings))

    def test_webmanifest_fallback(self):
        routes = {
            "https://example.com/manifest.json": FakeResponse(status=404),
            "https://example.com/site.webmanifest": _manifest(
                scope="/", start_url="/"),
        }
        self.assertEqual(self._module(routes).scan(), [])

    def test_no_manifest_is_silent(self):
        self.assertEqual(self._module({}).scan(), [])

    def test_invalid_json_is_silent(self):
        routes = {
            "https://example.com/manifest.json": FakeResponse(
                body="<html>not json</html>"),
        }
        self.assertEqual(self._module(routes).scan(), [])

    def test_non_object_manifest_is_silent(self):
        routes = {
            "https://example.com/manifest.json": FakeResponse(body="[1, 2]"),
        }
        self.assertEqual(self._module(routes).scan(), [])


if __name__ == "__main__":
    unittest.main()
