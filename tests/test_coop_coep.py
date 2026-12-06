"""Tests for the COOP/COEP/CORP header module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.coop_coep import CoopCoepModule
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


class TestCoopCoep(unittest.TestCase):
    def test_missing_headers_are_reported(self):
        module = CoopCoepModule(FakeHttp(FakeResponse()), None, "https://example.com")
        findings = module.scan()
        titles = [f.title.lower() for f in findings]
        self.assertEqual(len(findings), 3)
        self.assertTrue(any("coop" in title for title in titles))
        self.assertTrue(any("coep" in title for title in titles))
        self.assertTrue(any(f.severity == Severity.INFO for f in findings))

    def test_strong_headers_produce_no_findings(self):
        response = FakeResponse(headers={
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Resource-Policy": "same-origin",
        })
        module = CoopCoepModule(FakeHttp(response), None, "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_unreachable_target_produces_no_findings(self):
        module = CoopCoepModule(FakeHttp(None), None, "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_unsafe_none_coop_is_reported(self):
        response = FakeResponse(headers={
            "Cross-Origin-Opener-Policy": "unsafe-none",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Resource-Policy": "same-origin",
        })
        module = CoopCoepModule(FakeHttp(response), None, "https://example.com")
        findings = module.scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)


if __name__ == "__main__":
    unittest.main()
