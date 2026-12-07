"""Tests for the obsolete / legacy security headers module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.obsolete_headers import ObsoleteHeadersModule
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
    def __init__(self, response=None, raises=False):
        self.response = response
        self.raises = raises
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        if self.raises:
            raise RuntimeError("network down")
        return self.response


def _module(response=None, raises=False):
    return ObsoleteHeadersModule(FakeHttp(response, raises), None,
                                 "https://example.com")


class TestObsoleteHeaders(unittest.TestCase):
    def test_clean_response_produces_no_findings(self):
        response = FakeResponse(headers={"Content-Type": "text/html"})
        self.assertEqual(_module(response).scan(), [])

    def test_enabled_xss_filter_is_medium(self):
        response = FakeResponse(headers={
            "X-XSS-Protection": "1; mode=block",
        })
        findings = _module(response).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertEqual(findings[0].cwe, "CWE-79")

    def test_disabled_xss_filter_is_info(self):
        response = FakeResponse(headers={"X-XSS-Protection": "0"})
        findings = _module(response).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)

    def test_hpkp_is_low(self):
        response = FakeResponse(headers={
            "Public-Key-Pins": 'pin-sha256="abc"; max-age=100',
        })
        findings = _module(response).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertEqual(findings[0].cwe, "CWE-295")

    def test_expect_ct_is_info(self):
        response = FakeResponse(headers={"Expect-CT": "max-age=86400"})
        findings = _module(response).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)

    def test_all_legacy_headers_are_reported(self):
        response = FakeResponse(headers={
            "X-XSS-Protection": "1",
            "Public-Key-Pins": 'pin-sha256="abc"',
            "Expect-CT": "max-age=1",
        })
        findings = _module(response).scan()
        self.assertEqual(len(findings), 3)
        titles = " ".join(f.title.lower() for f in findings)
        self.assertIn("x-xss-protection", titles)
        self.assertIn("hpkp", titles)
        self.assertIn("expect-ct", titles)

    def test_none_response_produces_no_findings(self):
        self.assertEqual(_module(None).scan(), [])

    def test_network_error_produces_no_findings(self):
        self.assertEqual(_module(None, raises=True).scan(), [])

    def test_single_request_only(self):
        http = FakeHttp(FakeResponse())
        ObsoleteHeadersModule(http, None, "https://example.com").scan()
        self.assertEqual(len(http.calls), 1)


if __name__ == "__main__":
    unittest.main()
