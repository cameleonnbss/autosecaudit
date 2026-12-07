"""Tests for the MIME sniffing / X-Content-Type-Options module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.mime_sniffing import MimeSniffingModule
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
    return MimeSniffingModule(FakeHttp(response, raises), None,
                              "https://example.com")


class TestMimeSniffing(unittest.TestCase):
    def test_missing_nosniff_is_reported(self):
        response = FakeResponse(headers={"Content-Type": "text/html"})
        findings = _module(response).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertIn("missing", findings[0].title.lower())
        self.assertEqual(findings[0].cwe, "CWE-693")

    def test_nosniff_produces_no_findings(self):
        response = FakeResponse(headers={
            "Content-Type": "text/html; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
        })
        self.assertEqual(_module(response).scan(), [])

    def test_weak_value_is_reported(self):
        response = FakeResponse(headers={
            "Content-Type": "text/html",
            "X-Content-Type-Options": "sniff",
        })
        findings = _module(response).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("weak", findings[0].title.lower())
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_html_body_with_non_html_type_is_medium(self):
        response = FakeResponse(
            body="<!DOCTYPE html><html><body>hi</body></html>",
            headers={
                "Content-Type": "application/octet-stream",
                "X-Content-Type-Options": "nosniff",
            },
        )
        findings = _module(response).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertEqual(findings[0].cwe, "CWE-436")

    def test_plain_body_with_non_html_type_is_not_reported(self):
        response = FakeResponse(
            body='{"ok": true}',
            headers={
                "Content-Type": "application/json",
                "X-Content-Type-Options": "nosniff",
            },
        )
        self.assertEqual(_module(response).scan(), [])

    def test_none_response_produces_no_findings(self):
        self.assertEqual(_module(None).scan(), [])

    def test_network_error_produces_no_findings(self):
        self.assertEqual(_module(None, raises=True).scan(), [])

    def test_single_request_only(self):
        http = FakeHttp(FakeResponse(headers={"Content-Type": "text/html"}))
        MimeSniffingModule(http, None, "https://example.com").scan()
        self.assertEqual(len(http.calls), 1)


if __name__ == "__main__":
    unittest.main()
