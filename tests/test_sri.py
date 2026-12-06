"""Tests for the Subresource Integrity (SRI) module."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.reporting.models import Severity
from modules.sri import SriModule


class FakeResponse:
    def __init__(self, status=200, body="", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {"Content-Type": "text/html"}
        self.final_url = ""

    def header(self, name):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return ""


class FakeHttp:
    def __init__(self, responses=None, responder=None):
        self.responses = responses or {}
        self.responder = responder
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        if self.responder:
            return self.responder(url, **kwargs)
        return self.responses.get(url)


class FakeDiscovery:
    def __init__(self, pages):
        self.pages = pages


def build(pages, http):
    return SriModule(http, None, "https://example.com",
                     discovery=FakeDiscovery(pages))


class TestSriModule(unittest.TestCase):
    def test_cross_origin_without_integrity_is_reported(self):
        body = (
            '<html><head>'
            '<script src="https://cdn.example.net/lib.js"></script>'
            '<link rel="stylesheet" href="https://cdn.example.net/app.css">'
            "</head></html>"
        )
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        findings = build(["https://example.com/"], http).scan()

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, Severity.LOW)
        self.assertIn("cdn.example.net/lib.js", finding.evidence)
        self.assertIn("cdn.example.net/app.css", finding.evidence)

    def test_integrity_and_same_origin_are_ignored(self):
        body = (
            '<html><head>'
            '<script src="https://cdn.example.net/lib.js" integrity="sha384-x"></script>'
            '<script src="/static/app.js"></script>'
            '<link rel="stylesheet" href="/static/app.css">'
            "</head></html>"
        )
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        findings = build(["https://example.com/"], http).scan()
        self.assertEqual(findings, [])

    def test_malformed_html_does_not_crash(self):
        body = "<html><script src=><link rel=stylesheet href=></html>"
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        findings = build(["https://example.com/"], http).scan()
        self.assertEqual(findings, [])

    def test_missing_discovery_falls_back_to_target(self):
        body = '<script src="https://cdn.example.net/lib.js"></script>'
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        mod = SriModule(http, None, "https://example.com")
        findings = mod.scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("https://example.com/", http.calls)

    def test_non_html_response_is_skipped(self):
        http = FakeHttp({"https://example.com/": FakeResponse(
            body="https://cdn.example.net/lib.js",
            headers={"Content-Type": "application/json"})})
        findings = build(["https://example.com/"], http).scan()
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
