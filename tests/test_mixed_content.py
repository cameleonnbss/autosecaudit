"""Tests for the mixed content module."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.mixed_content import MixedContentModule
from modules.reporting.models import Severity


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
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.responses.get(url)


class FakeDiscovery:
    def __init__(self, pages):
        self.pages = pages


def build(pages, http, target="https://example.com"):
    return MixedContentModule(http, None, target,
                              discovery=FakeDiscovery(pages))


class TestMixedContentModule(unittest.TestCase):
    def test_http_resources_on_https_page_are_reported(self):
        body = (
            '<html><body>'
            '<script src="http://cdn.example.net/app.js"></script>'
            '<img src="http://images.example.net/logo.png">'
            "</body></html>"
        )
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        findings = build(["https://example.com/"], http).scan()

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertIn("http://cdn.example.net/app.js", finding.evidence)
        self.assertIn("http://images.example.net/logo.png", finding.evidence)

    def test_http_target_is_skipped(self):
        body = '<script src="http://cdn.example.net/app.js"></script>'
        http = FakeHttp({"http://example.com/": FakeResponse(body=body)})
        findings = build(["http://example.com/"], http,
                         target="http://example.com").scan()
        self.assertEqual(findings, [])

    def test_local_and_non_http_urls_are_ignored(self):
        body = (
            '<script src="http://localhost/app.js"></script>'
            '<script src="http://127.0.0.1/app.js"></script>'
            '<img src="data:image/png;base64,AAAA">'
            '<script src="/static/app.js"></script>'
        )
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        findings = build(["https://example.com/"], http).scan()
        self.assertEqual(findings, [])

    def test_malformed_html_does_not_crash(self):
        body = "<script src=http://><img src=>"
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        findings = build(["https://example.com/"], http).scan()
        self.assertEqual(findings, [])

    def test_missing_discovery_uses_target(self):
        body = '<iframe src="http://legacy.example.net/frame"></iframe>'
        http = FakeHttp({"https://example.com/": FakeResponse(body=body)})
        findings = MixedContentModule(
            http, None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()
