"""Tests for the JSONP reflection module."""
import os
import sys
import unittest
from urllib.parse import parse_qsl, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.jsonp import JsonpModule
from modules.reporting.models import Severity


class FakeResponse:
    def __init__(self, status=200, body="", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.final_url = ""

    def header(self, name):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return ""


class FakeHttp:
    def __init__(self, responder=None):
        self.responder = responder
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        if self.responder:
            return self.responder(url, **kwargs)
        return None


class FakeDiscovery:
    def __init__(self, api_endpoints=None, pages=None):
        self.api_endpoints = api_endpoints or []
        self.pages = pages or []


def _callback_of(url):
    return dict(parse_qsl(urlparse(url).query)).get("callback")


def jsonp_responder(url, **kwargs):
    callback = _callback_of(url)
    if callback:
        return FakeResponse(
            body=callback + "({ok:true})",
            headers={"Content-Type": "application/javascript"})
    return FakeResponse(
        body='{"ok": true}', headers={"Content-Type": "application/json"})


class TestJsonpModule(unittest.TestCase):
    def test_reflected_callback_is_reported(self):
        http = FakeHttp(jsonp_responder)
        discovery = FakeDiscovery(api_endpoints=["https://example.com/api/data"])
        findings = JsonpModule(
            http, None, "https://example.com", discovery=discovery).scan()

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, Severity.LOW)
        self.assertIn("https://example.com/api/data", finding.evidence)

    def test_json_response_is_not_reported(self):
        http = FakeHttp(lambda url, **kwargs: FakeResponse(
            body='{"ok": true}',
            headers={"Content-Type": "application/json"}))
        discovery = FakeDiscovery(api_endpoints=["https://example.com/api/data"])
        findings = JsonpModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(findings, [])

    def test_page_with_query_string_is_used_as_fallback(self):
        http = FakeHttp(jsonp_responder)
        discovery = FakeDiscovery(pages=["https://example.com/search?q=x"])
        findings = JsonpModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("https://example.com/search?q=x", findings[0].evidence)

    def test_target_with_query_string_is_used(self):
        http = FakeHttp(jsonp_responder)
        findings = JsonpModule(
            http, None, "https://example.com/api?q=x").scan()
        self.assertEqual(len(findings), 1)

    def test_invalid_endpoints_do_not_crash(self):
        http = FakeHttp(jsonp_responder)
        discovery = FakeDiscovery(api_endpoints=["not-a-url", "::bad::"])
        findings = JsonpModule(
            http, None, "https://example.com", discovery=discovery).scan()
        self.assertEqual(findings, [])

    def test_callback_is_random_per_request(self):
        http = FakeHttp(jsonp_responder)
        discovery = FakeDiscovery(api_endpoints=["https://example.com/api/data"])
        JsonpModule(http, None, "https://example.com",
                    discovery=discovery).scan()
        callbacks = [_callback_of(url) for url in http.calls]
        self.assertEqual(len(callbacks), 1)
        self.assertTrue(callbacks[0].startswith("autosec"))


if __name__ == "__main__":
    unittest.main()
