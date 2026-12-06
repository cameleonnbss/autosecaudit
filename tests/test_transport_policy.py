"""Tests for the transport policy module (offline)."""
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.transport_policy import TransportPolicyModule


class FakeResp:
    def __init__(self, status=200, body="", headers=None,
                 final_url="https://example.com/"):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.final_url = final_url
        self.url = final_url

    def header(self, name, default=""):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


class FakeHttp:
    def __init__(self, responses=None):
        self.responses = responses or {}

    def get(self, url, **kwargs):
        return self.responses.get(url)


def _module(responses):
    return TransportPolicyModule(
        FakeHttp(responses), MagicMock(), "https://example.com")


class TestTransportPolicy(unittest.TestCase):
    def test_missing_hsts_is_informational(self):
        findings = _module({"https://example.com": FakeResp()}).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "INFO")
        self.assertIn("HSTS not enabled", findings[0].title)

    def test_weak_hsts_is_not_preload_ready(self):
        resp = FakeResp(headers={"Strict-Transport-Security": "max-age=63072000"})
        findings = _module({"https://example.com": resp}).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "LOW")
        self.assertIn("preload-ready", findings[0].title)

    def test_preload_ready_hsts_produces_no_finding(self):
        resp = FakeResp(headers={
            "Strict-Transport-Security":
                "max-age=63072000; includeSubDomains; preload"})
        self.assertEqual(_module({"https://example.com": resp}).scan(), [])

    def test_plain_http_without_redirect_is_reported(self):
        https_resp = FakeResp(headers={
            "Strict-Transport-Security":
                "max-age=63072000; includeSubDomains; preload"})
        http_resp = FakeResp(status=200, final_url="http://example.com/")
        findings = _module({
            "https://example.com": https_resp,
            "http://example.com/": http_resp,
        }).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("not redirected", findings[0].title)

    def test_plain_http_redirecting_to_https_is_clean(self):
        https_resp = FakeResp(headers={
            "Strict-Transport-Security":
                "max-age=63072000; includeSubDomains; preload"})
        http_resp = FakeResp(status=301, final_url="https://example.com/")
        findings = _module({
            "https://example.com": https_resp,
            "http://example.com/": http_resp,
        }).scan()
        self.assertEqual(findings, [])

    def test_alt_svc_h3_is_reported_as_info(self):
        resp = FakeResp(headers={
            "Alt-Svc": 'h3=":443"; ma=86400',
            "Strict-Transport-Security":
                "max-age=63072000; includeSubDomains; preload",
        })
        findings = _module({"https://example.com": resp}).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("HTTP/3", findings[0].title)

    def test_unreachable_target_is_not_an_exception(self):
        self.assertEqual(_module({}).scan(), [])


if __name__ == "__main__":
    unittest.main()
