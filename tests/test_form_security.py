"""Offline tests for the form_security module."""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.form_security import FormSecurityModule


class FakeResponse:
    def __init__(self, status=200, body="", headers=None, final_url="https://example.com/"):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.final_url = final_url

    def header(self, name, default=""):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


class FakeHttp:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.responses.get(url)


def _scan(url, body):
    page = "https://example.com/login"
    module = FormSecurityModule(
        FakeHttp({page: FakeResponse(body=body)}), None, "https://example.com",
        discovery=SimpleNamespace(pages=[page]))
    return module.scan()


class TestFormSecurity(unittest.TestCase):
    def test_get_form_with_password_is_medium(self):
        findings = _scan(
            "https://example.com/login",
            '<form method="GET" action="/login">'
            '<input type="password" name="pw"></form>')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "MEDIUM")
        self.assertIn("GET", findings[0].title)

    def test_https_form_posting_to_http_is_low(self):
        findings = _scan(
            "https://example.com/login",
            '<form method="post" action="http://example.com/login">'
            '<input type="password" autocomplete="current-password"></form>')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "LOW")
        self.assertIn("http://", findings[0].evidence)

    def test_password_without_autocomplete_is_low(self):
        findings = _scan(
            "https://example.com/login",
            '<form method="post" action="/login">'
            '<input type="password" name="pw"></form>')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "LOW")
        self.assertIn("autocomplete", findings[0].title.lower())

    def test_secure_form_has_no_finding(self):
        findings = _scan(
            "https://example.com/login",
            '<form method="post" action="/login">'
            '<input type="password" name="pw" autocomplete="current-password">'
            '<input type="text" name="user"></form>')
        self.assertEqual(findings, [])

    def test_malformed_html_does_not_crash(self):
        findings = _scan("https://example.com/login", "<form method='get'><input")
        self.assertEqual(findings, [])

    def test_caps_findings_at_five(self):
        forms = "".join(
            '<form method="get" action="/login">'
            '<input type="password" name="pw"></form>'
            for _ in range(8))
        findings = _scan("https://example.com/login", forms)
        self.assertEqual(len(findings), 5)


if __name__ == "__main__":
    unittest.main()
