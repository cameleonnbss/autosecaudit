"""Tests for the verbose error page module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.error_disclosure import ErrorDisclosureModule
from modules.reporting.models import Severity


class FakeResponse:
    def __init__(self, status=404, body="", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}

    def header(self, name, default=""):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


class FakeHttp:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.response


class TestErrorDisclosure(unittest.TestCase):
    def test_traceback_is_reported_as_medium(self):
        body = (
            "<html><body><h1>Server Error</h1>\n"
            "Traceback (most recent call last):\n"
            '  File "/srv/app/views.py", line 42, in index\n'
            "ValueError: bad input\n</body></html>"
        )
        http = FakeHttp(FakeResponse(status=500, body=body))
        findings = ErrorDisclosureModule(
            http, None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertEqual(findings[0].cwe, "CWE-209")
        self.assertIn("Traceback", findings[0].evidence)

    def test_secret_in_error_output_is_masked(self):
        body = (
            "Traceback (most recent call last):\n"
            "InternalError: password=Sup3rS3cret token=abcdef0123456789abcdef\n"
        )
        http = FakeHttp(FakeResponse(status=500, body=body))
        findings = ErrorDisclosureModule(
            http, None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertNotIn("Sup3rS3cret", findings[0].evidence)
        self.assertNotIn("abcdef0123456789abcdef", findings[0].evidence)
        self.assertIn("[masked]", findings[0].evidence)

    def test_clean_404_produces_no_findings(self):
        http = FakeHttp(FakeResponse(status=404, body="<h1>Not Found</h1>"))
        findings = ErrorDisclosureModule(
            http, None, "https://example.com").scan()
        self.assertEqual(findings, [])

    def test_soft_404_is_reported_as_low(self):
        http = FakeHttp(FakeResponse(status=200, body="<h1>Welcome</h1>"))
        findings = ErrorDisclosureModule(
            http, None, "https://example.com").scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertIn("Soft 404", findings[0].title)

    def test_unreachable_target_produces_no_findings(self):
        http = FakeHttp(None)
        findings = ErrorDisclosureModule(
            http, None, "https://example.com").scan()
        self.assertEqual(findings, [])

    def test_only_one_probe_is_sent(self):
        http = FakeHttp(FakeResponse(status=404))
        ErrorDisclosureModule(http, None, "https://example.com").scan()
        self.assertEqual(len(http.calls), 1)


if __name__ == "__main__":
    unittest.main()
