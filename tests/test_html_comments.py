"""Offline tests for the html_comments module."""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.html_comments import HtmlCommentsModule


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


def _scan(pages, responses):
    module = HtmlCommentsModule(
        FakeHttp(responses), None, "https://example.com",
        discovery=SimpleNamespace(pages=pages))
    return module.scan()


class TestHtmlComments(unittest.TestCase):
    def test_flags_todo_comment(self):
        findings = _scan(
            ["https://example.com/"],
            {"https://example.com/": FakeResponse(
                body="<html><!-- TODO remove debug --><body></body></html>")})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "LOW")
        self.assertIn("TODO", findings[0].evidence)

    def test_masks_secret_value(self):
        findings = _scan(
            ["https://example.com/"],
            {"https://example.com/": FakeResponse(
                body="<html><!-- password=SuperSecret123 --></html>")})
        self.assertEqual(len(findings), 1)
        self.assertIn("password=***", findings[0].evidence)
        self.assertNotIn("SuperSecret123", findings[0].evidence)

    def test_flags_internal_host(self):
        findings = _scan(
            ["https://example.com/"],
            {"https://example.com/": FakeResponse(
                body="<html><!-- staging.example.net --></html>")})
        self.assertEqual(len(findings), 1)
        self.assertIn("staging.example.net", findings[0].evidence)

    def test_clean_page_has_no_finding(self):
        findings = _scan(
            ["https://example.com/"],
            {"https://example.com/": FakeResponse(
                body="<html><!-- navigation --></html>")})
        self.assertEqual(findings, [])

    def test_unclosed_comment_is_ignored(self):
        findings = _scan(
            ["https://example.com/"],
            {"https://example.com/": FakeResponse(
                body="<html><!-- TODO without end")})
        self.assertEqual(findings, [])

    def test_non_200_page_is_skipped(self):
        findings = _scan(
            ["https://example.com/missing"],
            {"https://example.com/missing": FakeResponse(
                status=404, body="<!-- TODO -->")})
        self.assertEqual(findings, [])

    def test_no_pages_falls_back_to_target(self):
        module = HtmlCommentsModule(
            FakeHttp({"https://example.com": FakeResponse(
                body="<!-- FIXME -->")}), None, "https://example.com")
        findings = module.scan()
        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()
