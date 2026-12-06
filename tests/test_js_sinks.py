"""Offline tests for the js_sinks module."""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.js_sinks import JsSinksModule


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
        if callable(self.responses):
            return self.responses(url)
        return self.responses.get(url)


def _scan(responses, js_files):
    module = JsSinksModule(
        FakeHttp(responses), None, "https://example.com",
        discovery=SimpleNamespace(js_files=js_files))
    return module.scan()


class TestJsSinks(unittest.TestCase):
    def test_flags_eval_in_js_file(self):
        findings = _scan(
            {"https://example.com/app.js": FakeResponse(body="eval(userInput);")},
            ["https://example.com/app.js"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "INFO")
        self.assertIn("eval(", findings[0].evidence)

    def test_flags_inner_html(self):
        findings = _scan(
            {"https://example.com/a.js": FakeResponse(body="el.innerHTML = x;")},
            ["https://example.com/a.js"])
        self.assertEqual(len(findings), 1)
        self.assertIn("innerHTML", findings[0].evidence)

    def test_clean_js_has_no_finding(self):
        findings = _scan(
            {"https://example.com/clean.js": FakeResponse(body="const a = 1;")},
            ["https://example.com/clean.js"])
        self.assertEqual(findings, [])

    def test_no_js_files_has_no_finding(self):
        self.assertEqual(_scan({}, []), [])

    def test_missing_discovery_is_safe(self):
        module = JsSinksModule(FakeHttp({}), None, "https://example.com")
        self.assertEqual(module.scan(), [])

    def test_failed_request_is_ignored(self):
        findings = _scan(
            {"https://example.com/x.js": FakeResponse(status=404, body="eval(")},
            ["https://example.com/x.js"])
        self.assertEqual(findings, [])

    def test_malformed_js_does_not_crash(self):
        findings = _scan(
            {"https://example.com/bad.js": FakeResponse(body="function ( {{{")},
            ["https://example.com/bad.js"])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
