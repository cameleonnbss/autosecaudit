"""Tests for the source map exposure module (offline)."""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.source_maps import SourceMapsModule

BASE = "https://example.com"
JS = "https://cdn.example.com/app.js"
MAP = "https://cdn.example.com/app.js.map"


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
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.responses.get(url)


def run(responses, js_files=None):
    discovery = SimpleNamespace(
        js_files=[JS] if js_files is None else js_files)
    module = SourceMapsModule(
        FakeHttp(responses), None, BASE, discovery=discovery)
    return module.scan()


class TestSourceMaps(unittest.TestCase):
    def test_exposed_map_is_low(self):
        js_body = "var a = 1;\n//# sourceMappingURL=app.js.map\n"
        map_body = '{"version": 3, "sources": ["src/app.ts"], "mappings": "AAAA"}'
        findings = run({
            JS: FakeResponse(body=js_body),
            MAP: FakeResponse(body=map_body),
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "LOW")
        self.assertEqual(findings[0].endpoint, MAP)
        self.assertIn("source maps", findings[0].title.lower())

    def test_missing_map_is_not_reported(self):
        js_body = "//# sourceMappingURL=app.js.map\n"
        findings = run({
            JS: FakeResponse(body=js_body),
            MAP: FakeResponse(status=404, body="not found"),
        })
        self.assertEqual(findings, [])

    def test_js_without_source_map(self):
        findings = run({JS: FakeResponse(body="console.log('hello');")})
        self.assertEqual(findings, [])

    def test_no_discovery_returns_empty(self):
        module = SourceMapsModule(FakeHttp({}), None, BASE)
        self.assertEqual(module.scan(), [])

    def test_inline_map_is_info(self):
        js_body = "//# sourceMappingURL=data:application/json;base64,AAAA"
        findings = run({JS: FakeResponse(body=js_body)})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "INFO")
        self.assertIn("Inline", findings[0].title)

    def test_non_http_js_urls_are_ignored(self):
        findings = run({}, js_files=["/static/app.js", "", None])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
