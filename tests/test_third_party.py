"""Tests for the third-party resource inventory module."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.reporting.models import Severity
from modules.third_party import ThirdPartyModule

BASE = "https://example.com"


class FakeResponse:
    def __init__(self, status=200, body=""):
        self.status = status
        self.body = body
        self.headers = {}
        self.url = ""
        self.final_url = ""

    def header(self, name, default=""):
        return default


class FakeHttp:
    def __init__(self, mapping=None):
        self.mapping = mapping or {}
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.mapping.get(url)


def run(mapping, discovery=None):
    module = ThirdPartyModule(FakeHttp(mapping), MagicMock(), BASE,
                              discovery=discovery)
    return module.scan()


class TestThirdParty(unittest.TestCase):
    def test_external_hosts_are_listed_once(self):
        pages = [BASE, BASE + "/about"]
        discovery = SimpleNamespace(pages=pages)
        findings = run({
            BASE: FakeResponse(200, (
                '<html><head>'
                '<script src="https://cdn.example.net/app.js"></script>'
                '<link href="https://fonts.example.org/site.css">'
                '</head><body></body></html>'
            )),
            BASE + "/about": FakeResponse(200, (
                '<html><body>'
                '<iframe src="https://cdn.example.net/frame"></iframe>'
                '</body></html>'
            )),
        }, discovery=discovery)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)
        self.assertIn("cdn.example.net", findings[0].evidence)
        self.assertIn("fonts.example.org", findings[0].evidence)
        self.assertIn("2 External Host", findings[0].title)

    def test_same_host_resources_are_ignored(self):
        findings = run({
            BASE: FakeResponse(200, (
                '<html><body><script src="/static/app.js"></script>'
                '<script src="https://example.com/static/vendor.js"></script>'
                '</body></html>'
            )),
        })
        self.assertEqual(findings, [])

    def test_falls_back_to_target_when_no_discovery(self):
        findings = run({
            BASE: FakeResponse(200, (
                '<html><body>'
                '<iframe src="https://video.example.net/embed"></iframe>'
                '</body></html>'
            )),
        })
        self.assertEqual(len(findings), 1)
        self.assertIn("video.example.net", findings[0].evidence)

    def test_unreachable_target_returns_nothing(self):
        self.assertEqual(run({}), [])

    def test_relative_and_special_urls_are_skipped(self):
        findings = run({
            BASE: FakeResponse(200, (
                '<html><head><link href="mailto:test@example.com">'
                '<link href="#top"></head><body></body></html>'
            )),
        })
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
