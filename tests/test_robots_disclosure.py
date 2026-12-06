"""Tests for the robots.txt disclosure module."""
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.reporting.models import Severity
from modules.robots_disclosure import RobotsDisclosureModule

BASE = "https://example.com"
ROBOTS_URL = BASE + "/robots.txt"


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


def run(mapping):
    module = RobotsDisclosureModule(FakeHttp(mapping), MagicMock(), BASE)
    return module.scan()


class TestRobotsDisclosure(unittest.TestCase):
    def test_sensitive_disallow_paths_are_reported(self):
        findings = run({
            ROBOTS_URL: FakeResponse(200, (
                "User-agent: *\n"
                "Disallow: /admin\n"
                "Disallow: /backup\n"
                "Disallow: /public\n"
            )),
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertIn("/admin", findings[0].evidence)
        self.assertIn("/backup", findings[0].evidence)
        self.assertNotIn("/public", findings[0].evidence)

    def test_clean_robots_returns_nothing(self):
        findings = run({
            ROBOTS_URL: FakeResponse(200, (
                "User-agent: *\n"
                "Disallow: /public\n"
                "Allow: /public/home\n"
            )),
        })
        self.assertEqual(findings, [])

    def test_missing_robots_returns_nothing(self):
        self.assertEqual(run({}), [])

    def test_error_status_returns_nothing(self):
        findings = run({ROBOTS_URL: FakeResponse(500, "error")})
        self.assertEqual(findings, [])

    def test_external_sitemap_is_informational(self):
        findings = run({
            ROBOTS_URL: FakeResponse(200, (
                "User-agent: *\n"
                "Disallow: /public\n"
                "Sitemap: https://other.example/sitemap.xml\n"
            )),
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)
        self.assertIn("other.example", findings[0].evidence)

    def test_same_host_sitemap_is_ignored(self):
        findings = run({
            ROBOTS_URL: FakeResponse(200, (
                "User-agent: *\n"
                "Disallow: /public\n"
                "Sitemap: https://example.com/sitemap.xml\n"
            )),
        })
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
