"""Tests for the legacy cross-domain policy module."""
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.crossdomain_policy import CrossdomainPolicyModule
from modules.reporting.models import Severity

BASE = "https://example.com"
FLASH_URL = BASE + "/crossdomain.xml"
SILVERLIGHT_URL = BASE + "/clientaccesspolicy.xml"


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
    module = CrossdomainPolicyModule(FakeHttp(mapping), MagicMock(), BASE)
    return module.scan()


class TestCrossdomainPolicy(unittest.TestCase):
    def test_wildcard_flash_policy_is_medium(self):
        findings = run({
            FLASH_URL: FakeResponse(200, (
                '<cross-domain-policy>'
                '<allow-access-from domain="*" />'
                '</cross-domain-policy>'
            )),
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertIn("Flash", findings[0].title)
        self.assertIn('domain="*"', findings[0].evidence)

    def test_wildcard_silverlight_policy_is_medium(self):
        findings = run({
            SILVERLIGHT_URL: FakeResponse(200, (
                '<access-policy><cross-domain-access><policy>'
                '<allow-from><domain uri="*" /></allow-from>'
                '</policy></cross-domain-access></access-policy>'
            )),
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertIn("Silverlight", findings[0].title)

    def test_restrictive_policy_is_info(self):
        findings = run({
            FLASH_URL: FakeResponse(200, (
                '<cross-domain-policy>'
                '<allow-access-from domain="trusted.example.net" />'
                '</cross-domain-policy>'
            )),
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)

    def test_missing_files_return_nothing(self):
        self.assertEqual(run({}), [])

    def test_error_status_is_ignored(self):
        findings = run({
            FLASH_URL: FakeResponse(404, "not found"),
            SILVERLIGHT_URL: FakeResponse(403, "forbidden"),
        })
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
