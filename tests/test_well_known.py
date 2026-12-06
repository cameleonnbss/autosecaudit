"""Tests for the well-known files module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.well_known import WellKnownModule

BASE = "https://example.com"
OIDC = BASE + "/.well-known/openid-configuration"
ASSETLINKS = BASE + "/.well-known/assetlinks.json"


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

    def get(self, url, **kwargs):
        return self.responses.get(url)


def run(responses):
    return WellKnownModule(FakeHttp(responses), None, BASE).scan()


class TestWellKnown(unittest.TestCase):
    def test_reachable_file_is_info(self):
        findings = run({
            OIDC: FakeResponse(body='{"issuer": "https://example.com"}'),
        })
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity.value, "INFO")
        self.assertEqual(finding.endpoint, OIDC)
        self.assertIn("OpenID Connect", finding.title)
        self.assertLessEqual(len(finding.evidence), 200)

    def test_forbidden_files_are_skipped(self):
        findings = run({
            ASSETLINKS: FakeResponse(status=403, body="forbidden"),
        })
        self.assertEqual(findings, [])

    def test_missing_files_are_skipped(self):
        findings = run({
            OIDC: None,
            ASSETLINKS: FakeResponse(status=404, body="not found"),
        })
        self.assertEqual(findings, [])

    def test_multiple_reachable_files(self):
        findings = run({
            OIDC: FakeResponse(body="{}"),
            ASSETLINKS: FakeResponse(body="[]"),
        })
        self.assertEqual(len(findings), 2)
        endpoints = {f.endpoint for f in findings}
        self.assertEqual(endpoints, {OIDC, ASSETLINKS})


if __name__ == "__main__":
    unittest.main()
