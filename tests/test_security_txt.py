"""Tests for the security.txt module (offline)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.security_txt import SecurityTxtModule

BASE = "https://example.com"
WELL_KNOWN = BASE + "/.well-known/security.txt"
ROOT = BASE + "/security.txt"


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


def run(responses):
    return SecurityTxtModule(FakeHttp(responses), None, BASE).scan()


class TestSecurityTxt(unittest.TestCase):
    def test_missing_file_is_info(self):
        findings = run({})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "INFO")
        self.assertIn("No security.txt", findings[0].title)

    def test_missing_contact_is_low(self):
        findings = run({
            WELL_KNOWN: FakeResponse(body="Expires: 2999-01-01T00:00:00Z\n"),
        })
        self.assertEqual(len(findings), 1)
        self.assertIn("Contact", findings[0].title)
        self.assertEqual(findings[0].severity.value, "LOW")

    def test_expired_file_is_low(self):
        body = (
            "Contact: mailto:security@example.com\n"
            "Expires: 2000-01-01T00:00:00Z\n"
        )
        findings = run({WELL_KNOWN: FakeResponse(body=body)})
        self.assertEqual(len(findings), 1)
        self.assertIn("expired", findings[0].title.lower())
        self.assertEqual(findings[0].severity.value, "LOW")

    def test_valid_file_has_no_findings(self):
        body = (
            "Contact: mailto:security@example.com\n"
            "Expires: 2999-01-01T00:00:00Z\n"
        )
        self.assertEqual(run({WELL_KNOWN: FakeResponse(body=body)}), [])

    def test_root_path_fallback(self):
        body = (
            "Contact: https://example.com/report\n"
            "Expires: 2999-01-01\n"
        )
        self.assertEqual(run({ROOT: FakeResponse(body=body)}), [])

    def test_non_200_is_treated_as_missing(self):
        findings = run({WELL_KNOWN: FakeResponse(status=500, body="error")})
        self.assertEqual(len(findings), 1)
        self.assertIn("No security.txt", findings[0].title)


if __name__ == "__main__":
    unittest.main()
