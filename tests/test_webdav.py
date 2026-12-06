"""Tests for the WebDAV module (offline)."""
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.webdav import WebdavModule


class FakeResp:
    def __init__(self, status=200, headers=None):
        self.status = status
        self.headers = headers or {}
        self.body = ""

    def header(self, name, default=""):
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


class FakeHttp:
    def __init__(self, options_resp=None, prop_resp=None,
                 raise_on_request=False):
        self.options_resp = options_resp
        self.prop_resp = prop_resp
        self.raise_on_request = raise_on_request

    def options(self, url, **kwargs):
        return self.options_resp

    def request(self, method, url, **kwargs):
        if self.raise_on_request:
            raise RuntimeError("connection reset")
        return self.prop_resp


def _module(http):
    return WebdavModule(http, MagicMock(), "https://example.com")


class TestWebdav(unittest.TestCase):
    def test_dav_header_is_reported(self):
        http = FakeHttp(options_resp=FakeResp(headers={"DAV": "1, 2"}),
                        prop_resp=FakeResp(status=405))
        findings = _module(http).scan()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "MEDIUM")
        self.assertIn("WebDAV enabled", findings[0].title)
        self.assertIn("DAV: 1, 2", findings[0].evidence)

    def test_allow_propfind_is_reported(self):
        http = FakeHttp(
            options_resp=FakeResp(headers={"Allow": "OPTIONS, PROPFIND"}),
            prop_resp=FakeResp(status=405))
        findings = _module(http).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("PROPFIND", findings[0].evidence)

    def test_propfind_207_is_reported(self):
        http = FakeHttp(options_resp=FakeResp(),
                        prop_resp=FakeResp(status=207))
        findings = _module(http).scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("207", findings[0].evidence)

    def test_no_dav_signal_produces_no_finding(self):
        http = FakeHttp(options_resp=FakeResp(headers={"Allow": "GET, POST"}),
                        prop_resp=FakeResp(status=405))
        self.assertEqual(_module(http).scan(), [])

    def test_propfind_error_does_not_crash(self):
        http = FakeHttp(options_resp=FakeResp(), raise_on_request=True)
        self.assertEqual(_module(http).scan(), [])


if __name__ == "__main__":
    unittest.main()
