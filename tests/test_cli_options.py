"""Tests for module inventory, selection, request budget and CI gate."""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import autosecaudit
from config import ScanConfig, load_config, resolve_modules_for_mode
from modules.http_client import HttpClient
from modules.registry import (
    MODULE_INFO, UnknownModule, describe_modules, exit_code_for,
    filter_modules,
)
from modules.reporting.models import Finding, Severity


MODES = ("quick", "standard", "deep", "web", "api", "infrastructure", "full")


def _finding(sev: Severity) -> Finding:
    return Finding(title="x", severity=sev, confidence=90,
                   target="https://example.com")


class TestModuleInventory(unittest.TestCase):
    def test_every_mode_key_is_described(self):
        for mode in MODES:
            keys = resolve_modules_for_mode(ScanConfig(mode=mode))
            missing = sorted(set(keys) - set(MODULE_INFO))
            self.assertEqual(missing, [], f"mode {mode} has undocumented modules")

    def test_safety_classes_are_known(self):
        for name, info in MODULE_INFO.items():
            self.assertIn(info.safety, ("passive", "active", "intrusive"), name)
            self.assertTrue(info.category, name)
            self.assertTrue(info.description, name)

    def test_describe_modules_renders_state(self):
        modules = resolve_modules_for_mode(ScanConfig(mode="quick"))
        text = describe_modules(modules)
        self.assertIn("MODULE", text)
        self.assertIn("discovery", text)
        self.assertIn("headers", text)
        self.assertIn("passive", text)
        # mode column reflects the effective map
        self.assertIn("intrusive", text)


class TestModuleFiltering(unittest.TestCase):
    def setUp(self):
        self.modules = resolve_modules_for_mode(ScanConfig(mode="standard"))

    def test_only_keeps_named_modules_and_discovery(self):
        out = filter_modules(self.modules, only=["headers", "cookies"])
        self.assertTrue(out["headers"])
        self.assertTrue(out["cookies"])
        self.assertTrue(out["discovery"])
        self.assertFalse(out["xss"])
        self.assertFalse(out["sqli"])

    def test_skip_disables_named_modules(self):
        out = filter_modules(self.modules, skip=["subdomains", "waf"])
        self.assertFalse(out["subdomains"])
        self.assertFalse(out["waf"])
        self.assertTrue(out["headers"])

    def test_discovery_cannot_be_dropped(self):
        out = filter_modules(self.modules, skip=["discovery"])
        self.assertTrue(out["discovery"])

    def test_unknown_module_is_rejected(self):
        with self.assertRaises(UnknownModule) as ctx:
            filter_modules(self.modules, only=["heders"])
        self.assertIn("heders", str(ctx.exception))

    def test_exploit_is_not_force_enabled(self):
        out = filter_modules({}, only=["exploit"])
        self.assertFalse(out["exploit"])


class TestExitCode(unittest.TestCase):
    def test_none_never_fails(self):
        self.assertEqual(exit_code_for([_finding(Severity.CRITICAL)], "none"), 0)
        self.assertEqual(exit_code_for([_finding(Severity.CRITICAL)], ""), 0)

    def test_threshold_is_inclusive(self):
        findings = [_finding(Severity.MEDIUM)]
        self.assertEqual(exit_code_for(findings, "high"), 0)
        self.assertEqual(exit_code_for(findings, "medium"), 3)
        self.assertEqual(exit_code_for(findings, "low"), 3)
        self.assertEqual(exit_code_for(findings, "critical"), 0)

    def test_invalid_level_is_a_pass(self):
        self.assertEqual(exit_code_for([_finding(Severity.CRITICAL)], "wat"), 0)

    def test_info_is_the_lowest_gate(self):
        self.assertEqual(exit_code_for([_finding(Severity.INFO)], "info"), 3)


class TestRequestBudget(unittest.TestCase):
    @patch("modules.http_client.requests.Session")
    def test_budget_stops_further_requests(self, mock_session_cls):
        mock_session = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {}
        mock_resp.text = "ok"
        mock_resp.elapsed.total_seconds.return_value = 0.01
        mock_resp.url = "https://example.com/"
        mock_session.request.return_value = mock_resp
        mock_session_cls.return_value = mock_session

        client = HttpClient(timeout=1, rate_limit=1000, cache=False,
                            max_requests=1)
        self.assertIsNotNone(client.get("https://example.com/"))
        self.assertIsNone(client.get("https://example.com/other"))
        self.assertTrue(client.budget_exhausted)
        self.assertEqual(client.requests_count, 1)
        self.assertEqual(mock_session.request.call_count, 1)

    @patch("modules.http_client.requests.Session")
    def test_unlimited_budget_by_default(self, mock_session_cls):
        mock_session = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {}
        mock_resp.text = "ok"
        mock_resp.elapsed.total_seconds.return_value = 0.01
        mock_resp.url = "https://example.com/"
        mock_session.request.return_value = mock_resp
        mock_session_cls.return_value = mock_session

        client = HttpClient(timeout=1, rate_limit=1000, cache=False)
        self.assertEqual(client.max_requests, 0)
        for _ in range(3):
            self.assertIsNotNone(client.get("https://example.com/"))
        self.assertFalse(client.budget_exhausted)


class TestConfigSelection(unittest.TestCase):
    def test_selection_and_budget_are_loaded(self):
        content = """
scan:
  max_requests: 250
  only_modules: "headers, cookies"
  skip_modules:
    - subdomains
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml",
                                         delete=False) as handle:
            handle.write(content)
            path = handle.name
        try:
            cfg = load_config(path)
        finally:
            os.unlink(path)
        self.assertEqual(cfg.max_requests, 250)
        self.assertEqual(cfg.only_modules, ["headers", "cookies"])
        self.assertEqual(cfg.skip_modules, ["subdomains"])

    def test_defaults_are_unlimited_and_empty(self):
        cfg = load_config("/nonexistent/config.yaml")
        self.assertEqual(cfg.max_requests, 0)
        self.assertEqual(cfg.only_modules, [])
        self.assertEqual(cfg.skip_modules, [])


class TestListModulesCommand(unittest.TestCase):
    def test_list_modules_exits_zero_without_target(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = autosecaudit.main(["--list-modules", "--mode", "quick"])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertIn("Module inventory", out)
        self.assertIn("discovery", out)
        self.assertIn("csp_quality", out)

    def test_unknown_only_module_fails_fast(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = autosecaudit.main(["--only", "nope"])
        self.assertEqual(code, 1)
        self.assertIn("unknown module", buf.getvalue())

    def test_invalid_fail_on_value_is_refused(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = autosecaudit.main(["https://example.com", "--fail-on", "wat"])
        self.assertEqual(code, 1)
        self.assertIn("--fail-on", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
