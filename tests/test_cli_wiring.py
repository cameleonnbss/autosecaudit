"""Wiring tests: dry-run plan, SARIF export and baseline-gated exit code."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import autosecaudit
from modules.baseline import finding_fingerprint
from modules.reporting import ReportGenerator
from modules.reporting.models import Finding, Severity


def _finding(title: str, sev: Severity, endpoint: str = "") -> Finding:
    return Finding(title=title, severity=sev, confidence=80,
                   target="https://example.com", endpoint=endpoint,
                   module="headers")


class TestDryRunWiring(unittest.TestCase):
    def test_dry_run_exits_zero_and_sends_nothing(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = autosecaudit.main([
                "https://example.com", "--dry-run", "--mode", "quick",
                "--only", "headers",
            ])
        out = buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("no request", out.lower())
        self.assertIn("headers", out)


class TestSarifWiring(unittest.TestCase):
    def test_report_generator_writes_valid_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            gen = ReportGenerator(tmp)
            path = gen.generate_sarif(
                "https://example.com", "quick", 1.2,
                [_finding("Missing CSP", Severity.MEDIUM, "/app")],
                started="2026-12-07T10:00:00",
                authorization={"operator": "cam"},
            )
            self.assertTrue(os.path.exists(path))
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        self.assertEqual(data["version"], "2.1.0")
        self.assertEqual(data["runs"][0]["tool"]["driver"]["name"],
                         "AutoSecAudit")
        self.assertEqual(len(data["runs"][0]["results"]), 1)


class TestOnlyIsAuthoritative(unittest.TestCase):
    def _scanner(self, only=None, skip=None):
        from config import ScanConfig
        return autosecaudit.Scanner(ScanConfig(
            only_modules=only or [], skip_modules=skip or []))

    def test_rules_and_adaptive_engine_cannot_widen_only(self):
        scanner = self._scanner(only=["headers"])
        self.assertTrue(scanner._module_allowed("headers"))
        self.assertTrue(scanner._module_allowed("discovery"))
        self.assertFalse(scanner._module_allowed("waf"))
        self.assertFalse(scanner._module_allowed("cache"))

    def test_skip_wins_over_everything(self):
        scanner = self._scanner(skip=["waf"])
        self.assertFalse(scanner._module_allowed("waf"))
        self.assertTrue(scanner._module_allowed("headers"))

    def test_no_filter_allows_everything(self):
        scanner = self._scanner()
        self.assertTrue(scanner._module_allowed("waf"))
        self.assertTrue(scanner._module_allowed("anything_else"))


class TestBaselineGate(unittest.TestCase):
    def test_only_new_findings_count(self):
        known = _finding("Known issue", Severity.HIGH, "/old")
        fresh = _finding("Fresh issue", Severity.CRITICAL, "/new")
        baseline = [known.to_dict()]
        known_fingerprints = {
            str(item.get("fingerprint") or finding_fingerprint(item))
            for item in baseline
        }
        gate_findings = [
            f for f in (known, fresh)
            if finding_fingerprint(f) not in known_fingerprints
        ]
        self.assertEqual(gate_findings, [fresh])


class TestConfigReporting(unittest.TestCase):
    def test_sarif_and_baseline_keys(self):
        content = """
reporting:
  baseline: "reports/prev.json"
  formats:
    sarif: false
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml",
                                         delete=False) as handle:
            handle.write(content)
            path = handle.name
        try:
            from config import load_config
            cfg = load_config(path)
        finally:
            os.unlink(path)
        self.assertFalse(cfg.formats_sarif)
        self.assertEqual(cfg.baseline_path, "reports/prev.json")


if __name__ == "__main__":
    unittest.main()
