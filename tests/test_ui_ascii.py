"""Tests for the ASCII animations and the boxed run summary (offline)."""
import io
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import modules.ui as ui


class _PlainMode:
    """Force the non-TTY, no-color path for deterministic output."""

    def setUp(self):
        self._tty = ui._IS_TTY
        self._colors = ui._COLORS_ENABLED
        ui._IS_TTY = False
        ui._COLORS_ENABLED = False

    def tearDown(self):
        ui._IS_TTY = self._tty
        ui._COLORS_ENABLED = self._colors


class TestRadar(_PlainMode, unittest.TestCase):
    def test_single_line_mentions_label(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.animate_radar("RECON")
        out = buf.getvalue()
        self.assertIn("RECON", out)
        self.assertEqual(len([l for l in out.splitlines() if l.strip()]), 1)
        self.assertNotIn("\033", out)


class TestPhaseChain(_PlainMode, unittest.TestCase):
    def test_plain_chain(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.animate_phase_chain(["RECON", "PLAN", "TEST", "REPORT"])
        out = buf.getvalue()
        self.assertIn("RECON -> PLAN -> TEST -> REPORT", out)
        self.assertNotIn("\033", out)

    def test_empty_chain_is_silent(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.animate_phase_chain([])
        self.assertEqual(buf.getvalue(), "")


class TestSpinner(_PlainMode, unittest.TestCase):
    def test_finishes_with_ok(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.spinner_line("writing reports")
        out = buf.getvalue()
        self.assertIn("[ok] writing reports", out)
        self.assertNotIn("\033", out)


class TestRunSummary(_PlainMode, unittest.TestCase):
    def test_box_shows_counts_and_reports(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.print_run_summary(
                "https://example.com", "standard", 9, 1, 3, 75.4,
                ["reports/a.html", "reports/a.sarif"],
            )
        out = buf.getvalue()
        self.assertIn("https://example.com", out)
        self.assertIn("Findings : 9", out)
        self.assertIn("CRITICAL: 1", out)
        self.assertIn("HIGH: 3", out)
        self.assertIn("1m 15s", out)
        self.assertIn("reports/a.sarif", out)
        self.assertNotIn("\033", out)
        for line in out.splitlines():
            self.assertLessEqual(len(line), 78, line)

    def test_empty_reports(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.print_run_summary("https://x", "quick", 0, 0, 0, 0, [])
        out = buf.getvalue()
        self.assertIn("(none)", out)

    def test_long_target_is_truncated(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.print_run_summary("https://" + "a" * 200, "quick", 0, 0, 0, 0, [])
        for line in buf.getvalue().splitlines():
            self.assertLessEqual(len(line), 78, line)


class TestAnimationsAreWired(_PlainMode, unittest.TestCase):
    def test_discovery_emits_radar_line(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.animate_discovery()
        out = buf.getvalue()
        self.assertIn("RECON ...", out)
        self.assertIn("[PHASE 1]", out)


if __name__ == "__main__":
    unittest.main()
