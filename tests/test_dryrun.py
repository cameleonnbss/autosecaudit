"""Tests for the offline scan plan (--dry-run)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import ScanConfig
from modules.dryrun import build_plan, render_plan


def _modules(**overrides):
    modules = {
        "discovery": True,
        "headers": True,
        "cookies": True,
        "xss": False,
        "http_smuggling": False,
        "rate_limiting": False,
    }
    modules.update(overrides)
    return modules


class TestBuildPlan(unittest.TestCase):
    def test_counts_and_module_entries(self):
        cfg = ScanConfig(target_url="https://example.com", mode="standard")
        plan = build_plan(cfg, _modules())
        self.assertEqual(plan["target"], "https://example.com")
        self.assertEqual(plan["mode"], "standard")
        self.assertEqual(plan["enabled"], 3)
        self.assertEqual(plan["skipped"], 3)
        entries = plan["modules"]
        order = [(entry["category"], entry["name"]) for entry in entries]
        self.assertEqual(order, sorted(order))
        names = [entry["name"] for entry in entries]
        self.assertIn("headers", names)
        self.assertEqual(plan["modules"][0]["category"], "config")
        self.assertTrue(all(entry["safety"] for entry in plan["modules"]))

    def test_intrusive_detection(self):
        cfg = ScanConfig(target_url="https://example.com")
        plan = build_plan(cfg, _modules(rate_limiting=True))
        self.assertEqual(plan["intrusive"], ["rate_limiting"])
        self.assertTrue(any("intrusive modules" in w for w in plan["warnings"]))
        self.assertFalse(plan["gates"]["aggressive"])

    def test_aggressive_flag_silences_intrusive_warning(self):
        cfg = ScanConfig(target_url="https://example.com", brute_force=True)
        plan = build_plan(cfg, _modules(rate_limiting=True))
        self.assertTrue(plan["gates"]["aggressive"])
        self.assertFalse(any("intrusive modules" in w for w in plan["warnings"]))

    def test_missing_authorization_gate(self):
        cfg = ScanConfig(target_url="https://example.com")
        plan = build_plan(cfg, _modules())
        self.assertTrue(plan["gates"]["authorization_required"])
        self.assertEqual(plan["gates"]["authorization_state"], "missing")
        self.assertTrue(any("authorization record" in w
                            for w in plan["warnings"]))

    def test_present_record_marks_gate_valid(self):
        class FakeRecord:
            def signature_valid(self):
                return True

            def expired(self):
                return False

        plan = build_plan(ScanConfig(target_url="https://example.com"),
                          _modules(), record=FakeRecord())
        self.assertEqual(plan["gates"]["authorization_state"], "valid")
        self.assertFalse(any("no valid authorization record" in w
                             for w in plan["warnings"]))

    def test_unlimited_budget_warning(self):
        plan = build_plan(ScanConfig(target_url="https://example.com"),
                          _modules())
        self.assertEqual(plan["requests_estimate"]["value"], "unbounded")
        self.assertTrue(any("unlimited" in w for w in plan["warnings"]))

    def test_budget_is_reported_as_ceiling(self):
        cfg = ScanConfig(target_url="https://example.com", max_requests=250)
        plan = build_plan(cfg, _modules())
        self.assertEqual(plan["requests_estimate"]["kind"], "ceiling")
        self.assertEqual(plan["requests_estimate"]["value"], 250)
        self.assertFalse(any("request budget is unlimited" in w
                             for w in plan["warnings"]))

    def test_http_smuggling_warning(self):
        plan = build_plan(ScanConfig(target_url="https://example.com"),
                          _modules(http_smuggling=True))
        self.assertTrue(any("http_smuggling" in w for w in plan["warnings"]))

    def test_empty_target_warning(self):
        plan = build_plan(ScanConfig(), _modules())
        self.assertTrue(any("no target configured" in w
                            for w in plan["warnings"]))

    def test_undocumented_module_does_not_crash(self):
        plan = build_plan(ScanConfig(target_url="https://example.com"),
                          {"headers": True, "future_module": True})
        self.assertEqual(plan["undocumented"], ["future_module"])
        self.assertEqual([m["name"] for m in plan["modules"]], ["headers"])

    def test_proof_gate_reflects_config(self):
        cfg = ScanConfig(target_url="https://example.com",
                         require_ownership_proof=True)
        plan = build_plan(cfg, _modules())
        self.assertTrue(plan["gates"]["proof_required"])


class TestRenderPlan(unittest.TestCase):
    def test_render_is_deterministic_and_plain(self):
        cfg = ScanConfig(target_url="https://example.com", mode="deep")
        text1 = render_plan(build_plan(cfg, _modules(rate_limiting=True)))
        text2 = render_plan(build_plan(cfg, _modules(rate_limiting=True)))
        self.assertEqual(text1, text2)
        self.assertNotIn("\x1b[", text1)
        self.assertIn("dry run", text1.lower())
        self.assertIn("No request was sent", text1)

    def test_render_groups_modules_and_warnings(self):
        plan = build_plan(ScanConfig(target_url="https://example.com"),
                          _modules(http_smuggling=True))
        text = render_plan(plan)
        self.assertIn("[config]", text)
        self.assertIn("headers", text)
        self.assertIn("  ! ", text)
        self.assertIn("http_smuggling", text)

    def test_render_handles_empty_plan(self):
        text = render_plan({})
        self.assertIn("(none)", text)
        self.assertIn("No request was sent", text)


if __name__ == "__main__":
    unittest.main()
