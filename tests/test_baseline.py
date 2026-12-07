"""Tests for baseline loading and comparison."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.baseline import (
    BaselineDiff, BaselineError, compare, finding_fingerprint, load_baseline,
)
from modules.reporting.models import Finding, Severity


def make_finding(title="Reflected XSS", endpoint="https://example.com/search",
                 parameter="q", module="xss", severity=Severity.HIGH):
    return Finding(
        title=title, severity=severity, confidence=80,
        target="https://example.com", endpoint=endpoint,
        parameter=parameter, module=module,
    )


class TestFingerprint(unittest.TestCase):
    def test_finding_and_dict_agree(self):
        finding = make_finding()
        self.assertEqual(finding_fingerprint(finding),
                         finding_fingerprint(finding.to_dict()))

    def test_cosmetic_changes_do_not_change_it(self):
        base = make_finding()
        same = make_finding(title="  REFLECTED   xss ",
                            endpoint="https://example.com/search")
        self.assertEqual(finding_fingerprint(base), finding_fingerprint(same))

    def test_meaningful_change_does_change_it(self):
        self.assertNotEqual(finding_fingerprint(make_finding()),
                            finding_fingerprint(make_finding(parameter="id")))
        self.assertNotEqual(finding_fingerprint(make_finding()),
                            finding_fingerprint(make_finding(endpoint="/login")))

    def test_length_and_hex(self):
        fp = finding_fingerprint(make_finding())
        self.assertEqual(len(fp), 16)
        int(fp, 16)  # raises if not hexadecimal

    def test_stored_fingerprint_is_used_for_matching(self):
        stored = {"fingerprint": "deadbeefdeadbeef"}
        expected = finding_fingerprint(make_finding())
        diff = compare([make_finding()], [stored])
        self.assertEqual(diff.known, [])
        self.assertEqual(len(diff.new), 1)
        # a stored fingerprint matching the current finding is "known"
        diff = compare([make_finding()],
                       [{"fingerprint": expected}])
        self.assertEqual(len(diff.known), 1)
        self.assertEqual(diff.new, [])


class TestCompare(unittest.TestCase):
    def test_new_known_split(self):
        current = [make_finding(), make_finding(title="Missing CSP",
                                                module="headers",
                                                parameter="",
                                                severity=Severity.MEDIUM)]
        baseline = [make_finding().to_dict()]
        diff = compare(current, baseline)
        self.assertEqual(len(diff.new), 1)
        self.assertEqual(len(diff.known), 1)
        self.assertEqual(diff.new[0]["title"], "Missing CSP")
        self.assertEqual(diff.summary(), "new=1 known=1 resolved=0")

    def test_resolved_entries(self):
        baseline = [make_finding().to_dict(),
                    make_finding(title="Old issue", module="files").to_dict()]
        diff = compare([make_finding()], baseline)
        self.assertEqual(len(diff.resolved), 1)
        self.assertEqual(diff.resolved[0]["title"], "Old issue")
        self.assertEqual(len(diff.known), 1)

    def test_ordering_by_severity_then_title(self):
        current = [
            make_finding(title="low one", module="a", severity=Severity.LOW),
            make_finding(title="critical one", module="b", severity=Severity.CRITICAL),
            make_finding(title="aaa critical", module="c", severity=Severity.CRITICAL),
        ]
        diff = compare(current, [])
        self.assertEqual([f["title"] for f in diff.new[:2]],
                         ["aaa critical", "critical one"])
        self.assertEqual(diff.new[-1]["title"], "low one")

    def test_empty_inputs(self):
        diff = compare([], [])
        self.assertIsInstance(diff, BaselineDiff)
        self.assertEqual(diff.summary(), "new=0 known=0 resolved=0")
        self.assertEqual(diff.to_dict()["counts"],
                         {"new": 0, "known": 0, "resolved": 0})

    def test_non_dict_baseline_entries_are_ignored(self):
        diff = compare([make_finding()], ["junk", None, 42])
        self.assertEqual(len(diff.new), 1)
        self.assertEqual(len(diff.resolved), 0)

    def test_to_dict_is_json_serializable(self):
        diff = compare([make_finding()], [])
        payload = diff.to_dict()
        json.dumps(payload)
        self.assertEqual(payload["counts"]["new"], 1)
        self.assertEqual(payload["new"][0]["severity"], "HIGH")


class TestLoadBaseline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".json",
                                               delete=False)
        self.path = self.tmp.name
        self.tmp.close()

    def tearDown(self):
        if os.path.exists(self.path):
            os.unlink(self.path)

    def _write(self, data):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)

    def test_full_report_dict(self):
        self._write({"tool": "AutoSecAudit",
                     "findings": [make_finding().to_dict()]})
        items = load_baseline(self.path)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["title"], "Reflected XSS")

    def test_bare_list(self):
        self._write([make_finding().to_dict(), {"fingerprint": "abc"}])
        self.assertEqual(len(load_baseline(self.path)), 2)

    def test_ignores_non_dict_entries(self):
        self._write({"findings": [make_finding().to_dict(), "junk", 7]})
        self.assertEqual(len(load_baseline(self.path)), 1)

    def test_empty_findings_list(self):
        self._write({"findings": []})
        self.assertEqual(load_baseline(self.path), [])

    def test_invalid_json_raises(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        with self.assertRaises(BaselineError):
            load_baseline(self.path)

    def test_findings_not_a_list_raises(self):
        self._write({"findings": "nope"})
        with self.assertRaises(BaselineError) as ctx:
            load_baseline(self.path)
        self.assertIn("findings", str(ctx.exception))

    def test_missing_findings_key_raises(self):
        self._write({"tool": "AutoSecAudit"})
        with self.assertRaises(BaselineError):
            load_baseline(self.path)

    def test_missing_file_raises(self):
        with self.assertRaises(BaselineError):
            load_baseline(self.path + ".does-not-exist")

    def test_empty_path_raises(self):
        with self.assertRaises(BaselineError):
            load_baseline("")

    def test_round_trip_against_report_shape(self):
        finding = make_finding()
        report = {"tool": "AutoSecAudit", "findings": [finding.to_dict()]}
        self._write(report)
        diff = compare([finding], load_baseline(self.path))
        self.assertEqual(diff.summary(), "new=0 known=1 resolved=0")


if __name__ == "__main__":
    unittest.main()
