"""Tests for the SARIF 2.1.0 exporter."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.reporting.models import Finding, Severity
from modules.reporting.sarif import (
    FINGERPRINT_KEY, SARIF_SCHEMA, SARIF_VERSION, build_sarif,
    finding_fingerprint, rule_id_for,
)


def make_finding(title="Reflected XSS", severity=Severity.HIGH, **kwargs):
    base = dict(
        title=title, severity=severity, confidence=85,
        target="https://example.com", endpoint="https://example.com/search?q=1",
        parameter="q", description="Marker reflected unescaped.",
        recommendation="Escape output.", module="injection",
        validation_status="VALIDATED", references=["https://owasp.org/xss"],
        cwe="CWE-79", cvss=7.2,
    )
    base.update(kwargs)
    return Finding(**base)


class TestSarifEnvelope(unittest.TestCase):
    def test_schema_and_version(self):
        log = build_sarif("https://example.com", [make_finding()])
        self.assertEqual(log["version"], SARIF_VERSION)
        self.assertEqual(log["$schema"], SARIF_SCHEMA)
        self.assertEqual(len(log["runs"]), 1)

    def test_driver_metadata(self):
        log = build_sarif("https://example.com", [], tool_version="9.9")
        driver = log["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "AutoSecAudit")
        self.assertEqual(driver["version"], "9.9")
        self.assertIn("github.com", driver["informationUri"])
        self.assertEqual(driver["rules"], [])

    def test_json_round_trip(self):
        log = build_sarif("https://example.com", [make_finding()])
        text = json.dumps(log)
        self.assertEqual(json.loads(text), log)


class TestSarifRules(unittest.TestCase):
    def test_rule_ids_are_slugs(self):
        self.assertEqual(rule_id_for(make_finding()),
                         "injection/reflected-xss")

    def test_rules_are_deduplicated(self):
        log = build_sarif("https://example.com",
                          [make_finding(), make_finding(endpoint="/a")])
        rules = log["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["id"], "injection/reflected-xss")
        self.assertEqual(rules[0]["helpUri"], "https://owasp.org/xss")
        self.assertEqual(rules[0]["properties"]["cwe"], "CWE-79")
        self.assertEqual(rules[0]["properties"]["cvss"], 7.2)

    def test_same_title_different_module_is_two_rules(self):
        log = build_sarif("https://example.com", [
            make_finding(module="injection"),
            make_finding(module="headers"),
        ])
        rules = log["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 2)
        self.assertEqual([r["id"] for r in rules],
                         ["headers/reflected-xss", "injection/reflected-xss"])

    def test_result_rule_index_matches_rules(self):
        log = build_sarif("https://example.com", [
            make_finding(module="injection"),
            make_finding(title="Missing CSP", module="headers"),
        ])
        rules = log["runs"][0]["tool"]["driver"]["rules"]
        for result in log["runs"][0]["results"]:
            self.assertEqual(rules[result["ruleIndex"]]["id"], result["ruleId"])


class TestSarifLevels(unittest.TestCase):
    def test_severity_mapping(self):
        expected = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        for severity, level in expected.items():
            log = build_sarif("https://example.com",
                              [make_finding(severity=severity)])
            self.assertEqual(log["runs"][0]["results"][0]["level"], level)


class TestSarifResults(unittest.TestCase):
    def test_message_and_location(self):
        log = build_sarif("https://example.com", [make_finding()])
        result = log["runs"][0]["results"][0]
        self.assertIn("Reflected XSS", result["message"]["text"])
        self.assertIn("Escape output.", result["message"]["text"])
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"],
                         "https://example.com/search?q=1")
        self.assertEqual(location["region"]["startLine"], 1)

    def test_endpoint_is_uri_encoded_and_falls_back_to_target(self):
        finding = make_finding(endpoint="https://example.com/a b/é")
        log = build_sarif("https://example.com", [finding])
        uri = log["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn(" ", uri)
        self.assertTrue(uri.startswith("https://example.com/a%20b/"))

        no_endpoint = make_finding(endpoint="")
        log = build_sarif("https://example.com/fallback", [no_endpoint])
        uri = log["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "https://example.com/fallback")

    def test_properties_carry_triage_fields(self):
        result = build_sarif("https://example.com",
                             [make_finding()])["runs"][0]["results"][0]
        props = result["properties"]
        self.assertEqual(props["confidence"], 85)
        self.assertEqual(props["module"], "injection")
        self.assertEqual(props["validation_status"], "VALIDATED")
        self.assertFalse(props["potential"])
        self.assertEqual(props["severity"], "HIGH")
        self.assertEqual(props["endpoint"], "https://example.com/search?q=1")
        self.assertEqual(props["parameter"], "q")


class TestSarifFingerprints(unittest.TestCase):
    def test_fingerprint_is_stable(self):
        a = finding_fingerprint(make_finding())
        b = finding_fingerprint(make_finding())
        self.assertEqual(a, b)
        self.assertGreaterEqual(len(a), 16)
        self.assertEqual(a, a.lower())

    def test_fingerprint_changes_with_title(self):
        self.assertNotEqual(finding_fingerprint(make_finding()),
                            finding_fingerprint(make_finding(title="SQLi")))

    def test_fingerprint_is_attached_to_result(self):
        result = build_sarif("https://example.com",
                             [make_finding()])["runs"][0]["results"][0]
        self.assertEqual(result["partialFingerprints"][FINGERPRINT_KEY],
                         finding_fingerprint(make_finding()))


class TestSarifEmptyAndAuth(unittest.TestCase):
    def test_empty_findings(self):
        log = build_sarif("https://example.com", [])
        run = log["runs"][0]
        self.assertEqual(run["results"], [])
        self.assertEqual(run["tool"]["driver"]["rules"], [])

    def test_none_authorization(self):
        log = build_sarif("https://example.com", [make_finding()],
                          authorization=None)
        invocation = log["runs"][0]["invocations"][0]
        self.assertNotIn("properties", invocation)
        self.assertTrue(invocation["executionSuccessful"])

    def test_authorization_echoes_only_supplied_fields(self):
        log = build_sarif(
            "https://example.com", [], run_started_at="2026-12-07T10:00:00Z",
            authorization={"operator": "Cam", "host": "example.com",
                           "fingerprint": "abc123"},
        )
        invocation = log["runs"][0]["invocations"][0]
        self.assertEqual(invocation["startTimeUtc"], "2026-12-07T10:00:00Z")
        auth = invocation["properties"]["authorization"]
        self.assertEqual(auth, {"operator": "Cam", "fingerprint": "abc123"})


if __name__ == "__main__":
    unittest.main()
