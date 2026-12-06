"""Tests for the authorization gate, scope and HTTP scope guard."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

# Point the store at a throwaway directory *before* importing the module,
# so tests never read or write a real installation's records.
_TMP = tempfile.mkdtemp(prefix="asa-authz-")
os.environ["AUTOSECAUDIT_AUTHZ_DIR"] = _TMP

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules import authz
from modules.authz import AuthorizationError, Scope
from modules.http_client import HttpClient

ATTEST = "I own lab.example.test and authorize this security assessment"


class TestAuthorizationRecords(unittest.TestCase):
    def setUp(self):
        for name in os.listdir(_TMP):
            path = os.path.join(_TMP, name)
            if os.path.isfile(path):
                os.remove(path)
        self._audit_path = authz.AUDIT_PATH

    def _record(self, host="lab.example.test", **kwargs):
        return authz.authorize(host, "operator", ATTEST, **kwargs)

    def test_attestation_is_required(self):
        with self.assertRaises(AuthorizationError):
            authz.authorize("lab.example.test", "operator", "trust me")
        with self.assertRaises(AuthorizationError):
            authz.authorize("lab.example.test", "", ATTEST)

    def test_roundtrip_and_signature(self):
        rec = self._record()
        self.assertTrue(rec.signature_valid())
        loaded = authz.verify_record("lab.example.test")
        self.assertEqual(loaded.operator, "operator")
        self.assertEqual(loaded.statement, ATTEST)
        self.assertFalse(loaded.expired())

    def test_tampered_record_is_rejected(self):
        rec = self._record()
        path = authz.record_path(rec.host)
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        data["statement"] = "I own somebody else's site"
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        with self.assertRaises(AuthorizationError):
            authz.verify_record(rec.host)

    def test_expired_record_is_rejected(self):
        rec = self._record()
        rec.expires_at = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        rec.seal()
        with open(authz.record_path(rec.host), "w", encoding="utf-8") as handle:
            handle.write(rec.to_json())
        with self.assertRaises(AuthorizationError):
            authz.verify_record(rec.host)

    def test_record_does_not_cover_unrelated_host(self):
        self._record("lab.example.test")
        with self.assertRaises(AuthorizationError):
            authz.verify_record("evil.example.test")
        with self.assertRaises(AuthorizationError):
            authz.verify_record("lab.example.test.evil.test")

    def test_record_covers_subdomains(self):
        rec = self._record("example.test")
        self.assertTrue(rec.covers("www.example.test"))
        self.assertTrue(rec.covers("api.eu.example.test"))
        self.assertFalse(rec.covers("notexample.test"))

    def test_extra_hosts_must_stay_in_namespace(self):
        self._record("example.test", extra_hosts=["cdn.example.test"])
        with self.assertRaises(AuthorizationError):
            authz.authorize("example.test", "operator", ATTEST,
                            extra_hosts=["other.test"])

    def test_proof_required_when_policy_says_so(self):
        self._record("example.test")
        with self.assertRaises(AuthorizationError):
            authz.verify_record("example.test", require_proof=True)

    def test_revoke_removes_record(self):
        rec = self._record("revoke.example.test")
        authz.revoke(rec.host, "operator")
        with self.assertRaises(AuthorizationError):
            authz.verify_record(rec.host)

    def test_audit_log_is_written(self):
        rec = self._record("audit.example.test")
        authz.log_scan_start(rec, "standard")
        with open(self._audit_path, "r", encoding="utf-8") as handle:
            entries = [json.loads(line) for line in handle if line.strip()]
        events = [e["event"] for e in entries]
        self.assertIn("authorize", events)
        self.assertIn("scan-start", events)
        for entry in entries:
            sig = entry.pop("signature")
            self.assertEqual(sig, authz.sign_payload(entry))


class TestScope(unittest.TestCase):
    def test_allows_apex_and_subdomains(self):
        scope = Scope("example.test")
        self.assertTrue(scope.allows("example.test"))
        self.assertTrue(scope.allows("www.example.test"))
        self.assertTrue(scope.allows_url("https://api.example.test/v1"))
        self.assertFalse(scope.allows("evilexample.test"))
        self.assertFalse(scope.allows("example.test.attacker.tld"))

    def test_ip_scope_has_no_subdomains(self):
        scope = Scope("127.0.0.1")
        self.assertTrue(scope.allows("127.0.0.1"))
        self.assertFalse(scope.allows("1.127.0.0.1"))


class TestHttpScopeGuard(unittest.TestCase):
    def test_out_of_scope_request_is_refused_without_network(self):
        client = HttpClient(scope=Scope("example.test"), cache=False)
        self.assertIsNone(client.request("GET", "http://unrelated.test/"))
        self.assertEqual(client.blocked_count, 1)
        self.assertIn("unrelated.test", client.blocked_hosts)

    def test_private_destination_refused(self):
        # in scope, but private: the private-address guard must refuse it
        client = HttpClient(scope=Scope("127.0.0.1"), cache=False,
                            allow_private=False)
        self.assertIsNone(client.request("GET", "http://127.0.0.1:8080/"))
        self.assertEqual(client.blocked_count, 1)

    def test_local_lab_allows_private_target(self):
        client = HttpClient(scope=Scope("127.0.0.1"), cache=False)
        self.assertTrue(client.check_url("http://127.0.0.1:8081/login"))
        self.assertFalse(client.check_url("http://127.0.0.1.evil.test/"))


class TestReportAuthorization(unittest.TestCase):
    """Every report must carry the authorization record it was produced under."""

    def test_reports_embed_authorization_fingerprint(self):
        rec = authz.authorize("report.example.test", "operator", ATTEST)
        summary = {
            "host": rec.host, "operator": rec.operator, "engagement": "",
            "statement": rec.statement, "created_at": rec.created_at,
            "expires_at": rec.expires_at, "verified": False,
            "verified_at": "", "fingerprint": rec.fingerprint(),
            "scope_guard_blocked": 2,
        }
        from modules.reporting import ReportGenerator
        gen = ReportGenerator(tempfile.mkdtemp(prefix="asa-report-"))

        json_path = gen.generate_json("https://report.example.test", "standard",
                                      1.0, [], authorization=summary)
        with open(json_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertEqual(data["authorization"]["fingerprint"], rec.fingerprint())
        self.assertEqual(len(rec.fingerprint()), 64)

        html_path = gen.generate_html("https://report.example.test", "standard",
                                      1.0, [], authorization=summary)
        with open(html_path, "r", encoding="utf-8") as handle:
            markup = handle.read()
        self.assertIn("Authorization", markup)
        self.assertIn(rec.fingerprint(), markup)

        md_path = gen.generate_markdown("https://report.example.test", "standard",
                                        1.0, [], authorization=summary)
        with open(md_path, "r", encoding="utf-8") as handle:
            markdown = handle.read()
        self.assertIn("Record fingerprint", markdown)

    def test_fingerprint_changes_with_attestation(self):
        first = authz.authorize("fp.example.test", "operator", ATTEST)
        second = authz.authorize("fp.example.test", "operator",
                                 ATTEST + " (renewed)")
        self.assertNotEqual(first.fingerprint(), second.fingerprint())


if __name__ == "__main__":
    unittest.main()
