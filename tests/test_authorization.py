"""Tests for proof-of-ownership verification and target normalization."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.authorization import (
    TOKEN_PREFIX,
    WELL_KNOWN_PATH,
    OwnershipVerifier,
    generate_token,
    is_ip_address,
    normalize_target,
    verification_instructions,
)


class TestToken(unittest.TestCase):
    def test_format(self):
        token = generate_token()
        self.assertTrue(token.startswith(TOKEN_PREFIX))
        self.assertEqual(len(token), len(TOKEN_PREFIX) + 32)

    def test_unique(self):
        self.assertNotEqual(generate_token(), generate_token())


class TestTargetNormalization(unittest.TestCase):
    def test_bare_domain_gets_https(self):
        self.assertEqual(normalize_target("example.com"), "https://example.com")

    def test_host_with_port(self):
        self.assertEqual(
            normalize_target("192.0.2.10:8443"), "https://192.0.2.10:8443")

    def test_scheme_is_preserved(self):
        self.assertEqual(
            normalize_target("http://example.com/app"), "http://example.com/app")

    def test_empty(self):
        self.assertEqual(normalize_target("   "), "")

    def test_ip_detection(self):
        self.assertTrue(is_ip_address("192.0.2.10"))
        self.assertTrue(is_ip_address("::1"))
        self.assertFalse(is_ip_address("example.com"))


class TestInstructions(unittest.TestCase):
    def test_domain_instructions(self):
        text = verification_instructions("https://example.com", "tok123")
        self.assertIn("_autosecaudit.example.com", text)
        self.assertIn(WELL_KNOWN_PATH, text)
        self.assertIn("tok123", text)

    def test_ip_instructions_use_origin(self):
        text = verification_instructions("192.0.2.10:8080", "tok123")
        self.assertIn("https://192.0.2.10:8080", text)
        self.assertIn(WELL_KNOWN_PATH, text)


class TestOwnershipVerifier(unittest.TestCase):
    TOKEN = "autosecaudit-verify-deadbeef"

    def _verifier(self, fetch, target="https://example.com"):
        return OwnershipVerifier(
            target, self.TOKEN, check_dns=False, fetch_text=fetch)

    def test_well_known_file_with_token(self):
        seen = []

        def fetch(url):
            seen.append(url)
            return "hello\n" + self.TOKEN + "\n"

        result = self._verifier(fetch).verify()
        self.assertTrue(result.verified)
        self.assertEqual(result.method, "http")
        self.assertEqual(seen[0], "https://example.com" + WELL_KNOWN_PATH)

    def test_wrong_token_is_not_verified(self):
        result = self._verifier(lambda url: "someone else's token").verify()
        self.assertFalse(result.verified)

    def test_missing_token_is_not_verified(self):
        verifier = OwnershipVerifier(
            "https://example.com", "", check_dns=False,
            fetch_text=lambda url: self.TOKEN)
        self.assertFalse(verifier.verify().verified)

    def test_https_falls_back_to_http(self):
        urls = []

        def fetch(url):
            urls.append(url)
            return self.TOKEN if url.startswith("http://") else None

        result = self._verifier(fetch).verify()
        self.assertTrue(result.verified)
        self.assertEqual(len(urls), 2)

    def test_ip_target_skips_dns(self):
        verifier = OwnershipVerifier(
            "https://192.0.2.10", self.TOKEN, check_dns=True,
            fetch_text=lambda url: self.TOKEN)
        result = verifier.verify()
        self.assertTrue(result.verified)
        self.assertEqual(result.method, "http")


if __name__ == "__main__":
    unittest.main()
