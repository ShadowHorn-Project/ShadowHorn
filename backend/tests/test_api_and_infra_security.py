"""Tests for Issue #27: API key encryption-at-rest, masked GET, partial updates, and CORS hardening."""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from secret_store import ENC_PREFIX, decrypt_secret, encrypt_secret, mask_secret
from tests.test_dos_and_error_hardening import _import_app_module


class _MemApiCollection:
    def __init__(self):
        self.doc = {}

    def find_one(self, *args, **kwargs):
        return dict(self.doc) if self.doc else None

    def update_one(self, filt, update, upsert=False):
        if "$set" in update:
            self.doc.update(update["$set"])


class TestApiAndInfraSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app_mod = _import_app_module()

    def test_encrypt_decrypt_roundtrip_and_tamper_detection(self):
        secret = "a" * 64
        ct = encrypt_secret("sk-or-v1-supersecret-123456", secret)
        self.assertTrue(ct.startswith(ENC_PREFIX))
        self.assertNotIn("supersecret", ct)
        self.assertEqual(decrypt_secret(ct, secret), "sk-or-v1-supersecret-123456")
        # Tampering or wrong key must fail integrity check cleanly
        self.assertEqual(decrypt_secret(ct[:-2] + "AA", secret), "")
        self.assertEqual(decrypt_secret(ct, "b" * 64), "")
        # Legacy plaintext remains readable
        self.assertEqual(decrypt_secret("legacy-plain-key", secret), "legacy-plain-key")

    def test_mask_secret_never_reveals_full_value(self):
        self.assertEqual(mask_secret(""), "")
        self.assertEqual(mask_secret("short"), "••••••••")
        masked = mask_secret("sk-or-v1-abcdef1234567890")
        self.assertTrue(masked.startswith("sk-o"))
        self.assertTrue(masked.endswith("7890"))
        self.assertIn("••••••••", masked)
        self.assertNotIn("abcdef", masked)

    def test_save_and_get_keys_encrypts_at_rest_and_never_exposes_plaintext(self):
        mem = _MemApiCollection()
        master = "m" * 64
        with patch.object(self.app_mod, "api_collection", mem), \
             patch.object(self.app_mod, "_get_key_encryption_secret", return_value=master):
            with self.app_mod.app.test_request_context(
                "/api/save-keys",
                method="POST",
                json={"openRouter": "sk-or-secret-99887766", "virusTotal": "vt-secret-11223344"},
            ):
                resp, code = self.app_mod.save_keys.__wrapped__()
                self.assertEqual(code, 200)

            # Stored values in MongoDB must be encrypted, never plaintext
            self.assertTrue(mem.doc["openRouter"].startswith(ENC_PREFIX))
            self.assertNotIn("99887766", mem.doc["openRouter"])
            # Internal helper returns decrypted plaintext for server-side outbound calls
            saved = self.app_mod.get_saved_keys()
            self.assertEqual(saved["openRouter"], "sk-or-secret-99887766")
            self.assertEqual(saved["virusTotal"], "vt-secret-11223344")

            # GET /api/get-keys returns masked previews + no-store headers, never raw secrets
            with self.app_mod.app.test_request_context("/api/get-keys"):
                resp = self.app_mod.get_keys.__wrapped__()
                self.assertEqual(resp.status_code, 200)
                self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
                body = resp.get_json()
                self.assertTrue(body["configured"]["openRouter"])
                self.assertFalse(body["configured"]["shodan"])
                self.assertNotIn("sk-or-secret-99887766", str(body))
                self.assertIn("••••••••", body["masked"]["openRouter"])

            # Partial update (e.g., changing aiModel only) must preserve existing keys
            with self.app_mod.app.test_request_context(
                "/api/save-keys",
                method="POST",
                json={"aiModel": "google/gemini-3-flash-preview"},
            ):
                resp, code = self.app_mod.save_keys.__wrapped__()
                self.assertEqual(code, 200)
            self.assertEqual(self.app_mod.get_saved_keys()["openRouter"], "sk-or-secret-99887766")
            self.assertEqual(self.app_mod.get_saved_keys()["aiModel"], "google/gemini-3-flash-preview")

            # Non-string key values must be rejected with 400
            with self.app_mod.app.test_request_context(
                "/api/save-keys",
                method="POST",
                json={"github": ["bad", "type"]},
            ):
                resp, code = self.app_mod.save_keys.__wrapped__()
                self.assertEqual(code, 400)

    def test_default_cors_origins_not_wildcard(self):
        self.assertNotIn("*", self.app_mod._cors_origins)


if __name__ == "__main__":
    unittest.main()
