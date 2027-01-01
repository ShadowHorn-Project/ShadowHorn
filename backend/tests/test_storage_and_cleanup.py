import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import storage_utils as su


class TestStorageUtils(unittest.TestCase):
    def test_atomic_safe_write_json_and_stale_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_path = Path(tmp) / "alice_GitHub_20250101.json"
            old_path.write_text('{"old": true}', encoding="utf-8")

            written = su.safe_write_json(
                "alice_GitHub_20260101.json",
                {"new": True},
                primary_dir=tmp,
                cleanup_glob="alice_GitHub_*.json",
            )
            self.assertIsNotNone(written)
            self.assertTrue(Path(written).exists())
            self.assertFalse(old_path.exists())
            self.assertEqual(json.loads(Path(written).read_text(encoding="utf-8")), {"new": True})

    def test_iter_results_dirs_deduplicates(self):
        dirs = su.iter_results_dirs("osint_results")
        self.assertGreaterEqual(len(dirs), 1)
        self.assertEqual(len({str(d.resolve()) for d in dirs}), len(dirs))

    def test_get_writable_results_dir_uses_unique_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = su.get_writable_results_dir(tmp)
            self.assertEqual(p, Path(tmp))
            # No leftover probe files
            self.assertEqual(list(Path(tmp).glob(".write_probe*")), [])


class TestCleanupSemantics(unittest.TestCase):
    def test_cleanup_selective_collections_and_email_and_fallback_files(self):
        # Verify selective cleanup logic and email/snapchat/fallback file purging
        with tempfile.TemporaryDirectory() as primary_dir, tempfile.TemporaryDirectory() as fallback_dir:
            p_email = Path(primary_dir) / "alice_example.com_Email_Intel_123.json"
            p_snap = Path(primary_dir) / "snapchat_alice_123.json"
            p_other = Path(primary_dir) / "bob_GitHub_123.json"
            f_email = Path(fallback_dir) / "alice_example.com_GitHub_999.json"
            for fp in (p_email, p_snap, p_other, f_email):
                fp.write_text("{}", encoding="utf-8")

            with patch.object(su, "FALLBACK_RESULTS_DIR", fallback_dir):
                dirs = su.iter_results_dirs(primary_dir)
                self.assertEqual(len(dirs), 2)

                file_ident = su.sanitize_filename_part("alice@example.com")
                self.assertEqual(file_ident, "alice_example.com")

                removed = 0
                for d in dirs:
                    for fp in d.glob(f"{file_ident}_*.json"):
                        fp.unlink()
                        removed += 1

                self.assertEqual(removed, 2)
                self.assertFalse(p_email.exists())
                self.assertFalse(f_email.exists())
                self.assertTrue(p_other.exists())
                self.assertTrue(p_snap.exists())


if __name__ == "__main__":
    unittest.main()
