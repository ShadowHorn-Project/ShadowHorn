"""Tests for Issue #28: DoS protection, parameter clamping, ObjectId validation, and sanitized errors."""

import datetime
import os
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def _import_app_module():
    """Import backend/app.py cleanly with lightweight stubs for optional third-party deps only."""
    for mod_name in (
        "nest_asyncio",
        "openai",
        "json_repair",
        "tweepy",
        "praw",
        "feedparser",
        "lxml",
        "flask_cors",
        "duckduckgo_search",
        "ddgs",
    ):
        if mod_name not in sys.modules:
            m = types.ModuleType(mod_name)
            if mod_name == "nest_asyncio":
                m.apply = lambda: None
            elif mod_name == "flask_cors":
                m.CORS = lambda *a, **kw: None
            elif mod_name == "openai":
                m.OpenAI = MagicMock()
                m.APIError = Exception
            elif mod_name == "json_repair":
                m.repair_json = lambda s, *a, **kw: s
            elif mod_name in ("duckduckgo_search", "ddgs"):
                m.DDGS = MagicMock()
            sys.modules[mod_name] = m

    import db as db_mod
    import auth as auth_mod
    with patch.object(db_mod, "get_mongo_client", return_value=MagicMock()), \
         patch.object(auth_mod, "ensure_default_user", return_value=None):
        import app as app_mod
    return app_mod


class _DummyAggCollection:
    def __init__(self, agg_rows=None):
        self.agg_rows = agg_rows or []
        self.aggregate_calls = 0
        self.count_calls = 0

    def aggregate(self, pipeline):
        self.aggregate_calls += 1
        return list(self.agg_rows)

    def count_documents(self, query):
        self.count_calls += 1
        return 0


class TestDosAndErrorHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app_mod = _import_app_module()

    def test_parse_int_param_clamps_and_handles_invalid(self):
        parse = self.app_mod.parse_int_param
        self.assertEqual(parse("999999", 14, 1, 365), 365)
        self.assertEqual(parse("-50", 14, 1, 365), 1)
        self.assertEqual(parse("not-a-number", 14, 1, 365), 14)
        self.assertEqual(parse(None, 50, 1, 200), 50)
        self.assertEqual(parse("42", 10, 1, 100), 42)

    def test_max_content_length_configured_and_returns_413(self):
        self.assertEqual(self.app_mod.app.config.get("MAX_CONTENT_LENGTH"), 10 * 1024 * 1024)
        with self.app_mod.app.test_request_context():
            resp, code = self.app_mod.handle_payload_too_large(None)
            self.assertEqual(code, 413)
            self.assertIn("too large", resp.get_json()["error"].lower())

    def test_trends_clamps_days_and_uses_single_aggregation_per_collection(self):
        today = datetime.datetime.utcnow().date().isoformat()
        fake_coll = _DummyAggCollection(agg_rows=[{"_id": today, "cnt": 7}])
        fake_corr = _DummyAggCollection(agg_rows=[{"_id": today, "cnt": 2}])
        fake_client = MagicMock()
        fake_client.get_database.return_value.get_collection.return_value = fake_corr

        with patch.object(self.app_mod, "collections", {"GitHub": fake_coll}), \
             patch.object(self.app_mod, "client", fake_client), \
             self.app_mod.app.test_request_context("/api/trends?days=999999"):
            resp, code = self.app_mod.api_trends.__wrapped__()
            self.assertEqual(code, 200)
            body = resp.get_json()
            self.assertEqual(len(body["dates"]), 365)
            self.assertEqual(body["counts"]["GitHub"][-1], 7)
            self.assertEqual(body["counts"]["Correlation"][-1], 2)
            # Single aggregation per collection instead of 365 count_documents calls
            self.assertEqual(fake_coll.aggregate_calls, 1)
            self.assertEqual(fake_coll.count_calls, 0)

    def test_investigation_crud_rejects_invalid_objectid_with_400(self):
        with self.app_mod.app.test_request_context("/api/investigations/not-an-oid"):
            resp, code = self.app_mod.get_investigation.__wrapped__("not-an-oid")
            self.assertEqual(code, 400)
            self.assertIn("invalid", resp.get_json()["error"].lower())

        with self.app_mod.app.test_request_context("/api/investigations/bad-oid", method="DELETE"):
            resp, code = self.app_mod.delete_investigation.__wrapped__("bad-oid")
            self.assertEqual(code, 400)

        with self.app_mod.app.test_request_context("/api/investigations/bad-oid", method="PATCH", json={"name": "x"}):
            resp, code = self.app_mod.update_investigation.__wrapped__("bad-oid")
            self.assertEqual(code, 400)

    def test_internal_error_never_leaks_exception_details(self):
        secret_msg = "mongodb://admin:supersecret@internal-db:27017 failed"
        fake_inv = MagicMock()
        fake_inv.find.side_effect = RuntimeError(secret_msg)

        with patch.object(self.app_mod, "inv_collection", fake_inv), \
             self.app_mod.app.test_request_context("/api/investigations"):
            resp, code = self.app_mod.list_investigations.__wrapped__()
            self.assertEqual(code, 500)
            err = resp.get_json()["error"]
            self.assertNotIn("supersecret", err)
            self.assertNotIn("mongodb://", err)

    def test_non_dict_json_body_returns_400_not_500(self):
        with self.app_mod.app.test_request_context(
            "/api/collect-profile",
            method="POST",
            data='["not", "an", "object"]',
            content_type="application/json",
        ):
            resp, code = self.app_mod.collect_profile_route.__wrapped__()
            self.assertEqual(code, 400)

        with self.app_mod.app.test_request_context(
            "/api/save-keys",
            method="POST",
            data='12345',
            content_type="application/json",
        ):
            resp, code = self.app_mod.save_keys.__wrapped__()
            self.assertEqual(code, 400)

    def test_profiles_and_list_identifiers_handle_mixed_timestamps_and_clean_handles(self):
        class _MixedColl:
            def __init__(self, docs):
                self._docs = docs

            def find(self, *args, **kwargs):
                return list(self._docs)

        mixed_docs = [
            {
                "identifier": "alice",
                "collected_at": datetime.datetime(2026, 6, 1, 12, 0, 0),
                "data": {
                    "username": "alice_dev",
                    "results": [
                        {"title": "Some Long Search Snippet", "url": "https://example.com/page", "snippet": "snippet text", "platform": "Web"},
                    ],
                },
            },
            {"identifier": "bob", "collected_at": None, "data": {"handle": "bob_h"}},
            {"identifier": "carol", "collected_at": "2026-07-01T00:00:00Z", "data": {}},
        ]
        with patch.object(self.app_mod, "collections", {"Search Engines": _MixedColl(mixed_docs)}):
            with self.app_mod.app.test_request_context("/api/profiles"):
                resp, code = self.app_mod.api_profiles.__wrapped__()
                self.assertEqual(code, 200)
                body = resp.get_json()
                self.assertEqual(body["total"], 3)
                alice = next(p for p in body["profiles"] if p["identifier"] == "alice")
                self.assertIn("alice_dev", alice["usernames"])
                self.assertNotIn("https://example.com/page", alice["usernames"])
                self.assertNotIn("Some Long Search Snippet", alice["usernames"])

            with self.app_mod.app.test_request_context("/api/list-identifiers"):
                resp, code = self.app_mod.list_identifiers.__wrapped__()
                self.assertEqual(code, 200)
                self.assertEqual(len(resp.get_json()["identifiers"]), 3)


if __name__ == "__main__":
    unittest.main()
