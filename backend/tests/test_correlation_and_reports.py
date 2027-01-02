import os
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import comprehensive_report as comp


def _import_openai_correlation():
    if "openai" not in sys.modules:
        fake_openai = types.ModuleType("openai")
        fake_openai.OpenAI = MagicMock()
        fake_openai.APIError = Exception
        sys.modules["openai"] = fake_openai
    elif not hasattr(sys.modules["openai"], "APIError"):
        sys.modules["openai"].APIError = Exception
    if "json_repair" not in sys.modules:
        fake_jr = types.ModuleType("json_repair")
        fake_jr.repair_json = lambda s: s
        sys.modules["json_repair"] = fake_jr
    import openai_correlation as oc
    return oc


class TestComprehensiveReportSafety(unittest.TestCase):
    def test_handles_null_stars_forks_urls_handles_and_zero_threats(self):
        profile = {
            "name": "Alice Dev",
            "summary": {"unexpected": "dict"},
            "compromised": False,
            "usernames": {
                "github": {"handle": None, "url": None, "bio": None},
                "reddit": {"handle": "alice_r", "url": "https://reddit.com/u/alice_r"},
            },
            "emails": ["alice@example.org"],
            "repositories": [
                {"name": "repo1", "stars": None, "forks": None, "url": None},
                {"name": "repo2", "stars": 5, "forks": 2, "url": "https://github.com/alice/repo2"},
            ],
            "relationship_graph": [],
            "key_timelines": [],
            "links": {},
        }
        fake_coll = MagicMock()
        fake_coll.find_one.return_value = {"identifier": "alice", "result": profile}
        fake_db = MagicMock()
        fake_db.get_collection.return_value = fake_coll
        fake_client = MagicMock()
        fake_client.get_database.return_value = fake_db

        with patch("comprehensive_report.get_mongo_client", return_value=fake_client):
            rep = comp.generate_comprehensive_report("alice", "mongodb://unused")

        self.assertNotIn("error", rep)
        self.assertEqual(rep["counts"]["total_stars"], 5)
        self.assertEqual(rep["threat_analysis"]["threat_count"], 1)
        ioc_section = next(s for s in rep["sections"] if "Indicators" in s["title"])
        for item in ioc_section["items"]:
            self.assertNotIn("None", str(item["value"]))
        plat_section = next(s for s in rep["sections"] if "Platform" in s["title"])
        for item in plat_section["items"]:
            self.assertNotIn("Handle: None", str(item["value"]))

        # Profile with zero threat indicators must report threat_count == 0 (not 1)
        clean_profile = {**profile, "repositories": []}
        fake_coll.find_one.return_value = {"identifier": "alice_clean", "result": clean_profile}
        with patch("comprehensive_report.get_mongo_client", return_value=fake_client):
            clean_rep = comp.generate_comprehensive_report("alice_clean", "mongodb://unused")
        self.assertEqual(clean_rep["threat_analysis"]["threat_count"], 0)


class TestCorrelationFixes(unittest.TestCase):
    def test_rule_based_correlation_keeps_real_name_and_modern_collectors(self):
        oc = _import_openai_correlation()

        entries = [
            {
                "collection": "github",
                "identifier": "torvalds",
                "data": {
                    "data": {
                        "user": {
                            "login": "torvalds",
                            "name": "Linus Torvalds",
                            "email": "Torvalds@Linux-Foundation.ORG",
                            "html_url": "https://github.com/torvalds",
                            "location": "Portland, OR",
                        },
                        "repos": [{"name": "linux", "stargazers_count": 100, "forks_count": 50}],
                    }
                },
            },
            {
                "collection": "username_hunter",
                "identifier": "torvalds",
                "data": {
                    "username": "torvalds",
                    "found_profiles": [
                        {"site": "Bluesky", "url": "https://bsky.app/profile/torvalds.bsky.social", "metadata": {}}
                    ],
                    "pivots": {"emails": ["Linus@Kernel.ORG"], "websites": ["https://kernel.org"]},
                },
            },
            {
                "collection": "email_intel",
                "identifier": "torvalds",
                "data": {
                    "email": "Torvalds@Linux-Foundation.ORG",
                    "breaches": {"breach_count": 2},
                    "hudsonrock": {"compromised": False, "stealers_count": 0},
                    "pgp": {"alternate_emails": ["ALT@KERNEL.ORG"]},
                },
            },
        ]
        res = oc._rule_based_correlation(entries, identifier="torvalds")
        self.assertEqual(res["name"], "Linus Torvalds")
        self.assertEqual(res["links"].get("github"), "https://github.com/torvalds")
        self.assertIn("bluesky", res["usernames"])
        self.assertIn("torvalds@linux-foundation.org", res["emails"])
        self.assertIn("alt@kernel.org", res["emails"])
        self.assertTrue(res["compromised"])

        # _coerce_profile_schema must preserve _deep_clean_meta
        res["_deep_clean_meta"] = {"mode": "deep_clean", "platforms_cleaned": 3}
        coerced = oc._coerce_profile_schema(res)
        self.assertEqual(coerced["_deep_clean_meta"]["platforms_cleaned"], 3)

    def test_run_correlation_does_not_leak_disk_files_when_db_empty(self):
        oc = _import_openai_correlation()

        fake_coll = MagicMock()
        fake_coll.find_one.return_value = None
        fake_db = MagicMock()
        fake_db.get_collection.return_value = fake_coll
        fake_client = MagicMock()
        fake_client.get_database.return_value = fake_db

        with patch("db.get_mongo_client", return_value=fake_client):
            with patch.object(oc, "load_osint_files") as mock_load:
                res = oc.run_correlation(identifier="missing_target")
        mock_load.assert_not_called()
        self.assertIn("error", res)


if __name__ == "__main__":
    unittest.main()
