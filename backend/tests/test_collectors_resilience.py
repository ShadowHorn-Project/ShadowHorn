"""Unit tests verifying resilient error handling & safe storage across all legacy collectors."""

import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import breach_directory
import duckduckgo_collector
import github_collector
import reddit_collector
import stackoverflow_collector
import storage_utils
import twitter_collector


class TestStorageUtils(unittest.TestCase):
    def test_sanitize_filename_part_strips_traversal(self):
        self.assertEqual(storage_utils.sanitize_filename_part("../../etc/passwd"), "etc_passwd")
        self.assertEqual(storage_utils.sanitize_filename_part("Muhammad Munib Nawaz"), "Muhammad_Munib_Nawaz")
        self.assertEqual(storage_utils.sanitize_filename_part("///"), "query")

    def test_safe_write_json_falls_back_on_permission_error(self):
        real_open = open
        call_count = {"n": 0}

        def fake_open(path, mode="r", *args, **kwargs):
            if "w" in mode and "forbidden_dir" in str(path):
                call_count["n"] += 1
                raise PermissionError("Permission denied")
            return real_open(path, mode, *args, **kwargs)

        with patch("builtins.open", side_effect=fake_open):
            written = storage_utils.safe_write_json(
                "unit_test_fallback.json",
                {"ok": True},
                primary_dir="forbidden_dir",
            )
        self.assertIsNotNone(written)
        self.assertIn("shadowhorn_osint_results", written)
        self.assertTrue(Path(written).exists())
        Path(written).unlink(missing_ok=True)


class TestGitHubCollectorResilience(unittest.TestCase):
    @patch("github_collector.requests.get")
    def test_404_short_circuits_cleanly(self, mock_get):
        resp = MagicMock(status_code=404, headers={}, text="Not Found")
        mock_get.return_value = resp
        res = github_collector.collect_osint("nonexistent_user_xyz", "")
        self.assertEqual(res["status"], "not_found")
        self.assertIn("was not found", res["notice"])
        # Should stop after 1 request instead of making 8
        self.assertEqual(mock_get.call_count, 1)

    @patch("github_collector.requests.get")
    def test_403_rate_limit_returns_structured_notice(self, mock_get):
        resp = MagicMock(
            status_code=403,
            headers={"X-RateLimit-Reset": "9999999999"},
            text="API rate limit exceeded",
        )
        mock_get.return_value = resp
        res = github_collector.collect_osint("torvalds", "")
        self.assertEqual(res["status"], "rate_limited")
        self.assertGreater(res["wait_seconds"], 0)
        self.assertIn("rate limit", res["notice"].lower())

    @patch("github_collector.requests.get")
    def test_non_list_followers_does_not_crash(self, mock_get):
        ok_user = MagicMock(status_code=200, headers={})
        ok_user.json.return_value = {"login": "demo", "id": 1}
        bad_dict = MagicMock(status_code=200, headers={})
        bad_dict.json.return_value = {"message": "unexpected dict"}
        mock_get.side_effect = [ok_user] + [bad_dict] * 10
        res = github_collector.collect_osint("demo", "")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["data"]["followers_sample"], [])
        self.assertEqual(res["data"]["orgs"], [])


class TestRedditCollectorResilience(unittest.TestCase):
    @patch("reddit_collector.requests.get")
    def test_429_tries_fallback_and_returns_rate_limited(self, mock_get):
        mock_get.return_value = MagicMock(status_code=429)
        res = reddit_collector.collect_osint("spez")
        self.assertEqual(res["status"], "rate_limited")
        self.assertIn("rate-limited", res["notice"].lower())
        # Should try both www.reddit.com and old.reddit.com
        self.assertEqual(mock_get.call_count, 2)

    @patch("reddit_collector.requests.get")
    def test_404_returns_not_found(self, mock_get):
        mock_get.return_value = MagicMock(status_code=404)
        res = reddit_collector.collect_osint("does_not_exist_999")
        self.assertEqual(res["status"], "not_found")
        self.assertIn("not found", res["notice"].lower())


class TestStackOverflowCollectorResilience(unittest.TestCase):
    @patch("stackoverflow_collector.requests.get")
    def test_429_does_not_raise_http_error(self, mock_get):
        import requests

        resp = MagicMock(status_code=429)
        err = requests.HTTPError("429 Too Many Requests", response=resp)
        resp.raise_for_status.side_effect = err
        mock_get.return_value = resp
        res = stackoverflow_collector.collect_osint("jonskeet")
        self.assertEqual(res["status"], "rate_limited")
        self.assertEqual(res["total_results"], 0)
        self.assertIn("throttled", res["notice"].lower())


class TestOptionalKeyCollectors(unittest.TestCase):
    def test_twitter_missing_key_returns_requires_api_key(self):
        res = twitter_collector.collect_osint("jack", "")
        self.assertEqual(res["status"], "requires_api_key")
        self.assertIn("Settings", res["notice"])

    def test_breachdirectory_missing_key_returns_requires_api_key(self):
        res = breach_directory.fetch_breachdirectory("user@example.com", "")
        self.assertEqual(res["status"], "requires_api_key")
        self.assertIn("Settings", res["notice"])


class TestSearchEngineFallback(unittest.TestCase):
    def test_duckduckgo_throttle_falls_back_to_public_apis(self):
        tool = duckduckgo_collector.DuckDuckGoOSINT()

        async def fake_ddg_html(session, query):
            return [], "rate_limited"

        async def fake_ia(session, query):
            return []

        async def fake_wiki(session, query):
            return [
                tool._build_entry(
                    "Linus Torvalds",
                    "https://en.wikipedia.org/wiki/Linus_Torvalds",
                    "Creator of Linux",
                    query,
                    "Wikipedia",
                )
            ]

        async def fake_hn(session, query):
            return [
                tool._build_entry(
                    "Linux 6.x",
                    "https://news.ycombinator.com/item?id=12345",
                    "Discussion",
                    query,
                    "Hacker News",
                )
            ]

        with patch.object(tool, "fetch_duckduckgo_html", side_effect=fake_ddg_html), \
             patch.object(tool, "fetch_ddg_instant_answer", side_effect=fake_ia), \
             patch.object(tool, "fetch_wikipedia_search", side_effect=fake_wiki), \
             patch.object(tool, "fetch_hackernews_mentions", side_effect=fake_hn):
            res = asyncio.run(tool.search_web("Linus Torvalds"))

        self.assertEqual(res["status"], "partial")
        self.assertEqual(res["total_results"], 2)
        self.assertIn("Wikipedia", res["sources_used"])
        self.assertIn("Hacker News", res["sources_used"])
        self.assertIn("throttled", res["notice"].lower())


class TestCollectorSafetyAndAccuracy(unittest.TestCase):
    def test_compromise_checker_redacts_passwords_and_marks_unavailable(self):
        import compromise_checker as cc

        # Plaintext passwords in COMB lines must be masked before storage
        self.assertEqual(cc._redact_comb_line("alice@example.com:SuperSecret99"), "alice@example.com:************")
        self.assertTrue(cc.is_email("alice@example.com"))
        self.assertFalse(cc.is_email("alice@example.com trailing"))

        # Single confirmed breach must be AT RISK (never SAFE)
        score, status = cc.compute_score({"comb_leaks_found": 0}, {"total_user_services": None, "stealers": []}, {"breach_count": 1})
        self.assertEqual(score, 8)
        self.assertEqual(status, "AT RISK")

        # When all feeds fail, status must be UNAVAILABLE (never SAFE)
        with patch.object(cc, "fetch_comb_leaks", return_value=({"comb_leaks_found": 0, "comb_leaks": []}, "COMB down")), \
             patch.object(cc, "fetch_hudsonrock", return_value=({"stealers": []}, "HR 400")), \
             patch.object(cc, "fetch_xposedornot_breaches", return_value=({"breach_count": 0, "breaches": []}, "XON 503")), \
             patch.object(cc, "save_compromise_result", return_value=None):
            res = cc.check_user_compromise("alice@example.com")
        self.assertEqual(res["status"], "UNAVAILABLE")

    def test_reddit_null_timestamp_and_breachdirectory_http200_error(self):
        import breach_directory as bd

        self.assertIsNone(reddit_collector._fmt_utc_ts(None))

        fake_resp = MagicMock(status_code=200)
        fake_resp.json.return_value = {"success": False, "message": "Invalid subscription"}
        with patch("breach_directory.requests.get", return_value=fake_resp), \
             patch("breach_directory.safe_write_json", return_value=None):
            res = bd.fetch_breachdirectory("alice@example.com", "key123")
        self.assertEqual(res["status"], "unavailable")
        self.assertIn("Invalid subscription", res["notice"])

    def test_github_429_rate_limit_sets_wait_seconds(self):
        fake_resp = MagicMock(status_code=429, headers={"Retry-After": "42"}, text="secondary rate limit")
        with patch("github_collector.requests.get", return_value=fake_resp):
            data, warn, wait = github_collector.safe_get("https://api.github.com/users/torvalds", "")
        self.assertEqual(data, {})
        self.assertEqual(wait, 42)
        self.assertIn("rate limit", warn.lower())


if __name__ == "__main__":
    unittest.main()
