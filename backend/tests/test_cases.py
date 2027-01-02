import os
import re
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from cases import (  # noqa: E402
    create_case,
    delete_case,
    get_case,
    list_cases,
    render_case_html,
    render_case_markdown,
    sync_graph_into_case,
    update_case,
)


class _FakeCursor:
    def __init__(self, docs):
        self._docs = list(docs)

    def sort(self, key, direction):
        self._docs.sort(key=lambda d: d.get(key) or "", reverse=(direction < 0))
        return self

    def limit(self, n):
        self._docs = self._docs[:n]
        return self

    def __iter__(self):
        return iter(self._docs)


class _FakeDeleteResult:
    def __init__(self, count):
        self.deleted_count = count


class _FakeCollection:
    def __init__(self):
        self.docs = []

    def insert_one(self, doc):
        self.docs.append(dict(doc))

    @staticmethod
    def _matches(doc, filt):
        for k, v in (filt or {}).items():
            if k == "$or":
                if not any(_FakeCollection._matches(doc, clause) for clause in v):
                    return False
            elif isinstance(v, dict) and "$regex" in v:
                flags = re.IGNORECASE if "i" in str(v.get("$options", "")) else 0
                pat = re.compile(v["$regex"], flags)
                val = doc.get(k)
                if isinstance(val, list):
                    if not any(pat.search(str(item)) for item in val):
                        return False
                elif not pat.search(str(val or "")):
                    return False
            elif doc.get(k) != v:
                return False
        return True

    def find(self, filt, projection=None):
        matched = []
        for d in self.docs:
            if self._matches(d, filt):
                if projection:
                    matched.append({k: d.get(k) for k, inc in projection.items() if inc})
                else:
                    matched.append(dict(d))
        return _FakeCursor(matched)

    def find_one(self, filt, projection=None):
        for d in self.docs:
            if all(d.get(k) == v for k, v in (filt or {}).items()):
                return dict(d)
        return None

    def update_one(self, filt, update):
        for d in self.docs:
            if all(d.get(k) == v for k, v in (filt or {}).items()):
                d.update(update.get("$set") or {})
                return

    def delete_one(self, filt):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not all(d.get(k) == v for k, v in (filt or {}).items())]
        return _FakeDeleteResult(before - len(self.docs))


class TestPersistentCases(unittest.TestCase):
    def setUp(self):
        self.col = _FakeCollection()

    def test_create_list_get_update_delete_lifecycle(self):
        created = create_case(
            self.col,
            {
                "title": "Actor Investigation: torvalds",
                "description": "Initial pivot from handle",
                "severity": "high",
                "tags": ["OSINT", "Linux", "osint"],
                "nodes": [
                    {"data": {"id": "root-1", "label": "@torvalds", "effType": "root", "isRoot": True}, "position": {"x": 10, "y": 20}},
                    {"data": {"id": "em-1", "label": "torvalds@linux-foundation.org", "effType": "email"}},
                ],
                "edges": [{"data": {"id": "e1", "source": "root-1", "target": "em-1", "relationship": "mined email"}}],
                "trail": [{"time": "12:00:00", "action": "username hunt", "target": "torvalds", "summary": "+2 nodes"}],
            },
        )
        self.assertTrue(created["id"].startswith("case_"))
        self.assertEqual(created["node_count"], 2)
        self.assertEqual(created["edge_count"], 1)
        self.assertEqual(created["tags"], ["osint", "linux"])

        fetched = get_case(self.col, created["id"])
        self.assertEqual(fetched["title"], "Actor Investigation: torvalds")
        self.assertEqual(len(fetched["nodes"]), 2)

        updated = update_case(self.col, created["id"], {"status": "in_progress", "notes": "Verified PGP key."})
        self.assertEqual(updated["status"], "in_progress")
        self.assertEqual(updated["notes"], "Verified PGP key.")

        listed = list_cases(self.col, status="in_progress", query="torvalds")
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["id"], created["id"])

        self.assertTrue(delete_case(self.col, created["id"]))
        self.assertIsNone(get_case(self.col, created["id"]))

    def test_validation_rejects_empty_title_and_invalid_severity(self):
        with self.assertRaises(ValueError):
            create_case(self.col, {"title": "   "})
        with self.assertRaises(ValueError):
            create_case(self.col, {"title": "Valid", "severity": "super-critical"})

    def test_html_report_escapes_xss_and_renders_entities(self):
        c = create_case(
            self.col,
            {
                "title": "Case <script>alert(1)</script>",
                "notes": "<b>unsafe</b> note",
                "severity": "critical",
                "nodes": [
                    {
                        "data": {
                            "id": "cve-1",
                            "label": "CVE-2021-44228",
                            "effType": "cve",
                            "url": "javascript:alert(1)",
                            "description": "<img src=x onerror=alert(1)>",
                        }
                    }
                ],
                "edges": [],
            },
        )
        html_out = render_case_html(c)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertNotIn('href="javascript:alert(1)"', html_out)
        self.assertIn("CVE-2021-44228", html_out)

        md_out = render_case_markdown(c)
        self.assertIn("# ShadowHorn Case Report:", md_out)
        self.assertIn("CVE-2021-44228", md_out)

    def test_sync_graph_into_case_preserves_positions_and_deduplicates(self):
        c = create_case(
            self.col,
            {
                "title": "Profile: alice",
                "source_profile_id": "prof_abc123",
                "nodes": [
                    {"data": {"id": "root-1", "label": "@alice", "isRoot": True}, "position": {"x": 120, "y": 240}},
                ],
                "edges": [],
            },
        )
        synced = sync_graph_into_case(
            self.col,
            c["id"],
            new_nodes=[
                {"id": "root-1", "label": "@alice", "isRoot": True},
                {"id": "art-1", "label": "phone: +1-555-0100", "type": "activity"},
            ],
            new_edges=[
                {"id": "e-1", "source": "root-1", "target": "art-1", "relationship": "manual phone"},
            ],
            new_trail=[{"time": "12:00:00", "action": "enrich", "target": "alice@corp.com", "summary": "+1 node"}],
        )
        self.assertEqual(synced["node_count"], 2)
        self.assertEqual(synced["edge_count"], 1)
        root_entry = next(n for n in synced["nodes"] if n["data"]["id"] == "root-1")
        self.assertEqual(root_entry["position"], {"x": 120, "y": 240})
        self.assertEqual(synced["source_profile_id"], "prof_abc123")

    def test_sync_graph_into_case_prunes_deleted_artifacts_and_syncs_metadata(self):
        c = create_case(
            self.col,
            {
                "title": "Profile: bob",
                "nodes": [
                    {"data": {"id": "root-1", "label": "@bob", "isRoot": True}, "position": {"x": 50, "y": 60}},
                    {"data": {"id": "artifact-del1", "label": "phone: 123", "type": "activity"}},
                ],
                "edges": [
                    {"data": {"id": "e-art", "source": "root-1", "target": "artifact-del1", "relationship": "manual phone"}},
                ],
            },
        )
        synced = sync_graph_into_case(
            self.col,
            c["id"],
            new_nodes=[{"id": "root-1", "label": "@bob", "isRoot": True}],
            new_edges=[],
            prune_prefix="artifact-",
            metadata_patch={"notes": "Updated analyst note", "tags": ["vip", "reviewed"]},
        )
        self.assertEqual(synced["node_count"], 1)
        self.assertEqual(synced["edge_count"], 0)
        self.assertEqual(synced["notes"], "Updated analyst note")
        self.assertEqual(synced["tags"], ["vip", "reviewed"])
        self.assertEqual(synced["nodes"][0]["position"], {"x": 50, "y": 60})

    def test_list_cases_searches_before_limit(self):
        # Insert 1 old matching case followed by 5 newer non-matching cases; limit=3 must still find the old match
        old_case = create_case(self.col, {"title": "Needle Investigation Alpha"})
        self.col.docs[-1]["updated_at"] = "2025-01-01T00:00:00Z"
        for i in range(5):
            create_case(self.col, {"title": f"Noise Case {i}"})
            self.col.docs[-1]["updated_at"] = f"2026-01-0{i + 1}T00:00:00Z"

        found = list_cases(self.col, query="Needle", limit=3)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["id"], old_case["id"])


if __name__ == "__main__":
    unittest.main()
