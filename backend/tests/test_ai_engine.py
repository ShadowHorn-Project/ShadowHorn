import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ai_engine import analyze_graph_with_ai, list_available_ai_models  # noqa: E402
from graph_pivot import build_cti_pivot_graph  # noqa: E402


class TestAIEngineAndKeyedGraph(unittest.TestCase):
    def test_list_available_ai_models_routing(self):
        empty = list_available_ai_models({})
        self.assertFalse(empty["configured"])
        self.assertTrue(all(not m["available"] for m in empty["models"]))

        with_or = list_available_ai_models({"openRouter": "sk-or-test"})
        self.assertTrue(with_or["configured"])
        self.assertTrue(all(m["available"] for m in with_or["models"]))
        self.assertTrue(any(m["family"] == "gemini" for m in with_or["models"]))
        self.assertTrue(any(m["family"] == "claude" for m in with_or["models"]))

        with_direct = list_available_ai_models({"gemini": "AIza-test", "anthropic": "sk-ant-test"})
        by_id = {m["id"]: m for m in with_direct["models"]}
        self.assertEqual(by_id["google/gemini-2.5-flash-lite"]["route"], "gemini")
        self.assertEqual(by_id["anthropic/claude-haiku-5.5"]["route"], "anthropic")
        self.assertFalse(by_id["openai/gpt-4o-mini"]["available"])

    @patch("ai_engine.call_llm")
    def test_analyze_graph_validates_node_ids_and_transforms(self, mock_llm):
        mock_llm.return_value = {
            "provider": "openrouter",
            "model": "anthropic/claude-haiku-5.5",
            "content": json.dumps({
                "threat_level": "HIGH",
                "executive_brief": "Exposed SSH and Log4j CVE linked to target domain.",
                "key_findings": ["CVE-2021-44228 detected on host."],
                "inferred_connections": [
                    # Valid new link
                    {"source_id": "n-user", "target_id": "n-dom", "relationship": "administers domain", "confidence": "high", "rationale": "Same org"},
                    # Already-existing edge -> must be filtered out
                    {"source_id": "n-dom", "target_id": "n-cve", "relationship": "dup", "confidence": "high", "rationale": "dup"},
                    # Hallucinated node ID -> must be filtered out
                    {"source_id": "n-user", "target_id": "n-fake", "relationship": "bad", "confidence": "low", "rationale": "fake"},
                ],
                "attack_paths": [
                    {"title": "RCE via Log4j", "severity": "critical", "node_ids": ["n-dom", "n-cve", "n-fake"], "summary": "Internet-exposed CVE."}
                ],
                "recommended_pivots": [
                    {"node_id": "n-dom", "transform": "deep_enrich", "value": "example.org", "reason": "Check VT/Shodan"},
                    {"node_id": "n-dom", "transform": "invalid_tf", "value": "example.org", "reason": "skip"},
                ],
            }),
        }

        res = analyze_graph_with_ai(
            nodes=[
                {"data": {"id": "n-user", "label": "@alice", "type": "username"}},
                {"data": {"id": "n-dom", "label": "example.org", "type": "threat_intel", "ioc_type": "domain"}},
                {"data": {"id": "n-cve", "label": "CVE-2021-44228", "type": "threat_intel", "ioc_type": "cve"}},
            ],
            edges=[
                {"data": {"id": "e1", "source": "n-dom", "target": "n-cve", "relationship": "vulnerable to"}},
            ],
            api_keys={"openRouter": "sk-or-test"},
            model="anthropic/claude-haiku-5.5",
        )
        self.assertEqual(res["threat_level"], "HIGH")
        self.assertEqual(len(res["inferred_connections"]), 1)
        self.assertEqual(res["inferred_connections"][0]["source_id"], "n-user")
        self.assertEqual(res["attack_paths"][0]["node_ids"], ["n-dom", "n-cve"])
        self.assertEqual(len(res["recommended_pivots"]), 1)
        self.assertEqual(res["recommended_pivots"][0]["transform"], "deep_enrich")

    def test_key_powered_cti_pivot_graph_adds_vt_shodan_abuse_otx_nodes(self):
        g = build_cti_pivot_graph(
            "root-ip",
            {
                "ioc": "45.33.32.156",
                "threat_score": {"score": 82, "severity": "critical"},
                "sources": {
                    "virustotal": {"malicious": 6, "suspicious": 1, "detection_ratio": "6/90"},
                    "abuseipdb": {"abuse_confidence_score": 80, "is_tor": True, "isp": "Example Hosting", "total_reports": 42, "country_code": "US"},
                    "shodan": {"found": True, "org": "Linode LLC", "asn": "AS63949", "hostnames": ["scanme.nmap.org"], "ports": [22, 80], "vulns": ["CVE-2023-38408"]},
                    "alienvault_otx": {"pulses": [{"name": "Exposed SSH Brute Campaign"}]},
                },
            },
        )
        labels = [n["label"] for n in g["nodes"]]
        self.assertTrue(any("VT: 6/90" in lb for lb in labels))
        self.assertTrue(any("AbuseIPDB 80% (Tor)" in lb for lb in labels))
        self.assertIn("Example Hosting", labels)
        self.assertIn("Linode LLC", labels)
        self.assertIn("scanme.nmap.org", labels)
        self.assertIn("CVE-2023-38408", labels)
        self.assertIn("Exposed SSH Brute Campaign", labels)


if __name__ == "__main__":
    unittest.main()
