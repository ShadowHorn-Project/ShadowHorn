import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from unified_profiler import (  # noqa: E402
    _build_unified_graph,
    apply_profile_updates,
    compute_unified_correlation,
    detect_profile_target,
    render_profile_html,
)


class TestUnifiedProfiler(unittest.TestCase):
    def test_detect_profile_target_variants(self):
        self.assertEqual(detect_profile_target("@torvalds"), ("torvalds", "username"))
        self.assertEqual(detect_profile_target("alice@example.com"), ("alice@example.com", "email"))
        self.assertEqual(detect_profile_target("https://nmap.org/docs"), ("nmap.org", "domain"))
        self.assertEqual(detect_profile_target("1[.]1[.]1[.]1"), ("1.1.1.1", "ip"))

    def test_compute_unified_correlation_keyless_and_api_modes(self):
        corr = compute_unified_correlation(
            target="torvalds",
            target_type="username",
            username_report={
                "username": "torvalds",
                "found_profiles": [
                    {"site": "GitHub", "category": "Developer", "url": "https://github.com/torvalds", "verification": "json_api", "metadata": {"display_name": "Linus Torvalds"}},
                ],
                "pivots": {"emails": ["torvalds@linux-foundation.org"], "websites": ["https://kernel.org"], "locations": ["Portland, OR"], "names": ["Linus Torvalds"]},
            },
            email_reports=[
                {
                    "email": "torvalds@linux-foundation.org",
                    "domain_info": {"domain": "linux-foundation.org", "domain_type": "custom_or_corporate"},
                    "dns_security": {"has_spf": True, "dmarc_policy": "reject"},
                    "breaches": {"breaches": [{"name": "TestBreach"}]},
                    "hudsonrock": {"compromised": False},
                    "github": {"accounts": [{"username": "torvalds"}]},
                    "pgp": {"alternate_emails": []},
                }
            ],
            domain_reports=[
                {
                    "target": "kernel.org",
                    "target_type": "domain",
                    "summary": {
                        "resolved_ips": ["139.178.84.217"],
                        "open_ports": [22, 80, 443],
                        "cves": ["CVE-2021-44228"],
                        "technologies": ["Fastly"],
                        "subdomains_count": 12,
                        "http_security_grade": "A",
                    },
                    "asn": [{"ip": "139.178.84.217", "asn": "AS54113", "org": "Fastly"}],
                    "live_hosts": [],
                }
            ],
            cti_reports=[
                {
                    "ioc": "CVE-2021-44228",
                    "threat_score": {"score": 100, "severity": "critical"},
                    "sources": {"cisa_kev": {"in_kev": True}},
                }
            ],
            api_keys={"virusTotal": "demo-key", "github": "ghp_test"},
        )
        self.assertEqual(corr["risk_level"], "CRITICAL")
        self.assertEqual(corr["risk_score"], 100)
        self.assertIn("torvalds@linux-foundation.org", corr["entities"]["emails"])
        self.assertIn("kernel.org", corr["entities"]["domains"])
        self.assertIn("CVE-2021-44228", corr["entities"]["kev_cves"])
        self.assertEqual(corr["sources_mode"]["mode"], "hybrid_api_enriched")
        self.assertIn("VirusTotal API", corr["sources_mode"]["api_keys_active"])
        self.assertIn("GitHub Token", corr["sources_mode"]["api_keys_active"])

    def test_render_profile_html_escapes_xss(self):
        html_out = render_profile_html({
            "target": "<script>alert(1)</script>",
            "target_type": "username",
            "created_at": "2026-12-25T00:00:00Z",
            "ai_assessment": "<b>Safe</b> summary",
            "correlation": {
                "risk_level": "LOW",
                "risk_score": 10,
                "risk_factors": [],
                "recommendations": ["Monitor"],
                "entities": {"accounts_total": 0, "domains": [], "ips": [], "open_ports": [], "cves_total": 0, "breaches": []},
                "accounts": [],
                "sources_mode": {"api_keys_active": []},
            },
        })
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)

    def test_build_unified_graph_causal_order_and_www_dedup(self):
        # Email target -> GitHub discovered handle -> social profiles should attach to @handle, not email root
        g = _build_unified_graph(
            target="dev@example.org",
            target_type="email",
            username_report={
                "username": "devhandle",
                "found_profiles": [
                    {"site": "Reddit", "category": "Social", "url": "https://reddit.com/u/devhandle"},
                ],
                "pivots": {"websites": ["https://www.example.org/blog"]},
            },
            email_reports=[
                {
                    "email": "dev@example.org",
                    "domain_info": {"domain": "example.org", "domain_type": "custom_or_corporate"},
                    "github": {"accounts": [{"username": "devhandle", "url": "https://github.com/devhandle"}]},
                }
            ],
            domain_reports=[
                {
                    "target": "example.org",
                    "target_type": "domain",
                    "summary": {"resolved_ips": ["93.184.216.34"], "open_ports": [443], "cves": []},
                }
            ],
            cti_reports=[],
        )
        nodes_by_id = {n["id"]: n for n in g["nodes"]}
        gh_node = next((n for n in g["nodes"] if n.get("label") == "@devhandle"), None)
        reddit_node = next((n for n in g["nodes"] if n.get("label") == "Reddit"), None)
        self.assertIsNotNone(gh_node)
        self.assertIsNotNone(reddit_node)
        # Edge to Reddit must originate from @devhandle, not from the email root
        reddit_edges = [e for e in g["edges"] if e["target"] == reddit_node["id"]]
        self.assertTrue(any(e["source"] == gh_node["id"] for e in reddit_edges))
        # Only one example.org domain node despite www.example.org website pivot
        example_dom_nodes = [
            n for n in nodes_by_id.values()
            if (n.get("fullIoc") or "").lower().lstrip("www.") == "example.org"
            and n.get("ioc_type") == "domain"
        ]
        self.assertEqual(len(example_dom_nodes), 1)

    def test_apply_profile_updates_persists_notes_tags_artifacts_and_graph(self):
        base_profile = {
            "id": "prof_test123",
            "target": "alice",
            "target_type": "username",
            "created_at": "2026-12-25T00:00:00Z",
            "updated_at": "2026-12-25T00:00:00Z",
            "notes": "",
            "tags": ["username"],
            "manual_artifacts": [],
            "stages": [],
            "raw_modules": {"username": None, "usernames": [], "emails": [], "domains": [], "cti": []},
        }
        updated = apply_profile_updates(
            base_profile,
            notes="Verified alias <script>bad()</script>",
            tags="osint, VIP, osint",
            add_artifact={"type": "phone", "value": "+1-555-0100", "note": "Listed on PDF metadata"},
        )
        self.assertEqual(updated["tags"], ["osint", "vip"])
        self.assertEqual(len(updated["manual_artifacts"]), 1)
        self.assertTrue(any("phone: +1-555-0100" in n.get("label", "") for n in updated["graph"]["nodes"]))

        html_out = render_profile_html(updated)
        self.assertIn("+1-555-0100", html_out)
        self.assertNotIn("<script>bad()</script>", html_out)

        art_id = updated["manual_artifacts"][0]["id"]
        after_rm = apply_profile_updates(updated, remove_artifact_id=art_id)
        self.assertEqual(len(after_rm["manual_artifacts"]), 0)
        self.assertFalse(any("phone: +1-555-0100" in n.get("label", "") for n in after_rm["graph"]["nodes"]))

    def test_target_routing_rejects_private_ips_and_routes_at_dotted_handles(self):
        from unified_profiler import _extract_custom_domain

        # @john.doe must route strictly to username, never domain
        self.assertEqual(detect_profile_target("@john.doe"), ("john.doe", "username"))
        # Private/loopback IPs must raise ValueError, never fall through to Username Hunter
        for priv in ("127.0.0.1", "192.168.1.10", "10.0.0.1", "::1"):
            with self.assertRaises(ValueError):
                detect_profile_target(priv)

        # Schemeless generic paths, subdomains, and malformed URLs must never bypass skip list or crash
        self.assertIsNone(_extract_custom_domain("github.com/torvalds"))
        self.assertIsNone(_extract_custom_domain("https://gist.github.com/torvalds"))
        self.assertIsNone(_extract_custom_domain("linkedin.com/in/user"))
        self.assertIsNone(_extract_custom_domain("https://"))
        self.assertEqual(_extract_custom_domain("www.kernel.org/pub"), "kernel.org")

    def test_shodan_full_api_kev_dedup_and_cti_risk_factor_explanation(self):
        corr = compute_unified_correlation(
            target="8.8.8.8",
            target_type="ip",
            cti_reports=[
                {
                    "ioc": "8.8.8.8",
                    "ioc_type": "ip",
                    "threat_score": {"score": 85, "severity": "critical"},
                    "sources": {
                        "shodan": {"ports": [443, 8443], "vulns": ["cve-2024-0001"], "asn": "AS15169", "org": "Google LLC"},
                    },
                },
                {
                    "ioc": "CVE-2021-44228",
                    "ioc_type": "cve",
                    "threat_score": {"score": 80, "severity": "critical"},
                    "sources": {"cisa_kev": {"in_kev": True}},
                },
                {
                    "ioc": "cve-2021-44228",
                    "ioc_type": "cve",
                    "threat_score": {"score": 80, "severity": "critical"},
                    "sources": {"cisa_kev": {"in_kev": True}},
                },
            ],
            api_keys={"shodan": "shodan-demo"},
        )
        self.assertIn(8443, corr["entities"]["open_ports"])
        self.assertIn("CVE-2024-0001", corr["entities"]["cves"])
        # Duplicate KEV entries must be deduplicated
        self.assertEqual(corr["entities"]["kev_cves"], ["CVE-2021-44228"])
        # CTI elevation must add an explanatory risk factor so score/findings never contradict
        self.assertEqual(corr["risk_score"], 85)
        self.assertTrue(any("Threat Intelligence Reputation" in f["title"] for f in corr["risk_factors"]))


if __name__ == "__main__":
    unittest.main()
