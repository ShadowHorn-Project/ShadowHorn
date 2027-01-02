import os
import sys
import unittest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import graph_pivot as gp


class TestGraphPivotBuilders(unittest.TestCase):
    def test_build_username_pivot_graph(self):
        report = {
            "total_found": 2,
            "total_checked": 126,
            "found_profiles": [
                {
                    "site": "GitHub",
                    "category": "Developer",
                    "verification": "json_api",
                    "url": "https://github.com/alice",
                    "metadata": {"bio": "Sec researcher", "location": "Berlin"},
                },
                {
                    "site": "Keybase",
                    "category": "Security",
                    "verification": "json_api",
                    "url": "https://keybase.io/alice",
                    "metadata": {},
                },
            ],
            "pivots": {
                "emails": ["alice@sec.example"],
                "locations": ["Berlin"],
                "websites": ["https://alice.dev"],
            },
        }
        out = gp.build_username_pivot_graph("node-user-1", report)
        types = {n["type"] for n in out["nodes"]}
        self.assertIn("source", types)
        self.assertIn("email", types)
        self.assertIn("location", types)
        self.assertIn("threat_intel", types)
        self.assertGreaterEqual(len(out["edges"]), 5)
        self.assertTrue(all(e["source"] == "node-user-1" for e in out["edges"]))

    def test_build_email_pivot_graph(self):
        report = {
            "email": "alice@corp.example",
            "risk_level": "HIGH",
            "risk_score": 68,
            "domain_info": {"domain": "corp.example", "domain_type": "custom_or_corporate"},
            "gravatar": {
                "found": True,
                "display_name": "Alice",
                "profile_url": "https://gravatar.com/alice",
                "linked_accounts": [{"service": "github", "username": "alice_dev", "url": "https://github.com/alice_dev"}],
            },
            "github": {"found": True, "accounts": [{"username": "alice_dev", "url": "https://github.com/alice_dev"}]},
            "pgp": {"found": True, "alternate_emails": ["alice.alt@proton.me"]},
            "breaches": {"breach_count": 1, "breaches": [{"name": "LinkedIn", "date": "2012"}]},
            "hudsonrock": {"compromised": True, "stealers_count": 2},
        }
        out = gp.build_email_pivot_graph("email-alice", report)
        labels = [n["label"] for n in out["nodes"]]
        self.assertIn("corp.example", labels)
        self.assertIn("alice.alt@proton.me", labels)
        self.assertIn("LinkedIn", labels)
        self.assertTrue(any("Info-Stealer" in l for l in labels))

    def test_build_domain_pivot_graph(self):
        report = {
            "target": "example.com",
            "summary": {
                "resolved_ips": ["93.184.216.34"],
                "open_ports": [80, 443],
                "cves": ["CVE-2024-0001"],
                "subdomains_count": 1,
            },
            "subdomains": {"subdomains": ["api.example.com"]},
            "rdap": {"registrar": "IANA"},
        }
        out = gp.build_domain_pivot_graph("dom-1", report)
        labels = [n["label"] for n in out["nodes"]]
        self.assertIn("93.184.216.34", labels)
        self.assertIn("TCP/443", labels)
        self.assertIn("CVE-2024-0001", labels)
        self.assertIn("api.example.com", labels)
        self.assertIn("IANA", labels)

    def test_build_cti_pivot_graph_kev_and_epss(self):
        report = {
            "ioc": "CVE-2021-44228",
            "ioc_type": "cve",
            "threat_score": {"score": 99, "severity": "critical"},
            "sources": {
                "cisa_kev": {"in_kev": True, "product": "Log4j2", "known_ransomware_campaign_use": "Known"},
                "epss": {"found": True, "probability_percent": 99.9, "percentile": 100.0},
            },
        }
        out = gp.build_cti_pivot_graph("cve-node", report)
        labels = [n["label"] for n in out["nodes"]]
        self.assertTrue(any("CISA KEV" in l for l in labels))
        self.assertTrue(any("EPSS" in l for l in labels))

    def test_run_pivot_transform_validation(self):
        with self.assertRaises(ValueError):
            gp.run_pivot_transform("invalid_transform", "alice", "n1")
        with self.assertRaises(ValueError):
            gp.run_pivot_transform("email_intel", "not-an-email", "n1")
        with self.assertRaises(ValueError):
            gp.run_pivot_transform("domain_recon", "127.0.0.1", "n1")

    def test_parallel_edge_dedup_self_ip_skip_and_cti_schema_fixes(self):
        # IP target must NOT create a self-IP child node; live subdomain overlapping crt.sh must merge into 1 edge
        dom_out = gp.build_domain_pivot_graph(
            "ip-root",
            {
                "target": "93.184.216.34",
                "summary": {"resolved_ips": ["93.184.216.34"], "open_ports": [443], "cves": ["CVE-2024-0001"]},
                "subdomains": {"subdomains": ["api.example.com"]},
                "live_hosts": [{"host": "api.example.com", "status_code": 200, "url": "https://api.example.com"}],
            },
        )
        self.assertFalse(any(n.get("fullIoc") == "93.184.216.34" for n in dom_out["nodes"]))
        sub_edges = [e for e in dom_out["edges"] if any(n["id"] == e["target"] and n.get("fullIoc") == "api.example.com" for n in dom_out["nodes"])]
        self.assertEqual(len(sub_edges), 1)
        self.assertIn("subdomain", sub_edges[0]["relationship"])
        self.assertIn("live web", sub_edges[0]["relationship"])

        # AbuseIPDB country key + Shodan domain without 'found' flag + unified port/CVE edge dedup
        cti_out = gp.build_cti_pivot_graph(
            "cti-root",
            {
                "ioc": "example.com",
                "ioc_type": "domain",
                "threat_score": {"score": 50, "severity": "medium"},
                "sources": {
                    "abuseipdb": {"isp": "Cloudflare", "country": "US", "abuse_confidence_score": 0},
                    "internetdb": {"found": True, "ports": [443], "vulns": ["CVE-2024-0001"]},
                    "shodan": {"org": "Cloudflare Inc", "ports": [443], "vulns": ["CVE-2024-0001"]},
                },
            },
        )
        isp_node = next((n for n in cti_out["nodes"] if n.get("label") == "Cloudflare"), None)
        self.assertIsNotNone(isp_node)
        self.assertIn("US", isp_node.get("description", ""))
        self.assertTrue(any(n.get("label") == "Cloudflare Inc" for n in cti_out["nodes"]))
        port_edges = [e for e in cti_out["edges"] if any(n["id"] == e["target"] and n.get("label") == "TCP/443" for n in cti_out["nodes"])]
        self.assertEqual(len(port_edges), 1)


if __name__ == "__main__":
    unittest.main()
