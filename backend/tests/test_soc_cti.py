import os
import sys
import unittest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from threat_intel.ioc_parser import refang, is_valid_ip, extract_iocs_from_text
from threat_intel.aggregator import detect_ioc_type, _compute_threat_score
from threat_intel.exporters import export_stix_bundle, export_csv


class TestIOCParserAndDetection(unittest.TestCase):
    def test_refang_handles_common_defang_styles(self):
        self.assertEqual(refang("hxxps://evil[.]example(.)org[:]/p"), "https://evil.example.org:/p")
        self.assertEqual(refang("45[.]33[.]32[.]156"), "45.33.32.156")
        self.assertEqual(refang("bad[dot]domain(dot)net"), "bad.domain.net")

    def test_detect_ioc_type_supports_compressed_ipv6_and_defanged(self):
        self.assertEqual(detect_ioc_type("2001:db8::1"), "ip")
        self.assertEqual(detect_ioc_type("2606:4700:4700::1111"), "ip")
        self.assertEqual(detect_ioc_type("45[.]33[.]32[.]156"), "ip")
        self.assertEqual(detect_ioc_type("hxxps://evil[.]org/payload"), "url")
        self.assertEqual(detect_ioc_type("cve-2021-44228"), "cve")
        self.assertEqual(detect_ioc_type("a" * 64), "hash")
        self.assertEqual(detect_ioc_type("evil[.]example[.]org"), "domain")

    def test_extract_iocs_from_raw_alert_text(self):
        log = (
            "Alert: payload.exe dropped from hxxps://bad[.]actor[.]org/drop.bin "
            "C2 IP 45[.]33[.]32[.]156 (ignore internal 192.168.1.10 and 127.0.0.1) "
            "IPv6 2606:4700:4700::1111 exploiting CVE-2021-44228 "
            "SHA256 " + ("deadbeef" * 8) + " also contacted stealth[.]c2[.]net"
        )
        iocs = extract_iocs_from_text(log)
        by_val = {item["ioc"]: item["ioc_type"] for item in iocs}

        self.assertEqual(by_val.get("CVE-2021-44228"), "cve")
        self.assertEqual(by_val.get("https://bad.actor.org/drop.bin"), "url")
        self.assertEqual(by_val.get("deadbeef" * 8), "hash")
        self.assertEqual(by_val.get("45.33.32.156"), "ip")
        self.assertEqual(by_val.get("2606:4700:4700::1111"), "ip")
        self.assertEqual(by_val.get("stealth.c2.net"), "domain")
        # Must filter out private IPs and file extensions like payload.exe
        self.assertNotIn("192.168.1.10", by_val)
        self.assertNotIn("127.0.0.1", by_val)
        self.assertNotIn("payload.exe", by_val)
        # Must not duplicate URL host as separate domain
        self.assertNotIn("bad.actor.org", by_val)


class TestThreatScoringKEVAndInternetDB(unittest.TestCase):
    def test_cisa_kev_forces_critical_floor(self):
        res = _compute_threat_score(
            "cve",
            {
                "nvd": {"found": True, "score": 7.5},
                "epss": {"found": True, "probability_percent": 94.2},
                "cisa_kev": {"found": True, "in_kev": True},
            },
        )
        self.assertGreaterEqual(res["score"], 85)
        self.assertEqual(res["severity"], "critical")
        self.assertEqual(res["breakdown"]["cisa_kev"], 100)
        self.assertEqual(res["breakdown"]["epss"], 94)

    def test_internetdb_fallback_scores_when_shodan_api_missing(self):
        res = _compute_threat_score(
            "ip",
            {
                "shodan": {"error": "API key missing"},
                "internetdb": {"found": True, "vuln_count": 4, "open_port_count": 5},
            },
        )
        self.assertEqual(res["breakdown"]["internetdb"], 70)
        self.assertEqual(res["severity"], "high")


class TestSTIXAndCSVExporters(unittest.TestCase):
    def test_stix_bundle_includes_indicators_vulnerabilities_and_report(self):
        iocs = [
            {
                "ioc": "45.33.32.156",
                "ioc_type": "ip",
                "threat_score": {"score": 75, "severity": "high"},
                "sources": {"internetdb": {"ports": [22, 80]}},
            },
            {
                "ioc": "CVE-2021-44228",
                "ioc_type": "cve",
                "threat_score": {"score": 98, "severity": "critical"},
                "sources": {
                    "nvd": {"description": "Log4j2 RCE"},
                    "cisa_kev": {"in_kev": True, "date_added": "2021-12-10", "known_ransomware_campaign_use": "Known"},
                    "epss": {"found": True, "probability_percent": 97.5, "percentile": 99.9},
                },
            },
            {
                "ioc": "a" * 64,
                "ioc_type": "hash",
                "threat_score": {"score": 90, "severity": "critical"},
                "sources": {"malwarebazaar": {"found": True}},
            },
        ]
        bundle = export_stix_bundle(
            iocs, investigation={"id": "inv-1", "name": "Log4Shell Case", "tags": ["rce", "kev"]}
        )
        self.assertEqual(bundle["type"], "bundle")
        types = [obj["type"] for obj in bundle["objects"]]
        self.assertIn("identity", types)
        self.assertIn("indicator", types)
        self.assertIn("vulnerability", types)
        self.assertIn("report", types)

        ip_ind = next(o for o in bundle["objects"] if o["type"] == "indicator" and "45.33.32.156" in o["pattern"])
        self.assertEqual(ip_ind["pattern"], "[ipv4-addr:value = '45.33.32.156']")
        hash_ind = next(o for o in bundle["objects"] if o["type"] == "indicator" and "SHA-256" in o["pattern"])
        self.assertEqual(hash_ind["pattern"], f"[file:hashes.'SHA-256' = '{'a'*64}']")
        vuln = next(o for o in bundle["objects"] if o["type"] == "vulnerability")
        self.assertIn("cisa-kev", vuln["labels"])

    def test_csv_export_neutralizes_formula_injection(self):
        csv_text = export_csv([
            {
                "ioc": "=CMD|' /C calc'!A0",
                "ioc_type": "domain",
                "threat_score": {"score": 50, "severity": "medium"},
                "sources": {},
            }
        ])
        self.assertIn("'=CMD|' /C calc'!A0", csv_text)
        self.assertTrue(csv_text.startswith("ioc,ioc_type,threat_score,"))


class TestAbuseCHOTXAndVTHardening(unittest.TestCase):
    def test_abusech_missing_key_and_non_ok_query_status_never_score_critical(self):
        from unittest.mock import MagicMock, patch
        from threat_intel import abusech

        # Missing Auth-Key returns structured requires_api_key notice (never HTTP 401 crash)
        with patch.dict(os.environ, {"ABUSECH_AUTH_KEY": ""}):
            res = abusech.threatfox_search_ioc("1.1.1.1")
            self.assertTrue(res.get("requires_api_key"))
            self.assertFalse(res.get("found", False))

        # Non-"ok" query_status (e.g., illegal_hash / no_api_key) must return error, NOT found=True
        fake_resp = MagicMock(status_code=200)
        fake_resp.json.return_value = {"query_status": "illegal_hash", "data": "Invalid hash"}
        with patch("threat_intel.abusech.requests.post", return_value=fake_resp):
            mb = abusech.malwarebazaar_lookup_hash("badhash", api_key="test-key")
            tf = abusech.threatfox_search_ioc("badhash", api_key="test-key")
            uh = abusech.urlhaus_lookup_url("http://example.com", api_key="test-key")
            self.assertIn("error", mb)
            self.assertFalse(mb.get("found", False))
            self.assertIn("error", tf)
            self.assertIn("error", uh)

        # Scoring with errored abuse.ch sources must never produce 60-90 CRITICAL false positives
        score = _compute_threat_score("hash", {"malwarebazaar": mb, "threatfox": tf})
        self.assertEqual(score["score"], 0)
        self.assertEqual(score["severity"], "unknown")

    def test_otx_ipv6_and_url_quoting(self):
        from unittest.mock import patch
        from threat_intel import alienvault_otx as otx

        seen_urls = []

        def fake_get(url, api_key):
            seen_urls.append(url)
            return {"pulse_info": {"count": 0, "pulses": []}}

        with patch.object(otx, "_safe_get", side_effect=fake_get):
            otx.lookup_ip("2606:4700:4700::1111", "key123")
            otx.lookup_url("https://evil.example/path?a=1&b=2", "key123")

        self.assertTrue(any("/indicators/IPv6/2606%3A4700%3A4700%3A%3A1111/general" in u for u in seen_urls))
        self.assertTrue(any("/indicators/url/https%3A%2F%2Fevil.example%2Fpath%3Fa%3D1%26b%3D2/general" in u for u in seen_urls))

    def test_vt_lookup_url_does_not_submit_on_401_or_429(self):
        from unittest.mock import patch
        from threat_intel import virustotal as vt

        with patch.object(vt, "_safe_get", return_value={"error": "HTTP 429", "status_code": 429}):
            with patch("threat_intel.virustotal.requests.post") as mock_post:
                res = vt.lookup_url("https://example.com", "key123")
        mock_post.assert_not_called()
        self.assertEqual(res.get("error"), "HTTP 429")

    def test_compressed_ipv6_boundary_extraction(self):
        iocs = extract_iocs_from_text("Loopback ::1 and prefix 2001:4860:4860:: seen", include_private_ips=True)
        vals = {x["ioc"] for x in iocs}
        self.assertIn("::1", vals)
        self.assertIn("2001:4860:4860::", vals)

    def test_csv_formula_bypasses_and_stix_spec_hardening(self):
        # Leading whitespace, LF, pipe, and numeric columns must all be neutralized
        csv_text = export_csv([
            {
                "ioc": "  =HYPERLINK(\"http://evil\")",
                "ioc_type": "domain",
                "threat_score": {"score": "+1+1", "severity": "|cmd"},
                "sources": {},
            },
            {
                "ioc": "\n=CMD",
                "ioc_type": "domain",
                "threat_score": {"score": 10, "severity": "low"},
                "sources": {},
            },
        ])
        self.assertIn("'  =HYPERLINK", csv_text)
        self.assertIn("'+1+1", csv_text)
        self.assertIn("'|cmd", csv_text)
        self.assertIn("' =CMD", csv_text)

        # STIX 2.1: omit empty labels on report, deduplicate Evil.com/evil.com, reject non-hex hash
        bundle = export_stix_bundle(
            [
                {"ioc": "Evil.com", "ioc_type": "domain", "threat_score": {"score": 80, "severity": "critical"}, "sources": {}},
                {"ioc": "evil.com", "ioc_type": "domain", "threat_score": {"score": 80, "severity": "critical"}, "sources": {}},
                {"ioc": "not-a-valid-hex-hash-32-chars-!!", "ioc_type": "hash", "threat_score": {"score": 50, "severity": "medium"}, "sources": {}},
            ],
            investigation={"id": "inv-empty-tags", "name": "No Tags Case", "tags": []},
        )
        indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        self.assertEqual(len(indicators), 1)
        report_obj = next(o for o in bundle["objects"] if o["type"] == "report")
        self.assertNotIn("labels", report_obj)


if __name__ == "__main__":
    unittest.main()
