import os
import sys
import unittest
from unittest.mock import MagicMock, patch
from bson import ObjectId

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import cti_report as cr
from cti_report_pdf import build_investigation_report_pdf, build_ioc_report_pdf


class TestCTIReportNormalizedSchema(unittest.TestCase):
    def test_extractors_read_normalized_aggregator_schemas_and_skip_errors(self):
        sources = {
            "virustotal": {
                "malicious": 14,
                "suspicious": 2,
                "total_engines": 70,
                "detection_ratio": "14/70",
                "reputation": -40,
                "tags": ["botnet"],
            },
            "shodan": {
                "found": True,
                "org": "EvilHost",
                "country": "RU",
                "ports": [22, 80, 443],
                "vulns": ["CVE-2021-44228"],
            },
            "internetdb": {
                "found": True,
                "ports": [22, 80],
                "vulns": ["CVE-2021-44228", "CVE-2023-38408"],
                "cpes": ["cpe:/a:apache:http_server:2.4"],
                "tags": ["cloud"],
            },
            "abuseipdb": {
                "abuse_confidence_score": 92,
                "total_reports": 48,
                "country": "DE",
                "isp": "Hetzner",
                "is_tor": True,
            },
            "alienvault_otx": {
                "pulse_count": 3,
                "pulses": [{"name": "Mirai C2", "tags": ["mirai"]}],
            },
            "threatfox": {
                "found": True,
                "results": [{"malware": "CobaltStrike"}],
            },
            "urlhaus": {"error": "abuse.ch Auth-Key not configured"},
            "nvd": {
                "found": True,
                "cve_id": "CVE-2021-44228",
                "score": 10.0,
                "severity": "CRITICAL",
                "description": "Log4j2 RCE",
            },
            "cisa_kev": {
                "found": True,
                "in_kev": True,
                "vendor": "Apache",
                "product": "Log4j",
                "date_added": "2021-12-10",
            },
            "epss": {
                "found": True,
                "probability_percent": 97.5,
                "percentile": 99.9,
            },
        }
        findings = cr._build_source_findings(sources)
        by_src = {f["source"]: f for f in findings}
        self.assertEqual(by_src["VirusTotal"]["detected"], 14)
        self.assertEqual(by_src["VirusTotal"]["total_engines"], 70)
        self.assertEqual(by_src["Shodan"]["country"], "RU")
        self.assertEqual(len(by_src["Shodan InternetDB"]["vulns"]), 2)
        self.assertEqual(by_src["AbuseIPDB"]["abuse_confidence"], 92)
        self.assertTrue(by_src["AbuseIPDB"]["is_tor"])
        self.assertEqual(by_src["AlienVault OTX"]["pulse_count"], 3)
        self.assertEqual(by_src["abuse.ch"]["threatfox_hits"], 1)
        self.assertEqual(by_src["NVD/CVE"]["cve_count"], 1)
        self.assertTrue(by_src["CISA KEV"]["in_kev"])
        self.assertAlmostEqual(by_src["FIRST EPSS"]["probability_percent"], 97.5)

        recs = cr._auto_recommendations("ip", "critical", sources)
        joined = " ".join(recs)
        self.assertIn("14 engines", joined)
        self.assertIn("Tor exit node", joined)
        self.assertIn("CISA Known Exploited", joined)

    def test_generate_investigation_report_validates_objectid_and_preserves_unknown(self):
        bad = cr.generate_investigation_report("not-an-object-id", "mongodb://unused")
        self.assertIn("error", bad)

        inv_id = str(ObjectId())
        fake_inv_col = MagicMock()
        fake_inv_col.find_one.return_value = {
            "_id": ObjectId(inv_id),
            "name": "SOC Case 1",
            "description": "Test",
            "tags": ["triage"],
        }
        fake_ti_col = MagicMock()
        fake_ti_col.find.return_value = [
            {
                "ioc": "45.33.32.156",
                "ioc_type": "ip",
                "threat_score": {"score": 0, "severity": "unknown"},
                "sources": {"virustotal": {"error": "API key not configured"}},
            }
        ]
        fake_client = {"data_db": {"investigations": fake_inv_col, "threat_intel": fake_ti_col}}
        with patch("cti_report.get_mongo_client", return_value=fake_client):
            rep = cr.generate_investigation_report(inv_id, "mongodb://unused")

        self.assertEqual(rep["type"], "investigation")
        self.assertEqual(rep["report_type"], "investigation")
        self.assertEqual(rep["stats"]["severity_distribution"]["unknown"], 1)
        self.assertEqual(rep["stats"]["severity_distribution"]["clean"], 0)
        self.assertEqual(rep["meta"]["risk_level"], "unknown")
        self.assertEqual(rep["stats"]["sources_used"], [])
        pdf = build_investigation_report_pdf(rep, theme="light")
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_generate_ioc_report_refangs_and_renders_pdf(self):
        fake_ti_col = MagicMock()
        fake_ti_col.find_one.return_value = {
            "ioc": "CVE-2021-44228",
            "ioc_type": "cve",
            "threat_score": {"score": 98, "severity": "critical", "breakdown": {"cisa_kev": 100}},
            "sources": {
                "nvd": {"found": True, "cve_id": "CVE-2021-44228", "score": 10.0, "severity": "CRITICAL"},
                "cisa_kev": {"found": True, "in_kev": True, "vendor": "Apache", "product": "Log4j"},
            },
        }
        fake_client = {"data_db": {"threat_intel": fake_ti_col}}
        with patch("cti_report.get_mongo_client", return_value=fake_client):
            rep = cr.generate_ioc_report("cve-2021-44228", "mongodb://unused")

        fake_ti_col.find_one.assert_called_with({"ioc": "CVE-2021-44228"})
        self.assertEqual(rep["report_type"], "ioc_deep_dive")
        self.assertEqual(rep["meta"]["score"], 98)
        self.assertTrue(any("CISA KEV" in kf for kf in rep["key_findings"]))
        pdf = build_ioc_report_pdf(rep, theme="dark")
        self.assertTrue(pdf.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
