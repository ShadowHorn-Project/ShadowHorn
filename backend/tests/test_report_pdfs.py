import os
import sys
import unittest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from report_pdf import build_pdf_bytes
from cti_report_pdf import build_investigation_report_pdf, build_ioc_report_pdf
from cases import render_case_html
from unified_profiler import render_profile_html


LONG_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
LONG_URL = "https://sub.very-long-internal-host-01.corp.example.com/api/v2/investigations/reports/export?token=abcdef0123456789abcdef0123456789"


class TestExecutiveReportExports(unittest.TestCase):
    def test_osint_pdf_dark_and_light_with_long_urls(self):
        sample = {
            "meta": {
                "identifier": "torvalds",
                "name": "Linus Torvalds",
                "profile_type": "developer",
                "location": "Portland, OR",
                "collection_mode": "comprehensive",
                "compromised": False,
            },
            "executive_summary": {
                "risk_level": "Medium",
                "summary": "Public footprint across developer platforms with exposed commit metadata.",
                "risk_factors": "Public email in git commits",
            },
            "counts": {"identifiers": 3, "platforms": 12, "repositories": 4, "total_stars": 190000, "connections": 18},
            "digital_footprint": {"analysis": "Strong developer footprint.", "platforms_found": 12, "accounts_identified": 12},
            "platform_presence": [
                {"platform": "GitHub", "username": "torvalds", "url": LONG_URL, "bio": "Creator of Linux"},
            ],
            "repositories": [
                {"name": "linux", "language": "C", "stars": 190000, "forks": 55000, "description": "Linux kernel source tree"},
            ],
            "indicators_of_compromise": {
                "emails": ["torvalds@linux-foundation.org"],
                "accounts": ["torvalds"],
                "platform_urls": [LONG_URL],
                "repository_urls": ["https://github.com/torvalds/linux"],
            },
            "recommendations": [
                {"priority": "HIGH", "action": "Enable commit email privacy"},
                {"priority": "LOW", "action": "Monitor newly registered lookalike domains"},
            ],
            "investigation_pivots": [
                {"name": "Domain Recon", "description": "Audit linux-foundation.org subdomains and TLS SANs."},
            ],
            "ai_narrative": "Subject maintains an extensive open-source engineering footprint.",
        }

        for theme in ("dark", "light"):
            pdf = build_pdf_bytes(sample, theme=theme, tlp="TLP:GREEN")
            self.assertTrue(pdf.startswith(b"%PDF-"), f"Expected valid PDF header for theme={theme}")
            self.assertGreater(len(pdf), 2000)

    def test_cti_investigation_pdf_dark_and_light_with_sha256(self):
        report = {
            "meta": {
                "investigation_name": "Operation Nightfall",
                "description": "Multi-IOC phishing & C2 cluster investigation",
                "status": "active",
                "tags": ["phishing", "c2"],
                "generated_at": "2027-01-01T10:00:00Z",
            },
            "executive_summary": "High-confidence C2 infrastructure correlated with dropper hash.",
            "stats": {
                "total_iocs": 4,
                "avg_score": 68,
                "max_score": 92,
                "sources_used": ["VirusTotal", "AbuseIPDB", "NVD"],
                "severity_distribution": {"critical": 1, "high": 2, "medium": 1, "low": 0, "clean": 0},
                "type_distribution": {"hash": 2, "domain": 1, "ip": 1},
            },
            "top_threats": [
                {"ioc": LONG_SHA256, "ioc_type": "hash", "score": 92, "severity": "critical"},
                {"ioc": LONG_URL, "ioc_type": "url", "score": 78, "severity": "high"},
            ],
            "detailed_findings": [
                {
                    "ioc": LONG_SHA256,
                    "ioc_type": "hash",
                    "score": 92,
                    "severity": "critical",
                    "source_findings": [{"source": "VirusTotal", "detections": "54/72", "family": "AgentTesla"}],
                }
            ],
            "recommendations": ["Block C2 domain at DNS/proxy", "Hunt SHA-256 across EDR telemetry"],
        }

        for theme in ("dark", "light"):
            pdf = build_investigation_report_pdf(report, theme=theme, tlp="TLP:AMBER")
            self.assertTrue(pdf.startswith(b"%PDF-"))
            self.assertGreater(len(pdf), 2000)

    def test_cti_ioc_pdf_dark_and_light_with_sha256(self):
        report = {
            "meta": {"ioc": LONG_SHA256, "ioc_type": "hash", "generated_at": "2027-01-01T10:00:00Z"},
            "executive_summary": "Known infostealer payload confirmed by multiple threat feeds.",
            "threat_score": 94,
            "severity": "critical",
            "score_breakdown": {"VirusTotal": 95, "MalwareBazaar": 90},
            "key_findings": ["Detected by 58 AV engines", "Linked to active phishing campaign"],
            "source_findings": [{"source": "MalwareBazaar", "signature": "LummaStealer", "url": LONG_URL}],
            "recommendations": ["Isolate affected endpoints immediately"],
        }

        for theme in ("dark", "light"):
            pdf = build_ioc_report_pdf(report, theme=theme, tlp="TLP:RED")
            self.assertTrue(pdf.startswith(b"%PDF-"))
            self.assertGreater(len(pdf), 2000)

    def test_html_reports_support_dark_and_light_with_tlp(self):
        case_html = render_case_html({"id": "case_1", "title": "Test Case", "severity": "high"}, theme="dark", tlp="TLP:AMBER")
        self.assertIn("TLP:AMBER", case_html)
        self.assertIn('class="dark"', case_html)
        self.assertIn("Toggle Dark / Light", case_html)

        prof_html = render_profile_html({"id": "prof_1", "target": "example.com", "target_type": "domain"}, theme="light", tlp="TLP:GREEN")
        self.assertIn("TLP:GREEN", prof_html)
        self.assertIn("Toggle Dark / Light", prof_html)


if __name__ == "__main__":
    unittest.main()
