import os
import sys
import unittest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import domain_recon as dr


class TestDomainRecon(unittest.TestCase):
    def test_normalize_target_domains_urls_emails_and_ips(self):
        self.assertEqual(dr.normalize_target("Example.COM."), ("example.com", "domain"))
        self.assertEqual(dr.normalize_target("https://www.example.com:443/login?a=1"), ("www.example.com", "domain"))
        self.assertEqual(dr.normalize_target("alice@shadowhorn.io"), ("shadowhorn.io", "domain"))
        self.assertEqual(dr.normalize_target("1.1.1.1"), ("1.1.1.1", "ip"))
        self.assertEqual(dr.normalize_target("2606:4700:4700::1111"), ("2606:4700:4700::1111", "ip"))

        # Reject private/loopback/invalid targets (SSRF protection)
        for bad in ("", "127.0.0.1", "10.0.0.1", "192.168.1.5", "::1", "not a domain", "http://localhost/admin"):
            with self.assertRaises(ValueError):
                dr.normalize_target(bad)

    def test_is_valid_subdomain_of(self):
        self.assertTrue(dr.is_valid_subdomain_of("api.example.com", "example.com"))
        self.assertTrue(dr.is_valid_subdomain_of("*.dev.example.com", "example.com"))
        self.assertFalse(dr.is_valid_subdomain_of("example.com", "example.com"))
        self.assertFalse(dr.is_valid_subdomain_of("notexample.com", "example.com"))
        self.assertFalse(dr.is_valid_subdomain_of("foo.example.com.evil.org", "example.com"))

    def test_grade_security_headers(self):
        strong = dr.grade_security_headers({
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
            "Server": "nginx",
        })
        self.assertEqual(strong["grade"], "A")
        self.assertEqual(strong["score"], 100)
        self.assertEqual(strong["missing"], [])

        weak = dr.grade_security_headers({"Server": "Apache/2.4"})
        self.assertEqual(weak["grade"], "F")
        self.assertEqual(weak["score"], 0)
        self.assertEqual(len(weak["missing"]), 6)

    def test_parse_rdap_domain_and_ip(self):
        sample_domain = {
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2028-01-01T00:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]],
                }
            ],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}, {"ldhName": "ns2.example.com"}],
            "status": ["client transfer prohibited"],
        }
        parsed = dr.parse_rdap_domain(sample_domain)
        self.assertTrue(parsed["found"])
        self.assertEqual(parsed["registrar"], "Cloudflare, Inc.")
        self.assertEqual(parsed["created"], "2020-01-01T00:00:00Z")
        self.assertEqual(parsed["nameservers"], ["ns1.example.com", "ns2.example.com"])

        sample_ip = {"handle": "NET-1-1-1-0-1", "name": "APNIC-LABS", "country": "AU", "ipVersion": "v4"}
        parsed_ip = dr.parse_rdap_ip(sample_ip)
        self.assertTrue(parsed_ip["found"])
        self.assertEqual(parsed_ip["name"], "APNIC-LABS")

    def test_detect_tech_stack_and_title(self):
        techs = dr.detect_tech_stack(
            {
                "Server": "cloudflare",
                "CF-Ray": "89ab-KHI",
                "X-Powered-By": "Next.js",
                "Set-Cookie": "laravel_session=abc123; HttpOnly",
            },
            '<html><head><title>  Acme &amp; Co Portal </title></head><body><script id="__NEXT_DATA__">{}</script></body></html>',
        )
        self.assertIn("Cloudflare", techs)
        self.assertIn("Next.js", techs)
        self.assertIn("Laravel", techs)
        self.assertEqual(dr.extract_html_title("<title>  Acme &amp; Co  </title>"), "Acme & Co")

    def test_robots_hackertarget_and_wayback_parsers(self):
        robots = "User-agent: *\nDisallow: /admin/\nDisallow: /\nDisallow: /internal/api # comment\nDisallow: /admin/\n"
        self.assertEqual(dr.parse_robots_disallow(robots), ["/admin/", "/internal/api"])

        ht = "api.example.com,1.2.3.4\nwww.example.com,1.2.3.5\nnotexample.com,9.9.9.9\n"
        self.assertEqual(dr.parse_hackertarget_subdomains(ht, "example.com"), ["api.example.com", "www.example.com"])

        wb = dr.classify_interesting_wayback_urls([
            ["original", "statuscode", "mimetype"],
            ["https://example.com/api/v1/users", "200", "application/json"],
            ["https://example.com/about", "200", "text/html"],
            ["https://example.com/admin/login", "200", "text/html"],
        ])
        self.assertEqual(wb["total_seen"], 3)
        self.assertEqual(len(wb["interesting"]), 2)
        self.assertEqual(len(wb["sample"]), 1)

        rd_html = "<tr><td>api.example.com</td></tr><tr><td>dev.example.com</td></tr><tr><td>other.org</td></tr>"
        self.assertEqual(dr.parse_rapiddns_subdomains(rd_html, "example.com"), ["api.example.com", "dev.example.com"])

        cs = [{"dns_names": ["*.staging.example.com", "example.com", "portal.example.com"]}]
        self.assertEqual(dr.parse_certspotter_subdomains(cs, "example.com"), ["portal.example.com", "staging.example.com"])

        us = dr.parse_urlscan_results({
            "results": [
                {"page": {"domain": "app.example.com", "ip": "1.1.1.1", "url": "https://app.example.com/api/v1/health", "status": "200"}},
                {"page": {"domain": "app.example.com", "ip": "127.0.0.1", "url": "https://app.example.com/", "status": "200"}},
            ]
        }, "example.com")
        self.assertEqual(us["subdomains"], ["app.example.com"])
        self.assertEqual(us["ips"], ["1.1.1.1"])
        self.assertEqual(len(us["endpoints"]), 2)

    def test_ssrf_guards_ipv6_formatting_rdap_apex_and_dnssec(self):
        import asyncio
        import socket
        from unittest.mock import AsyncMock, MagicMock, patch

        # IPv6 bracket formatting
        self.assertEqual(dr._format_host_for_url("2606:4700:4700::1111"), "[2606:4700:4700::1111]")
        self.assertEqual(dr._format_host_for_url("1.1.1.1"), "1.1.1.1")
        self.assertEqual(dr._format_host_for_url("example.com"), "example.com")

        # Multi-label public suffix RDAP apex extraction
        self.assertEqual(dr._extract_rdap_apex("api.example.co.uk"), "example.co.uk")
        self.assertIsNone(dr._extract_rdap_apex("example.co.uk"))
        self.assertEqual(dr._extract_rdap_apex("sub.example.com"), "example.com")

        # Reject domains resolving to loopback/metadata/RFC1918 IPs
        for private_ip in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "::1"):
            af = socket.AF_INET6 if ":" in private_ip else socket.AF_INET
            fake_info = [(af, socket.SOCK_STREAM, 6, "", (private_ip, 443))]
            with patch("socket.getaddrinfo", return_value=fake_info):
                self.assertEqual(dr._resolve_public_ips_sync("evil.example"), [])
                tls = dr.inspect_tls_sync("evil.example")
                self.assertFalse(tls["available"])
                self.assertEqual(tls["error"], "BlockedOrUnresolvableHost")

        # Redirect from public host -> cloud metadata 169.254.169.254 must be blocked
        class FakeResp:
            def __init__(self, status, headers, url):
                self.status = status
                self.headers = headers
                self.url = url
                self.content = MagicMock()
                self.content.read = AsyncMock(return_value=b"")

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

        fake_sess = MagicMock()
        fake_sess.get.return_value = FakeResp(
            302,
            {"Location": "http://169.254.169.254/latest/meta-data/"},
            "https://1.1.1.1/",
        )
        res = asyncio.run(dr._safe_get_with_redirects(fake_sess, "https://1.1.1.1/", {}))
        self.assertIsNone(res)
        self.assertEqual(fake_sess.get.call_count, 1)

        # DNSSEC AD flag recognized on IPv6-only (AAAA) domains
        async def fake_doh(_session, _domain, rrtype):
            if rrtype == "AAAA":
                return ["2606:4700:4700::1111"], True
            return [], False

        with patch.object(dr, "_doh_query", side_effect=fake_doh):
            dns_res = asyncio.run(dr.enumerate_dns(MagicMock(), "ipv6only.example"))
        self.assertTrue(dns_res["dnssec"])


if __name__ == "__main__":
    unittest.main()
