"""
ShadowHorn Unified Target Profiler & Correlation Engine
Single-entry investigation pipeline that accepts any target (username, email,
domain, or public IP), chains keyless OSINT + attack-surface + threat-intel
engines AND automatically activates any user-configured API keys (GitHub,
VirusTotal, Shodan, AbuseIPDB, AlienVault OTX, OpenRouter), correlates all
discovered entities into a single scored dossier, and persists it to MongoDB.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import html
import ipaddress
import logging
import re
import time
import uuid
from typing import Any
from urllib.parse import urlparse

import requests

from ai_engine import analyze_profile_with_ai
from domain_recon import normalize_target, recon_target_async
from email_osint import analyze_email_async, validate_email
from graph_pivot import (
    build_cti_pivot_graph,
    build_domain_pivot_graph,
    build_email_pivot_graph,
    build_username_pivot_graph,
)
from threat_intel import detect_ioc_type, lookup_ioc, refang
from username_hunter import hunt_username_async, validate_username

GENERIC_HOST_SKIP = {
    "github.com",
    "twitter.com",
    "x.com",
    "reddit.com",
    "linkedin.com",
    "instagram.com",
    "facebook.com",
    "youtube.com",
    "medium.com",
    "t.me",
    "discord.gg",
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "protonmail.com",
    "proton.me",
    "icloud.com",
}

VALID_ARTIFACT_TYPES = {
    "note",
    "email",
    "domain",
    "ip",
    "username",
    "phone",
    "alias",
    "url",
    "location",
    "organization",
    "cve",
    "hash",
    "evidence",
}


def _norm_host(val: str) -> str:
    s = (val or "").strip().lower().rstrip(".")
    if s.startswith("www."):
        s = s[4:]
    return s


def _norm_handle(val: str) -> str:
    return (val or "").strip().lstrip("@").lower()


def _collect_username_reports(raw_modules: dict[str, Any]) -> list[dict[str, Any]]:
    """Return deduplicated list of username reports from either legacy or multi-handle raw_modules."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    candidates: list[dict[str, Any]] = []
    if isinstance(raw_modules.get("usernames"), list):
        candidates.extend(r for r in raw_modules["usernames"] if isinstance(r, dict))
    if isinstance(raw_modules.get("username"), dict):
        candidates.append(raw_modules["username"])
    for r in candidates:
        u = _norm_handle(r.get("username") or "")
        if u and u not in seen:
            seen.add(u)
            out.append(r)
    return out


def _now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _is_generic_host(host: str) -> bool:
    h = _norm_host(host)
    if not h:
        return True
    if h in GENERIC_HOST_SKIP:
        return True
    return any(h.endswith("." + skip) for skip in GENERIC_HOST_SKIP)


def detect_profile_target(raw: str) -> tuple[str, str]:
    """Classify input into (clean_value, kind) where kind is username|email|domain|ip."""
    val = refang(raw or "").strip()
    if not val:
        raise ValueError("Target is required")

    # Explicit @handle syntax always routes to username (even dotted handles like @john.doe)
    if val.startswith("@"):
        return validate_username(val), "username"

    if "@" in val and " " not in val and "://" not in val:
        return validate_email(val), "email"

    # Reject private/loopback/reserved IP literals explicitly instead of falling through to username
    bare_ip = val.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(bare_ip)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        return normalize_target(bare_ip)

    # Try domain / IP normalization when it looks like a URL, IP, or dotted domain
    if "://" in val or "." in val or ":" in val:
        try:
            clean, ttype = normalize_target(val)
            return clean, ttype
        except ValueError:
            if "://" in val:
                raise

    return validate_username(val), "username"


def _extract_custom_domain(url_or_host: str) -> str | None:
    raw = (url_or_host or "").strip()
    if not raw:
        return None
    try:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    except ValueError:
        return None
    hostname = parsed.hostname
    if not hostname:
        return None
    host = _norm_host(hostname)
    if not host or "." not in host or _is_generic_host(host):
        return None
    try:
        clean, ttype = normalize_target(host)
        if ttype != "domain" or _is_generic_host(clean):
            return None
        return clean
    except ValueError:
        return None


def compute_unified_correlation(
    target: str,
    target_type: str,
    username_report: dict[str, Any] | None = None,
    email_reports: list[dict[str, Any]] | None = None,
    domain_reports: list[dict[str, Any]] | None = None,
    cti_reports: list[dict[str, Any]] | None = None,
    api_keys: dict[str, Any] | None = None,
    username_reports: list[dict[str, Any]] | None = None,
    manual_artifacts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Deterministically correlate entities, compute risk score, findings, and recommendations."""
    keys = api_keys or {}
    email_reports = email_reports or []
    domain_reports = domain_reports or []
    cti_reports = cti_reports or []
    manual_artifacts = manual_artifacts or []

    all_username_reports: list[dict[str, Any]] = []
    seen_handles: set[str] = set()
    for ur in (username_reports or []) + ([username_report] if username_report else []):
        if isinstance(ur, dict):
            h = _norm_handle(ur.get("username") or "")
            if h not in seen_handles:
                seen_handles.add(h)
                all_username_reports.append(ur)

    handles: set[str] = set()
    names: list[str] = []
    locations: list[str] = []
    emails: set[str] = set()
    domains: set[str] = set()
    ips: set[str] = set()
    ports: set[int] = set()
    cves: set[str] = set()
    kev_cves_set: set[str] = set()
    technologies: set[str] = set()
    breaches: set[str] = set()
    stealer_hits = 0
    accounts: list[dict[str, Any]] = []
    seen_account_urls: set[str] = set()
    asns: list[dict[str, Any]] = []
    live_hosts: list[dict[str, Any]] = []

    if target_type == "username" and _norm_handle(target):
        handles.add(_norm_handle(target))
    elif target_type == "email" and target.strip():
        emails.add(target.strip().lower())
    elif target_type == "domain" and _norm_host(target):
        domains.add(_norm_host(target))
    elif target_type == "ip" and target.strip():
        ips.add(target.strip())

    # Aggregate Username Hunter reports
    for urep in all_username_reports:
        if _norm_handle(urep.get("username") or ""):
            handles.add(_norm_handle(urep["username"]))
        for p in urep.get("found_profiles") or []:
            purl = p.get("url") or f"{p.get('site')}:{urep.get('username')}"
            if purl in seen_account_urls:
                continue
            seen_account_urls.add(purl)
            accounts.append({
                "site": p.get("site"),
                "category": p.get("category"),
                "url": p.get("url"),
                "verification": p.get("verification"),
                "display_name": (p.get("metadata") or {}).get("display_name"),
                "bio": (p.get("metadata") or {}).get("bio"),
            })
        piv = urep.get("pivots") or {}
        for em in piv.get("emails") or []:
            if str(em or "").strip():
                emails.add(str(em).strip().lower())
        for nm in piv.get("names") or []:
            if nm not in names:
                names.append(nm)
        for loc in piv.get("locations") or []:
            if loc not in locations:
                locations.append(loc)
        for ws in piv.get("websites") or []:
            d = _extract_custom_domain(ws)
            if d:
                domains.add(d)

    # Fold analyst-saved manual artifacts into correlated entity sets
    for art in manual_artifacts:
        atype = str(art.get("type") or "note").strip().lower()
        aval = str(art.get("value") or "").strip()
        if not aval:
            continue
        if atype == "email":
            emails.add(aval.lower())
        elif atype == "domain":
            d = _extract_custom_domain(aval) or _norm_host(aval)
            if d:
                domains.add(d)
        elif atype == "ip":
            ips.add(aval)
        elif atype in ("username", "alias") and _norm_handle(aval):
            handles.add(_norm_handle(aval))
        elif atype == "location" and aval not in locations:
            locations.append(aval)
        elif atype == "cve":
            cves.add(aval.upper())

    # Aggregate Email Intel
    weak_mail_domains: list[str] = []
    for er in email_reports:
        if er.get("email"):
            emails.add(str(er["email"]).strip().lower())
        di = er.get("domain_info") or {}
        if di.get("domain") and di.get("domain_type") == "custom_or_corporate":
            domains.add(_norm_host(di["domain"]))
        ds = er.get("dns_security") or {}
        if di.get("domain") and (not ds.get("has_spf") or ds.get("dmarc_policy") not in ("reject", "quarantine")):
            weak_mail_domains.append(_norm_host(di["domain"]))
        grav = er.get("gravatar") or {}
        if grav.get("found"):
            if grav.get("display_name") and grav["display_name"] not in names:
                names.append(grav["display_name"])
            if grav.get("location") and grav["location"] not in locations:
                locations.append(grav["location"])
        for acc in (er.get("github") or {}).get("accounts") or []:
            if _norm_handle(acc.get("username") or ""):
                handles.add(_norm_handle(acc["username"]))
        for alt in (er.get("pgp") or {}).get("alternate_emails") or []:
            if str(alt or "").strip():
                emails.add(str(alt).strip().lower())
        for b in (er.get("breaches") or {}).get("breaches") or []:
            bname = b.get("name") if isinstance(b, dict) else str(b)
            if bname:
                breaches.add(bname)
        hr = er.get("hudsonrock") or {}
        if hr.get("compromised"):
            stealer_hits += int(hr.get("stealers_count") or 1)

    # Aggregate Domain / Infra Recon
    weak_http_domains: list[str] = []
    subdomains_total = 0
    for dr in domain_reports:
        if dr.get("target_type") == "domain" and dr.get("target"):
            domains.add(_norm_host(dr["target"]))
        s = dr.get("summary") or {}
        for ip in s.get("resolved_ips") or []:
            ips.add(str(ip).strip())
        for pt in s.get("open_ports") or []:
            ports.add(int(pt))
        for cve in s.get("cves") or []:
            if str(cve or "").strip():
                cves.add(str(cve).strip().upper())
        for tech in s.get("technologies") or []:
            technologies.add(tech)
        subdomains_total += int(s.get("subdomains_count") or 0)
        if s.get("http_security_grade") in ("D", "F"):
            weak_http_domains.append(dr.get("target") or "")
        for a in dr.get("asn") or []:
            if a.get("asn") and not any(x.get("ip") == a.get("ip") for x in asns):
                asns.append(a)
        for lh in (dr.get("live_hosts") or [])[:12]:
            if not any(x.get("host") == lh.get("host") for x in live_hosts):
                live_hosts.append(lh)

    # Aggregate CTI Lookups (keyless + paid Shodan/VT/AbuseIPDB/OTX)
    max_cti_score = 0
    max_cti_ioc = ""
    max_cti_severity = ""
    for cr in cti_reports:
        ioc_val = str(cr.get("ioc") or "").strip()
        ioc_kind = str(cr.get("ioc_type") or "").strip().lower()
        if ioc_kind == "cve" or ioc_val.upper().startswith("CVE-"):
            cves.add(ioc_val.upper())
        elif ioc_kind == "ip" and ioc_val:
            ips.add(ioc_val)
        elif ioc_kind == "domain" and ioc_val:
            domains.add(_norm_host(ioc_val))
        ts = cr.get("threat_score") or {}
        sc = int(ts.get("score") or 0)
        if sc > max_cti_score:
            max_cti_score = sc
            max_cti_ioc = ioc_val
            max_cti_severity = str(ts.get("severity") or "high").lower()
        sources = cr.get("sources") or {}
        if (sources.get("cisa_kev") or {}).get("in_kev") and ioc_val:
            kev_cves_set.add(ioc_val.upper())
            cves.add(ioc_val.upper())
        idb = sources.get("internetdb") or {}
        if isinstance(idb, dict) and not idb.get("error"):
            for pt in idb.get("ports") or []:
                ports.add(int(pt))
            for cve in idb.get("vulns") or []:
                if str(cve or "").strip():
                    cves.add(str(cve).strip().upper())
        shodan = sources.get("shodan") or {}
        if isinstance(shodan, dict) and not shodan.get("error"):
            for pt in shodan.get("ports") or []:
                ports.add(int(pt))
            for cve in shodan.get("vulns") or []:
                if str(cve or "").strip():
                    cves.add(str(cve).strip().upper())
            if shodan.get("asn") and ioc_val and not any(x.get("ip") == ioc_val for x in asns):
                asns.append({"ip": ioc_val, "asn": shodan.get("asn"), "org": shodan.get("org") or ""})

    kev_cves = sorted(kev_cves_set)

    # Risk Scoring & Explainable Factors
    risk_score = 0
    risk_factors: list[dict[str, Any]] = []
    recommendations: list[str] = []

    if stealer_hits > 0:
        risk_score += 40
        risk_factors.append({
            "severity": "critical",
            "title": f"Info-Stealer Credential Exposure ({stealer_hits} infection log(s))",
            "detail": "HudsonRock telemetry indicates credentials linked to an investigated email appeared in stealer logs.",
        })
        recommendations.append("Immediately rotate all passwords, revoke active sessions/tokens, and enforce phishing-resistant MFA.")

    if kev_cves:
        risk_score += 35
        risk_factors.append({
            "severity": "critical",
            "title": f"Actively Exploited CISA KEV Vulnerabilities ({len(kev_cves)})",
            "detail": f"Confirmed in CISA Known Exploited Vulnerabilities catalog: {', '.join(kev_cves[:5])}.",
        })
        recommendations.append(f"Patch or mitigate CISA KEV vulnerabilities immediately ({', '.join(kev_cves[:4])}).")

    if len(cves) > 0:
        pts = min(25, 10 + len(cves) // 4)
        risk_score += pts
        risk_factors.append({
            "severity": "high" if len(cves) >= 5 else "medium",
            "title": f"{len(cves)} Associated CVE(s) Detected on Exposed Infrastructure",
            "detail": f"Sample CVEs: {', '.join(sorted(cves)[:6])}.",
        })
        recommendations.append("Audit exposed service versions against vendor advisories and restrict unnecessary public ports.")

    if len(breaches) > 0:
        pts = min(25, 8 + len(breaches) * 4)
        risk_score += pts
        risk_factors.append({
            "severity": "high" if len(breaches) >= 3 else "medium",
            "title": f"Public Data Breach Exposure ({len(breaches)} breach(es))",
            "detail": f"Observed in: {', '.join(sorted(breaches)[:8])}.",
        })
        recommendations.append("Audit credential reuse across accounts linked to exposed email addresses.")

    risky_ports = sorted(p for p in ports if p in (21, 22, 23, 25, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017))
    if risky_ports:
        risk_score += 12
        risk_factors.append({
            "severity": "medium",
            "title": f"Administrative / Sensitive Services Exposed ({', '.join(str(p) for p in risky_ports)})",
            "detail": "Direct internet exposure of remote-access or database ports expands brute-force and exploit surface.",
        })
        recommendations.append(f"Place administrative ports ({', '.join(str(p) for p in risky_ports)}) behind VPN, firewall allowlists, or zero-trust tunnels.")

    if weak_http_domains:
        risk_score += 8
        risk_factors.append({
            "severity": "low",
            "title": f"Weak HTTP Security Headers on {', '.join(weak_http_domains[:3])}",
            "detail": "Missing HSTS, CSP, or anti-clickjacking headers graded D/F.",
        })
        recommendations.append("Enable HSTS, Content-Security-Policy, X-Content-Type-Options, and X-Frame-Options headers.")

    if weak_mail_domains:
        risk_score += 7
        risk_factors.append({
            "severity": "low",
            "title": f"Email Spoofing Posture Needs Hardening ({', '.join(sorted(set(weak_mail_domains))[:3])})",
            "detail": "SPF or strict DMARC (quarantine/reject) is not enforced.",
        })
        recommendations.append("Publish SPF and enforce DMARC policy (p=quarantine or p=reject) to block domain spoofing.")

    if len(accounts) >= 12:
        risk_score += 8
        risk_factors.append({
            "severity": "info",
            "title": f"Broad Public Digital Footprint ({len(accounts)} accounts across platforms)",
            "detail": "Large public handle reuse enables cross-platform attribution and social engineering.",
        })
        recommendations.append("Review unused public accounts and remove sensitive personal/corporate metadata from bios.")

    if max_cti_score > risk_score:
        risk_score = max_cti_score
        sev_label = (
            max_cti_severity
            if max_cti_severity in ("critical", "high", "medium", "low")
            else ("critical" if max_cti_score >= 75 else "high" if max_cti_score >= 50 else "medium")
        )
        risk_factors.append({
            "severity": sev_label,
            "title": f"Elevated Threat Intelligence Reputation ({max_cti_ioc or 'IOC'}: {max_cti_score}/100)",
            "detail": f"Threat intelligence feeds scored {max_cti_ioc or 'associated indicator'} at {max_cti_score}/100 ({sev_label.upper()}).",
        })
        recommendations.append(
            f"Investigate threat-intelligence detections for {max_cti_ioc or 'flagged indicators'} and block or monitor associated infrastructure."
        )

    risk_score = min(100, risk_score)
    if risk_score >= 75:
        risk_level = "CRITICAL"
    elif risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 25:
        risk_level = "MEDIUM"
    elif risk_score >= 10:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    if not recommendations:
        recommendations.append("No high-risk exposures observed in public telemetry; continue periodic attack-surface monitoring.")

    # Track Keyless vs API-Key-Enriched sources clearly
    keyless_sources = ["Username Hunter (126+ sites)", "DoH DNS", "RDAP", "RIPEstat/ipwho.is ASN", "Shodan InternetDB", "urlscan.io", "CertSpotter", "RapidDNS", "HackerTarget", "XposedOrNot", "HudsonRock", "OpenPGP", "CISA KEV", "FIRST EPSS", "NVD"]
    api_enriched_sources = []
    for k, label in [
        ("github", "GitHub Token"),
        ("virusTotal", "VirusTotal API"),
        ("shodan", "Shodan Full API"),
        ("abuseIPDB", "AbuseIPDB API"),
        ("alienVaultOTX", "AlienVault OTX API"),
        ("openRouter", "OpenRouter AI"),
        ("gemini", "Google Gemini AI"),
        ("anthropic", "Anthropic Claude AI"),
        ("openai", "OpenAI API"),
        ("breachDirectory", "BreachDirectory API"),
    ]:
        if str(keys.get(k) or "").strip():
            api_enriched_sources.append(label)

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_factors": risk_factors,
        "recommendations": recommendations,
        "entities": {
            "handles": sorted(handles),
            "names": names[:15],
            "locations": locations[:12],
            "emails": sorted(emails),
            "domains": sorted(domains),
            "ips": sorted(ips),
            "open_ports": sorted(ports),
            "cves": sorted(cves)[:50],
            "cves_total": len(cves),
            "kev_cves": sorted(set(kev_cves)),
            "technologies": sorted(technologies),
            "breaches": sorted(breaches),
            "stealer_infections": stealer_hits,
            "subdomains_total": subdomains_total,
            "accounts_total": len(accounts),
        },
        "accounts": accounts[:60],
        "asns": asns[:10],
        "live_hosts": live_hosts[:20],
        "sources_mode": {
            "mode": "hybrid_api_enriched" if api_enriched_sources else "keyless_only",
            "keyless_active": keyless_sources,
            "api_keys_active": api_enriched_sources,
        },
    }


def _optional_ai_brief(target: str, target_type: str, correlation: dict[str, Any], openrouter_key: str) -> str | None:
    """Optionally generate a concise executive analyst assessment via OpenRouter if key is set."""
    if not openrouter_key or not openrouter_key.strip():
        return None
    ent = correlation.get("entities") or {}
    facts = (
        f"Target: {target} ({target_type})\n"
        f"Risk: {correlation['risk_level']} ({correlation['risk_score']}/100)\n"
        f"Handles: {ent.get('handles', [])[:8]}\n"
        f"Emails: {ent.get('emails', [])[:8]}\n"
        f"Domains: {ent.get('domains', [])[:8]}\n"
        f"IPs: {ent.get('ips', [])[:8]}\n"
        f"Open Ports: {ent.get('open_ports', [])[:15]}\n"
        f"Technologies: {ent.get('technologies', [])[:12]}\n"
        f"Breaches: {ent.get('breaches', [])[:8]}, Stealers: {ent.get('stealer_infections', 0)}\n"
        f"CVEs: {ent.get('cves_total', 0)} (KEV: {ent.get('kev_cves', [])})\n"
        f"Key Risk Factors: {[f['title'] for f in correlation.get('risk_factors', [])]}"
    )
    try:
        resp = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {openrouter_key.strip()}",
                "Content-Type": "application/json",
            },
            json={
                "model": "openai/gpt-4o-mini",
                "messages": [
                    {
                        "role": "system",
                        "content": "You are a senior cyber threat intelligence analyst. Write a concise 3-4 sentence executive assessment based strictly on the verified telemetry provided. No fluff, no invented facts.",
                    },
                    {"role": "user", "content": facts},
                ],
                "max_tokens": 260,
                "temperature": 0.2,
            },
            timeout=12,
        )
        if resp.status_code == 200:
            data = resp.json()
            text = (((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
            return text or None
    except Exception:
        pass
    return None


def _stable_id(prefix: str, key: str) -> str:
    """Build a collision-free deterministic node ID (unlike lossy regex slugs)."""
    digest = hashlib.sha1((key or "").strip().lower().encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest}"


def _build_unified_graph(
    target: str,
    target_type: str,
    username_report: dict[str, Any] | None,
    email_reports: list[dict[str, Any]],
    domain_reports: list[dict[str, Any]],
    cti_reports: list[dict[str, Any]],
    username_reports: list[dict[str, Any]] | None = None,
    manual_artifacts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble all correlated stages & manual artifacts into one deduplicated Cytoscape graph."""
    root_id = _stable_id("profile-root", f"{target_type}:{target}")
    root_type = "username" if target_type == "username" else ("email" if target_type == "email" else "threat_intel")
    root_node: dict[str, Any] = {
        "id": root_id,
        "label": f"@{target}" if target_type == "username" else target,
        "type": root_type,
        "fullIoc": target,
        "isRoot": True,
    }
    if target_type in ("domain", "ip"):
        root_node["ioc_type"] = target_type

    nodes_by_id: dict[str, dict[str, Any]] = {root_id: root_node}
    edges_by_pair: dict[tuple[str, str], dict[str, Any]] = {}

    def _canonical_existing_id(nd: dict[str, Any]) -> str | None:
        ntype = nd.get("type")
        ioc_type = nd.get("ioc_type")
        val = (nd.get("fullIoc") or nd.get("label") or "").strip()
        if not val:
            return None
        if ntype == "username":
            return find_node_by_handle(val)
        if ntype == "email":
            return find_node_by_email(val)
        if ioc_type in ("domain", "ip"):
            return find_node_by_host(val)
        return None

    def add_edge_dedup(source: str, target_id: str, relationship: str, edge_id: str | None = None) -> None:
        if not source or not target_id or source == target_id:
            return
        pair = (source, target_id)
        existing = edges_by_pair.get(pair)
        if existing is not None:
            cur_rel = str(existing.get("relationship") or "")
            parts = [p.strip() for p in cur_rel.split(" · ") if p.strip()]
            if relationship and relationship not in parts:
                parts.append(relationship)
                existing["relationship"] = " · ".join(parts[:3])
            return
        edges_by_pair[pair] = {
            "id": edge_id or _stable_id("pedge", f"{source}->{target_id}"),
            "source": source,
            "target": target_id,
            "relationship": relationship,
        }

    def merge(g: dict[str, Any]) -> None:
        id_remap: dict[str, str] = {}
        for n in g.get("nodes") or []:
            nid = n["id"]
            if nid in nodes_by_id:
                id_remap[nid] = nid
                continue
            existing = _canonical_existing_id(n)
            if existing:
                id_remap[nid] = existing
                continue
            nodes_by_id[nid] = n
            id_remap[nid] = nid
        for e in g.get("edges") or []:
            src = id_remap.get(e["source"], e["source"])
            dst = id_remap.get(e["target"], e["target"])
            add_edge_dedup(src, dst, e.get("relationship") or "linked", edge_id=e.get("id"))

    def ensure_linked_node(node_id: str, node_data: dict[str, Any], relationship: str) -> str:
        nodes_by_id.setdefault(node_id, node_data)
        if node_id != root_id:
            add_edge_dedup(root_id, node_id, relationship, edge_id=f"pedge-clue-{node_id}")
        return node_id

    def find_node_by_handle(handle: str) -> str | None:
        want = _norm_handle(handle)
        if not want:
            return None
        if target_type == "username" and _norm_handle(target) == want:
            return root_id
        for nid, nd in nodes_by_id.items():
            if nd.get("type") == "username" and (
                _norm_handle(nd.get("fullIoc") or "") == want
                or _norm_handle(nd.get("label") or "") == want
            ):
                return nid
        return None

    def find_node_by_email(em: str) -> str | None:
        want = (em or "").strip().lower()
        if not want:
            return None
        if target_type == "email" and target.lower() == want:
            return root_id
        for nid, nd in nodes_by_id.items():
            if (nd.get("fullIoc") or nd.get("label") or "").strip().lower() == want:
                return nid
        return None

    def find_node_by_host(dom: str) -> str | None:
        want = _norm_host(dom)
        if not want:
            return None
        if target_type in ("domain", "ip") and _norm_host(target) == want:
            return root_id
        for nid, nd in nodes_by_id.items():
            cand_ioc = _norm_host(nd.get("fullIoc") or "")
            cand_lbl = _norm_host(nd.get("label") or "")
            if cand_ioc == want or cand_lbl == want:
                return nid
        return None

    all_username_reports: list[dict[str, Any]] = []
    seen_u: set[str] = set()
    for ur in (username_reports or []) + ([username_report] if username_report else []):
        if isinstance(ur, dict):
            h = _norm_handle(ur.get("username") or "")
            if h and h not in seen_u:
                seen_u.add(h)
                all_username_reports.append(ur)

    def merge_usernames() -> None:
        for urep in all_username_reports:
            uname = (urep.get("username") or "").strip()
            src_id = find_node_by_handle(uname)
            if not src_id and uname:
                nid = _stable_id("clue-username", uname)
                src_id = ensure_linked_node(
                    nid,
                    {"id": nid, "label": f"@{uname}", "type": "username", "fullIoc": uname, "brandColor": "#3b82f6"},
                    "linked handle",
                )
            merge(build_username_pivot_graph(src_id or root_id, urep, max_profiles=20))

    def merge_emails() -> None:
        for er in email_reports:
            em = (er.get("email") or "").strip()
            src_id = find_node_by_email(em)
            if not src_id and em:
                nid = _stable_id("clue-email", em)
                src_id = ensure_linked_node(
                    nid,
                    {"id": nid, "label": em, "type": "email", "fullIoc": em, "brandColor": "#ec4899"},
                    "added clue",
                )
            merge(build_email_pivot_graph(src_id or root_id, er))

    def merge_domains() -> None:
        for dr in domain_reports:
            dom = (dr.get("target") or "").strip()
            dtype = dr.get("target_type") or "domain"
            src_id = find_node_by_host(dom)
            if not src_id and dom:
                nid = _stable_id(f"clue-{dtype}", dom)
                src_id = ensure_linked_node(
                    nid,
                    {
                        "id": nid,
                        "label": dom,
                        "type": "threat_intel",
                        "ioc_type": dtype,
                        "fullIoc": dom,
                        "brandColor": "#6366f1" if dtype == "ip" else "#8b5cf6",
                    },
                    "added clue",
                )
            merge(build_domain_pivot_graph(src_id or root_id, dr))

    # Merge in causal order so discovered intermediate nodes exist before their children attach
    if target_type == "email":
        merge_emails()
        merge_usernames()
        merge_domains()
    elif target_type in ("domain", "ip"):
        merge_domains()
        merge_emails()
        merge_usernames()
    else:
        merge_usernames()
        merge_emails()
        merge_domains()

    for cr in cti_reports:
        ioc = (cr.get("ioc") or "").strip()
        ioc_type = cr.get("ioc_type") or detect_ioc_type(ioc)
        src_id = find_node_by_host(ioc)
        if not src_id and ioc:
            nid = _stable_id("clue-cti", ioc)
            src_id = ensure_linked_node(
                nid,
                {
                    "id": nid,
                    "label": ioc[:40],
                    "type": "threat_intel",
                    "ioc_type": ioc_type if ioc_type != "unknown" else "threat_intel",
                    "fullIoc": ioc,
                    "brandColor": "#ef4444" if ioc_type == "cve" else "#f97316",
                },
                "threat intel clue",
            )
        merge(build_cti_pivot_graph(src_id or root_id, cr))

    # Attach analyst-saved manual artifacts onto the graph
    for art in manual_artifacts or []:
        art_id = art.get("id") or uuid.uuid4().hex[:8]
        atype = str(art.get("type") or "note").strip().lower()
        aval = str(art.get("value") or "").strip()
        anote = str(art.get("note") or "").strip()
        if not aval:
            continue
        nid = f"artifact-{art_id}"
        if atype == "email":
            existing = find_node_by_email(aval)
            if existing:
                continue
            nd = {"id": nid, "label": aval[:44], "type": "email", "fullIoc": aval, "description": anote or "Analyst-added email"}
        elif atype in ("domain", "ip", "cve", "hash"):
            existing = find_node_by_host(aval)
            if existing:
                continue
            nd = {"id": nid, "label": aval[:44], "type": "threat_intel", "ioc_type": atype, "fullIoc": aval, "description": anote or f"Analyst-added {atype}"}
        elif atype in ("username", "alias"):
            existing = find_node_by_handle(aval)
            if existing:
                continue
            clean_h = aval.lstrip("@")
            nd = {"id": nid, "label": f"@{clean_h}"[:44], "type": "username", "fullIoc": clean_h, "description": anote or f"Analyst-added {atype}"}
        elif atype == "location":
            nd = {"id": nid, "label": aval[:44], "type": "location", "location": aval, "description": anote or "Analyst-added location"}
        elif atype == "organization":
            nd = {"id": nid, "label": aval[:44], "type": "connection", "description": anote or "Analyst-added organization"}
        elif atype == "url":
            nd = {"id": nid, "label": aval.replace("https://", "").replace("http://", "")[:44], "type": "source", "url": aval, "fullIoc": aval, "description": anote or "Analyst-added reference URL"}
        else:
            nd = {"id": nid, "label": f"{atype}: {aval}"[:44], "type": "activity", "fullIoc": aval, "description": anote or f"Analyst-added {atype}"}
        ensure_linked_node(nid, nd, f"manual {atype}")

    return {
        "nodes": list(nodes_by_id.values()),
        "edges": list(edges_by_pair.values()),
    }


async def run_unified_profile_async(
    target: str,
    secondary_hint: str = "",
    api_keys: dict[str, Any] | None = None,
    precomputed_username: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute end-to-end unified profiling, chaining, correlation, and graph construction."""
    clean_target, target_type = detect_profile_target(target)
    keys = api_keys or {}
    gh_token = str(keys.get("github") or "").strip()
    started = time.perf_counter()

    username_reports: list[dict[str, Any]] = []
    email_reports: list[dict[str, Any]] = []
    domain_reports: list[dict[str, Any]] = []
    cti_reports: list[dict[str, Any]] = []
    stages: list[dict[str, str]] = []

    # Optional secondary clue (e.g. user gave handle + email, domain, IP, or CVE together)
    extra_emails: list[str] = []
    extra_domains: list[str] = []
    extra_handles: list[str] = []
    extra_cves: list[str] = []
    if secondary_hint and secondary_hint.strip():
        hint_clean = refang(secondary_hint).strip()
        if detect_ioc_type(hint_clean) == "cve":
            extra_cves.append(hint_clean.upper())
        else:
            try:
                sv, sk = detect_profile_target(hint_clean)
                if sk == "email":
                    extra_emails.append(sv)
                elif sk in ("domain", "ip"):
                    extra_domains.append(sv)
                elif sk == "username":
                    extra_handles.append(sv)
            except ValueError:
                pass

    # Stage 1: Primary Collection
    if target_type == "username":
        if isinstance(precomputed_username, dict) and precomputed_username.get("username"):
            primary_urep = precomputed_username
        else:
            primary_urep = await hunt_username_async(clean_target)
        username_reports.append(primary_urep)
        stages.append({
            "stage": "Username Footprinting",
            "target": clean_target,
            "summary": f"{primary_urep['total_found']}/{primary_urep['total_checked']} accounts found",
        })
        piv = primary_urep.get("pivots") or {}
        for em in (piv.get("emails") or [])[:2]:
            em_low = str(em).strip().lower()
            if em_low and em_low not in extra_emails:
                extra_emails.append(em_low)
        for ws in (piv.get("websites") or [])[:4]:
            d = _extract_custom_domain(ws)
            if d and d not in extra_domains:
                extra_domains.append(d)

    elif target_type == "email":
        er = await analyze_email_async(clean_target, github_token=gh_token)
        email_reports.append(er)
        stages.append({
            "stage": "Email Intelligence",
            "target": clean_target,
            "summary": f"Risk {er['risk_level']} ({er['risk_score']}/100), {er['breaches']['breach_count']} breaches",
        })
        di = er.get("domain_info") or {}
        if di.get("domain") and di.get("domain_type") == "custom_or_corporate":
            extra_domains.append(_norm_host(di["domain"]))
        gh_accs = (er.get("github") or {}).get("accounts") or []
        if gh_accs and gh_accs[0].get("username"):
            extra_handles.append(gh_accs[0]["username"])
        for alt in ((er.get("pgp") or {}).get("alternate_emails") or [])[:2]:
            alt_low = str(alt or "").strip().lower()
            if alt_low and alt_low != clean_target.lower() and alt_low not in extra_emails:
                extra_emails.append(alt_low)
        for linked in ((er.get("gravatar") or {}).get("linked_accounts") or [])[:2]:
            uname = linked.get("username") if isinstance(linked, dict) else None
            if uname and _norm_handle(uname) not in [_norm_handle(x) for x in extra_handles]:
                extra_handles.append(str(uname).strip())

    else:  # domain or ip
        dr = await recon_target_async(clean_target)
        domain_reports.append(dr)
        s = dr.get("summary") or {}
        stages.append({
            "stage": "Attack-Surface Recon",
            "target": clean_target,
            "summary": f"{len(s.get('resolved_ips') or [])} IPs, {len(s.get('open_ports') or [])} ports, {len(s.get('cves') or [])} CVEs, {s.get('live_hosts_count', 0)} live web",
        })

    # Stage 2: Automatic Cross-Domain Chaining (concurrent)
    chain_tasks: list[tuple[str, str, Any]] = []
    seen_handles_chain = {_norm_handle(u.get("username") or "") for u in username_reports}
    for h in extra_handles[:2]:
        nh = _norm_handle(h)
        if nh and nh not in seen_handles_chain:
            seen_handles_chain.add(nh)
            chain_tasks.append(("username", h, hunt_username_async(h)))
            break
    for em in extra_emails[:2]:
        if not any((x.get("email") or "").lower() == em.lower() for x in email_reports):
            chain_tasks.append(("email", em, analyze_email_async(em, github_token=gh_token)))
    for dom in extra_domains[:2]:
        if not any(_norm_host(x.get("target") or "") == _norm_host(dom) for x in domain_reports):
            chain_tasks.append(("domain", dom, recon_target_async(dom)))

    if chain_tasks:
        chain_results = await asyncio.gather(*(t[2] for t in chain_tasks), return_exceptions=True)
        for (kind, val, _), res in zip(chain_tasks, chain_results):
            if isinstance(res, Exception) or not isinstance(res, dict):
                continue
            if kind == "username":
                username_reports.append(res)
                stages.append({"stage": "Pivoted Username Hunt", "target": val, "summary": f"{res['total_found']}/{res['total_checked']} accounts"})
            elif kind == "email":
                email_reports.append(res)
                stages.append({"stage": "Pivoted Email Intel", "target": val, "summary": f"Risk {res['risk_level']} ({res['risk_score']}/100)"})
            elif kind == "domain":
                domain_reports.append(res)
                s = res.get("summary") or {}
                stages.append({"stage": "Pivoted Infrastructure Recon", "target": val, "summary": f"{len(s.get('open_ports') or [])} ports, {len(s.get('cves') or [])} CVEs, {s.get('live_hosts_count', 0)} live web"})

    # Stage 3: Threat Intelligence Enrichment (activates user API keys + keyless KEV/EPSS/InternetDB)
    iocs_to_enrich: list[str] = []
    for cve in extra_cves:
        if cve not in iocs_to_enrich:
            iocs_to_enrich.append(cve)
    if target_type in ("domain", "ip") and detect_ioc_type(clean_target) != "unknown":
        if clean_target not in iocs_to_enrich:
            iocs_to_enrich.append(clean_target)
    for dr in domain_reports:
        for ip in (dr.get("summary") or {}).get("resolved_ips") or []:
            if ip not in iocs_to_enrich and ":" not in ip:
                iocs_to_enrich.append(ip)
                break
        cves_added = 0
        for cve in (dr.get("summary") or {}).get("cves") or []:
            cve_up = str(cve or "").strip().upper()
            if cve_up and cve_up not in iocs_to_enrich:
                iocs_to_enrich.append(cve_up)
                cves_added += 1
                if cves_added >= 3 or len(iocs_to_enrich) >= 6:
                    break

    if iocs_to_enrich:
        cti_res_list = await asyncio.gather(
            *(asyncio.to_thread(lookup_ioc, ioc, keys) for ioc in iocs_to_enrich[:6]),
            return_exceptions=True,
        )
        for ioc, cres in zip(iocs_to_enrich[:6], cti_res_list):
            if isinstance(cres, dict) and not cres.get("error"):
                cti_reports.append(cres)
                ts = cres.get("threat_score") or {}
                stages.append({
                    "stage": "Threat Intel Enrichment",
                    "target": ioc,
                    "summary": f"Score {ts.get('score', 0)}/100 ({ts.get('severity', 'unknown')})",
                })

    # Stage 4: Correlation + Optional AI Executive Assessment + Unified Graph
    username_report = username_reports[0] if username_reports else None
    correlation = compute_unified_correlation(
        target=clean_target,
        target_type=target_type,
        username_reports=username_reports,
        email_reports=email_reports,
        domain_reports=domain_reports,
        cti_reports=cti_reports,
        api_keys=keys,
    )

    ai_res = await asyncio.to_thread(
        analyze_profile_with_ai,
        clean_target,
        target_type,
        correlation,
        api_keys=keys,
    )
    ai_assessment = ai_res["summary"] if ai_res else None
    ai_model_used = f"{ai_res['provider']}:{ai_res['model']}" if ai_res else None

    graph = _build_unified_graph(
        clean_target,
        target_type,
        username_report,
        email_reports,
        domain_reports,
        cti_reports,
        username_reports=username_reports,
    )

    now = _now_iso()
    return {
        "id": f"prof_{uuid.uuid4().hex[:10]}",
        "target": clean_target,
        "target_type": target_type,
        "secondary_hint": secondary_hint.strip() if secondary_hint else "",
        "created_at": now,
        "updated_at": now,
        "elapsed_seconds": round(time.perf_counter() - started, 2),
        "notes": "",
        "tags": [target_type],
        "manual_artifacts": [],
        "linked_case_id": None,
        "stages": stages,
        "correlation": correlation,
        "ai_assessment": ai_assessment,
        "ai_model_used": ai_model_used,
        "graph": {
            "nodes": graph["nodes"],
            "edges": graph["edges"],
            "node_count": len(graph["nodes"]),
            "edge_count": len(graph["edges"]),
        },
        "raw_modules": {
            "username": username_report,
            "usernames": username_reports,
            "emails": email_reports,
            "domains": domain_reports,
            "cti": cti_reports,
        },
    }


def _recompute_profile_derived(profile: dict[str, Any], api_keys: dict[str, Any] | None = None) -> dict[str, Any]:
    """Recompute correlation & unified graph for an existing saved profile in-place."""
    raw = profile.get("raw_modules") or {}
    username_reports = _collect_username_reports(raw)
    email_reports = list(raw.get("emails") or [])
    domain_reports = list(raw.get("domains") or [])
    cti_reports = list(raw.get("cti") or [])
    manual_artifacts = list(profile.get("manual_artifacts") or [])

    correlation = compute_unified_correlation(
        target=profile["target"],
        target_type=profile["target_type"],
        username_reports=username_reports,
        email_reports=email_reports,
        domain_reports=domain_reports,
        cti_reports=cti_reports,
        api_keys=api_keys,
        manual_artifacts=manual_artifacts,
    )
    graph = _build_unified_graph(
        target=profile["target"],
        target_type=profile["target_type"],
        username_report=None,
        username_reports=username_reports,
        email_reports=email_reports,
        domain_reports=domain_reports,
        cti_reports=cti_reports,
        manual_artifacts=manual_artifacts,
    )

    updated = dict(profile)
    updated["updated_at"] = _now_iso()
    updated["correlation"] = correlation
    updated["graph"] = {
        "nodes": graph["nodes"],
        "edges": graph["edges"],
        "node_count": len(graph["nodes"]),
        "edge_count": len(graph["edges"]),
    }
    return updated


def apply_profile_updates(
    profile: dict[str, Any],
    *,
    notes: str | None = None,
    tags: list[str] | str | None = None,
    add_artifact: dict[str, Any] | None = None,
    remove_artifact_id: str | None = None,
    api_keys: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Save analyst notes, tags, or manual artifacts onto an existing Unified Profile."""
    updated = dict(profile)
    updated.setdefault("notes", "")
    updated.setdefault("tags", [profile.get("target_type") or "osint"])
    artifacts = list(updated.get("manual_artifacts") or [])

    if notes is not None:
        updated["notes"] = str(notes)[:50000]

    if tags is not None:
        raw_tags = [t.strip() for t in tags.split(",")] if isinstance(tags, str) else list(tags)
        clean_tags: list[str] = []
        seen: set[str] = set()
        for t in raw_tags:
            ct = str(t).strip().lower()[:40]
            if ct and ct not in seen:
                seen.add(ct)
                clean_tags.append(ct)
        updated["tags"] = clean_tags[:20]

    if add_artifact is not None:
        atype = str(add_artifact.get("type") or "note").strip().lower()
        if atype not in VALID_ARTIFACT_TYPES:
            raise ValueError(f"Invalid artifact type {atype!r}")
        aval = str(add_artifact.get("value") or "").strip()[:500]
        if not aval:
            raise ValueError("Artifact value is required")
        anote = str(add_artifact.get("note") or "").strip()[:1000]
        artifacts.insert(
            0,
            {
                "id": f"art_{uuid.uuid4().hex[:8]}",
                "type": atype,
                "value": aval,
                "note": anote,
                "added_at": _now_iso(),
            },
        )
        updated["manual_artifacts"] = artifacts[:200]

    if remove_artifact_id:
        updated["manual_artifacts"] = [a for a in artifacts if a.get("id") != remove_artifact_id]

    return _recompute_profile_derived(updated, api_keys=api_keys)


async def enrich_existing_profile_async(
    profile: dict[str, Any],
    clue: str,
    api_keys: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Run live OSINT/recon/CTI on a new clue and merge results into an existing saved profile."""
    raw_clue = refang(clue or "").strip()
    if not raw_clue:
        raise ValueError("Clue value is required")

    keys = api_keys or {}
    gh_token = str(keys.get("github") or "").strip()
    raw_modules = dict(profile.get("raw_modules") or {})
    username_reports = _collect_username_reports(raw_modules)
    email_reports = list(raw_modules.get("emails") or [])
    domain_reports = list(raw_modules.get("domains") or [])
    cti_reports = list(raw_modules.get("cti") or [])
    stages = list(profile.get("stages") or [])

    ioc_kind = detect_ioc_type(raw_clue)
    stage_entry: dict[str, str]

    if ioc_kind in ("cve", "hash"):
        cres = await asyncio.to_thread(lookup_ioc, raw_clue, keys)
        if not isinstance(cres, dict) or cres.get("error"):
            raise ValueError(cres.get("error") if isinstance(cres, dict) else "Threat intel lookup failed")
        cti_reports = [c for c in cti_reports if (c.get("ioc") or "").lower() != (cres.get("ioc") or "").lower()]
        cti_reports.append(cres)
        ts = cres.get("threat_score") or {}
        stage_entry = {
            "stage": "Appended Threat Intel",
            "target": cres.get("ioc") or raw_clue,
            "summary": f"Score {ts.get('score', 0)}/100 ({ts.get('severity', 'unknown')})",
        }
    else:
        clean_val, kind = detect_profile_target(raw_clue)
        if kind == "username":
            urep = await hunt_username_async(clean_val)
            username_reports = [u for u in username_reports if _norm_handle(u.get("username") or "") != _norm_handle(clean_val)]
            username_reports.append(urep)
            stage_entry = {
                "stage": "Appended Username Hunt",
                "target": clean_val,
                "summary": f"{urep['total_found']}/{urep['total_checked']} accounts found",
            }
        elif kind == "email":
            erep = await analyze_email_async(clean_val, github_token=gh_token)
            email_reports = [e for e in email_reports if (e.get("email") or "").lower() != clean_val.lower()]
            email_reports.append(erep)
            stage_entry = {
                "stage": "Appended Email Intel",
                "target": clean_val,
                "summary": f"Risk {erep['risk_level']} ({erep['risk_score']}/100), {erep['breaches']['breach_count']} breaches",
            }
        else:  # domain or ip
            drep = await recon_target_async(clean_val)
            domain_reports = [d for d in domain_reports if _norm_host(d.get("target") or "") != _norm_host(clean_val)]
            domain_reports.append(drep)
            s = drep.get("summary") or {}
            stage_entry = {
                "stage": "Appended Infra Recon",
                "target": clean_val,
                "summary": f"{len(s.get('resolved_ips') or [])} IPs, {len(s.get('open_ports') or [])} ports, {len(s.get('cves') or [])} CVEs",
            }
            # Also enrich domain/IP with CTI feeds (best-effort so transient CTI failures never drop recon)
            try:
                cres = await asyncio.to_thread(lookup_ioc, clean_val, keys)
                if isinstance(cres, dict) and not cres.get("error"):
                    cti_reports = [c for c in cti_reports if (c.get("ioc") or "").lower() != (cres.get("ioc") or "").lower()]
                    cti_reports.append(cres)
            except Exception as exc:
                logging.warning("Best-effort CTI enrichment failed for %s: %s", clean_val, exc)

    stages.append(stage_entry)
    merged = dict(profile)
    merged["stages"] = stages
    merged["raw_modules"] = {
        "username": username_reports[0] if username_reports else None,
        "usernames": username_reports,
        "emails": email_reports,
        "domains": domain_reports,
        "cti": cti_reports,
    }
    updated = _recompute_profile_derived(merged, api_keys=keys)
    return updated, stage_entry


def render_profile_html(profile: dict[str, Any], theme: str = "light", tlp: str = "TLP:CLEAR") -> str:
    """Render an XSS-safe standalone HTML (print-to-PDF) executive dossier for a Unified Profile."""
    from pdf_theme import sanitize_tlp
    esc = lambda v: html.escape(str(v or ""), quote=True)
    initial_dark = str(theme or "light").strip().lower() == "dark"
    tlp_label = esc(sanitize_tlp(tlp))
    corr = profile.get("correlation") or {}
    ent = corr.get("entities") or {}
    target = esc(profile.get("target"))
    ttype = esc(profile.get("target_type")).upper()
    profile_id = esc(profile.get("id") or "")
    risk_level = esc(corr.get("risk_level") or "CLEAN").upper()
    risk_score = int(corr.get("risk_score") or 0)
    created = esc(profile.get("created_at") or "")
    src_mode = corr.get("sources_mode") or {}
    api_active = src_mode.get("api_keys_active") or []

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}
    for f in (corr.get("risk_factors") or []):
        sv = str(f.get("severity") or "low").lower()
        sev_counts[sv if sv in sev_counts else "low"] += 1
    total_rf = sum(sev_counts.values())
    sev_bar_segs = "".join(
        f'<span style="width:{round(cnt * 100 / total_rf, 1)}%;background:{col}" title="{lbl}: {cnt}"></span>'
        for lbl, cnt, col in [
            ("Critical", sev_counts["critical"], "#dc2626"),
            ("High", sev_counts["high"], "#ea580c"),
            ("Medium", sev_counts["medium"], "#d97706"),
            ("Low", sev_counts["low"], "#2563eb"),
            ("Clean", sev_counts["clean"], "#16a34a"),
        ]
        if total_rf > 0 and cnt > 0
    ) or '<span style="width:100%;background:#16a34a" title="Clean"></span>'

    factors_html = "".join(
        f"<li><strong>[{esc(f.get('severity')).upper()}] {esc(f.get('title'))}</strong> — {esc(f.get('detail'))}</li>"
        for f in (corr.get("risk_factors") or [])
    ) or "<li>No elevated risk factors detected in public telemetry.</li>"

    recs_html = "".join(f"<li>{esc(r)}</li>" for r in (corr.get("recommendations") or []))

    ai_html = (
        f"<section><h2>AI Analyst Assessment</h2><p class='prose'>{esc(profile['ai_assessment'])}</p></section>"
        if profile.get("ai_assessment")
        else ""
    )

    notes_html = (
        f"<section><h2>Analyst Notes</h2><pre class='notes'>{esc(profile['notes'])}</pre></section>"
        if (profile.get("notes") or "").strip()
        else ""
    )

    art_rows = "".join(
        f"<tr><td class='mono'>{esc(a.get('type'))}</td><td class='mono'>{esc(a.get('value'))}</td>"
        f"<td>{esc(a.get('note') or '—')}</td><td class='mono'>{esc((a.get('added_at') or '')[:10])}</td></tr>"
        for a in (profile.get("manual_artifacts") or [])
    )
    art_html = (
        f"<section><h2>Analyst-Added Artifacts &amp; Clues ({len(profile.get('manual_artifacts') or [])})</h2>"
        f"<table><thead><tr><th>Type</th><th>Value</th><th>Note</th><th>Added</th></tr></thead><tbody>{art_rows}</tbody></table></section>"
        if art_rows
        else ""
    )

    acc_rows = "".join(
        f"<tr><td class='mono'>{esc(a.get('site'))}</td><td>{esc(a.get('category'))}</td>"
        f"<td>{esc(a.get('display_name') or '—')}</td>"
        f"<td class='mono'>{esc(a.get('url') or '')}</td></tr>"
        for a in (corr.get("accounts") or [])[:40]
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src https: data:;" />
<title>ShadowHorn Target Dossier — {target}</title>
<style>
  :root {{ --bg: #ffffff; --border: #e4e4e7; --text: #18181b; --prose: #27272a; --muted: #71717a; --bg-subtle: #fafafa; --accent: #0f4c81; }}
  body.dark {{ --bg: #0b0d12; --border: #242938; --text: #f1f5f9; --prose: #cbd5e1; --muted: #94a3b8; --bg-subtle: #131720; --accent: #00b4c8; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif; color: var(--text); background: var(--bg); margin: 0; padding: 36px 24px; line-height: 1.5; }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  .toolbar {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; border-bottom: 2px solid var(--accent); padding-bottom: 12px; margin-bottom: 20px; }}
  .brand {{ font-size: 12px; font-weight: 700; color: var(--accent); letter-spacing: 0.05em; }}
  .actions {{ display: flex; gap: 8px; align-items: center; }}
  .print-btn {{ background: var(--text); color: var(--bg); border: 0; border-radius: 6px; padding: 7px 14px; font-size: 12.5px; cursor: pointer; }}
  .theme-btn {{ background: var(--bg-subtle); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; font-size: 12px; cursor: pointer; }}
  .cover {{ background: var(--bg-subtle); border: 1px solid var(--border); border-left: 4px solid var(--accent); border-radius: 8px; padding: 18px 20px; margin-bottom: 18px; }}
  h1 {{ font-size: 24px; margin: 0 0 6px; }}
  h2 {{ font-size: 14px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--accent); margin: 24px 0 8px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }}
  .meta {{ font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; font-family: ui-monospace, monospace; border: 1px solid var(--accent); color: var(--accent); }}
  .stats {{ display: grid; grid-template-columns: repeat(5, 1fr); border: 1px solid var(--border); border-top: 2px solid var(--accent); border-radius: 8px; margin-bottom: 14px; background: var(--bg-subtle); }}
  .stat {{ padding: 10px 12px; border-right: 1px solid var(--border); }}
  .stat:last-child {{ border-right: 0; }}
  .stat-label {{ font-size: 11px; color: var(--muted); }}
  .stat-val {{ font-size: 18px; font-weight: 600; }}
  .sev-bar {{ display: flex; height: 10px; border-radius: 5px; overflow: hidden; margin-bottom: 18px; border: 1px solid var(--border); }}
  .notes {{ white-space: pre-wrap; word-break: break-word; font-size: 12.5px; background: var(--bg-subtle); padding: 12px; border: 1px solid var(--border); border-radius: 6px; font-family: ui-monospace, monospace; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-size: 11px; color: var(--muted); background: var(--bg-subtle); }}
  tbody tr:nth-child(even) {{ background: var(--bg-subtle); }}
  .mono {{ font-family: ui-monospace, monospace; font-size: 11.5px; word-break: break-all; }}
  .prose {{ font-size: 14px; color: var(--prose); }}
  ul {{ padding-left: 18px; font-size: 13px; }}
  footer {{ margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; }}
  @media print {{ body, body.dark {{ --bg: #ffffff; --border: #e4e4e7; --text: #18181b; --prose: #27272a; --muted: #52525b; --bg-subtle: #fafafa; padding: 0; }} .actions {{ display: none; }} section, .cover, .stats {{ page-break-inside: avoid; }} }}
</style>
</head>
<body class="{'dark' if initial_dark else ''}">
<div class="container">
  <div class="toolbar">
    <span class="brand">SHADOWHORN UNIFIED TARGET DOSSIER</span>
    <div class="actions">
      <button class="theme-btn" onclick="document.body.classList.toggle('dark')">Toggle Dark / Light</button>
      <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    </div>
  </div>
  <div class="cover">
    <h1>{target} <span style="font-size:14px;color:var(--muted)">({ttype})</span></h1>
    <div class="meta">
      <span class="badge">{tlp_label}</span>
      <span>Risk: <strong>{risk_level} ({risk_score}/100)</strong></span>
      <span>&middot; Mode: <strong>{'Hybrid (Keyless + ' + esc(', '.join(api_active)) + ')' if api_active else 'Keyless Only'}</strong></span>
      <span>&middot; Generated {created}</span>
    </div>
  </div>
  <div class="stats">
    <div class="stat"><div class="stat-label">Risk Score</div><div class="stat-val">{risk_score}/100</div></div>
    <div class="stat"><div class="stat-label">Accounts</div><div class="stat-val">{ent.get('accounts_total', 0)}</div></div>
    <div class="stat"><div class="stat-label">Domains / IPs</div><div class="stat-val">{len(ent.get('domains') or [])} / {len(ent.get('ips') or [])}</div></div>
    <div class="stat"><div class="stat-label">Ports / CVEs</div><div class="stat-val">{len(ent.get('open_ports') or [])} / {ent.get('cves_total', 0)}</div></div>
    <div class="stat"><div class="stat-label">Breaches</div><div class="stat-val">{len(ent.get('breaches') or [])}</div></div>
  </div>
  <div class="sev-bar">{sev_bar_segs}</div>
  {ai_html}
  {notes_html}
  {art_html}
  <section><h2>Correlated Risk Findings</h2><ul>{factors_html}</ul></section>
  <section><h2>Recommended Actions</h2><ul>{recs_html}</ul></section>
  {f"<section><h2>Discovered Accounts ({len(corr.get('accounts') or [])})</h2><table><thead><tr><th>Platform</th><th>Category</th><th>Name</th><th>URL</th></tr></thead><tbody>{acc_rows}</tbody></table></section>" if acc_rows else ""}
  <footer>
    <span>ShadowHorn Intelligence Platform  •  {tlp_label}</span>
    <span class="mono">{profile_id}</span>
  </footer>
</div>
</body>
</html>"""
