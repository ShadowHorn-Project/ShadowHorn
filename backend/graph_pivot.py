"""
ShadowHorn Interactive Graph Pivot Engine
Executes live intelligence transforms on any graph node (username, email,
domain, IP, URL, hash, or CVE) and returns deduplicated Cytoscape-ready
nodes and edges to expand an investigation graph interactively.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any
from urllib.parse import urlparse

from domain_recon import normalize_target, recon_target_async
from email_osint import analyze_email_async, validate_email
from threat_intel import detect_ioc_type, lookup_ioc, refang
from username_hunter import hunt_username_async, validate_username


def _node_id(prefix: str, key: str) -> str:
    digest = hashlib.sha1(key.lower().encode("utf-8")).hexdigest()[:10]
    return f"pivot-{prefix}-{digest}"


def _edge_id(src: str, dst: str, rel: str = "") -> str:
    # Deduplicate parallel edges by (source, target) pair so sub-tree grouping stays intact.
    digest = hashlib.sha1(f"{src}->{dst}".encode("utf-8")).hexdigest()[:10]
    return f"pedge-{digest}"


class _GraphBuilder:
    def __init__(self, source_node_id: str):
        self.source_node_id = source_node_id
        self.nodes: list[dict[str, Any]] = []
        self.edges: list[dict[str, Any]] = []
        self._node_ids: set[str] = {source_node_id}
        self._edges_by_pair: dict[tuple[str, str], dict[str, Any]] = {}

    def add_node(self, node_id: str, label: str, node_type: str, **extra: Any) -> str:
        if node_id not in self._node_ids:
            self._node_ids.add(node_id)
            data = {"id": node_id, "label": label[:48], "type": node_type}
            for k, v in extra.items():
                if v is not None and v != "":
                    data[k] = v
            self.nodes.append(data)
        return node_id

    def add_edge(self, source: str, target: str, relationship: str) -> None:
        if source == target:
            return
        pair = (source, target)
        existing = self._edges_by_pair.get(pair)
        if existing is not None:
            cur_rel = str(existing.get("relationship") or "")
            parts = [p.strip() for p in cur_rel.split(" · ") if p.strip()]
            if relationship and relationship not in parts:
                parts.append(relationship)
                existing["relationship"] = " · ".join(parts[:3])
            return
        edge = {
            "id": _edge_id(source, target),
            "source": source,
            "target": target,
            "relationship": relationship,
        }
        self._edges_by_pair[pair] = edge
        self.edges.append(edge)


def _clean_domain_from_value(value: str) -> str:
    v = refang(value or "").strip()
    if "://" in v:
        return (urlparse(v).hostname or v).strip().lower()
    if "@" in v:
        return v.rsplit("@", 1)[-1].strip().lower()
    return v


def build_username_pivot_graph(
    source_node_id: str, report: dict[str, Any], max_profiles: int = 25
) -> dict[str, Any]:
    """Convert a Username Hunter report into expandable graph nodes and edges."""
    g = _GraphBuilder(source_node_id)
    found = report.get("found_profiles") or []

    for prof in found[:max_profiles]:
        site = prof.get("site") or "Unknown"
        url = prof.get("url") or ""
        meta = prof.get("metadata") or {}
        nid = _node_id("profile", f"{site}:{url}")
        g.add_node(
            nid,
            site,
            "source",
            platform=site.lower(),
            url=url,
            bio=meta.get("bio"),
            location=meta.get("location"),
            description=f"{prof.get('category', 'OSINT')} ({prof.get('verification', 'meta')})",
            brandColor="#06b6d4",
        )
        g.add_edge(source_node_id, nid, f"profile ({prof.get('category', 'web')})")

    pivots = report.get("pivots") or {}
    for email in (pivots.get("emails") or [])[:10]:
        eid = _node_id("email", email)
        g.add_node(eid, email, "email", fullIoc=email, brandColor="#ec4899")
        g.add_edge(source_node_id, eid, "mined email")

    for loc in (pivots.get("locations") or [])[:5]:
        lid = _node_id("loc", loc)
        g.add_node(lid, loc, "location", location=loc, brandColor="#14b8a6")
        g.add_edge(source_node_id, lid, "located in")

    for site_url in (pivots.get("websites") or [])[:8]:
        host = (urlparse(site_url).hostname or site_url).strip().lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        if not host:
            continue
        wid = _node_id("domain", host)
        g.add_node(wid, host, "threat_intel", ioc_type="domain", fullIoc=host, url=site_url, brandColor="#8b5cf6")
        g.add_edge(source_node_id, wid, "linked website")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"Found {report.get('total_found', 0)}/{report.get('total_checked', 0)} profiles (+{len(g.nodes)} nodes)",
    }


def build_email_pivot_graph(source_node_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Convert an Email OSINT report into expandable graph nodes and edges."""
    g = _GraphBuilder(source_node_id)

    # Organization domain node (skip generic consumer webmail)
    dom_info = report.get("domain_info") or {}
    if dom_info.get("domain") and dom_info.get("domain_type") == "custom_or_corporate":
        dom = dom_info["domain"]
        did = _node_id("domain", dom)
        g.add_node(did, dom, "threat_intel", ioc_type="domain", fullIoc=dom, brandColor="#8b5cf6")
        g.add_edge(source_node_id, did, "email domain")

    # Gravatar & linked accounts
    grav = report.get("gravatar") or {}
    if grav.get("found"):
        gid = _node_id("gravatar", report.get("email", ""))
        g.add_node(
            gid,
            grav.get("display_name") or "Gravatar Profile",
            "source",
            platform="gravatar",
            url=grav.get("profile_url"),
            bio=grav.get("bio"),
            location=grav.get("location"),
            brandColor="#1d4ed8",
        )
        g.add_edge(source_node_id, gid, "gravatar")
        for acc in (grav.get("linked_accounts") or [])[:10]:
            uname = acc.get("username") or acc.get("service")
            if uname:
                aid = _node_id("handle", f"{acc.get('service')}:{uname}")
                g.add_node(aid, f"@{uname}", "username", platform=acc.get("service"), url=acc.get("url"), brandColor="#8b5cf6")
                g.add_edge(gid, aid, f"linked {acc.get('service', 'account')}")

    # GitHub linked accounts
    for acc in ((report.get("github") or {}).get("accounts") or [])[:5]:
        uname = acc.get("username")
        if uname:
            hid = _node_id("gh", uname)
            g.add_node(hid, f"@{uname}", "username", platform="github", url=acc.get("url"), brandColor="#000000")
            g.add_edge(source_node_id, hid, "github account")

    # PGP alternate emails
    for alt in ((report.get("pgp") or {}).get("alternate_emails") or [])[:8]:
        aeid = _node_id("email", alt)
        g.add_node(aeid, alt, "email", fullIoc=alt, brandColor="#ec4899")
        g.add_edge(source_node_id, aeid, "PGP alternate UID")

    # Breaches (XposedOrNot)
    breaches = (report.get("breaches") or {}).get("breaches") or []
    for b in breaches[:12]:
        bname = b.get("name") if isinstance(b, dict) else str(b)
        if bname:
            bid = _node_id("breach", bname)
            g.add_node(
                bid,
                bname,
                "activity",
                description=f"Breach ({b.get('date', 'unknown')})" if isinstance(b, dict) else "Exposed breach",
                brandColor="#f97316",
            )
            g.add_edge(source_node_id, bid, "exposed in breach")

    # HudsonRock stealer flag
    hr = report.get("hudsonrock") or {}
    if hr.get("compromised"):
        sid = _node_id("stealer", report.get("email", ""))
        g.add_node(
            sid,
            f"Info-Stealer ({hr.get('stealers_count', 1)})",
            "threat_intel",
            severity="critical",
            threat_score=90,
            description="Confirmed credential exposure in HudsonRock info-stealer logs",
            brandColor="#ef4444",
        )
        g.add_edge(source_node_id, sid, "stealer compromise")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"Email risk {report.get('risk_level', 'CLEAN')} ({report.get('risk_score', 0)}/100) (+{len(g.nodes)} nodes)",
    }


def build_domain_pivot_graph(source_node_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Convert a Domain Recon report into expandable infrastructure graph nodes and edges."""
    g = _GraphBuilder(source_node_id)
    summary = report.get("summary") or {}
    target_norm = str(report.get("target") or "").strip().lower()

    for ip in (summary.get("resolved_ips") or [])[:8]:
        ip_clean = str(ip or "").strip()
        if not ip_clean or ip_clean.lower() == target_norm:
            continue
        iid = _node_id("ip", ip_clean)
        g.add_node(iid, ip_clean, "threat_intel", ioc_type="ip", fullIoc=ip_clean, brandColor="#3b82f6")
        g.add_edge(source_node_id, iid, "resolves to")

    for port in (summary.get("open_ports") or [])[:15]:
        pid = _node_id("port", f"{target_norm}:{port}")
        g.add_node(pid, f"TCP/{port}", "activity", description=f"Open port {port} (Shodan InternetDB)", brandColor="#0ea5e9")
        g.add_edge(source_node_id, pid, "open port")

    for cve in (summary.get("cves") or [])[:15]:
        cve_up = str(cve or "").strip().upper()
        if not cve_up:
            continue
        cid = _node_id("cve", cve_up)
        g.add_node(cid, cve_up, "threat_intel", ioc_type="cve", fullIoc=cve_up, severity="high", threat_score=75, brandColor="#ef4444")
        g.add_edge(source_node_id, cid, "vulnerable to")

    for sub in ((report.get("subdomains") or {}).get("subdomains") or [])[:15]:
        sid = _node_id("domain", sub)
        g.add_node(sid, sub, "threat_intel", ioc_type="domain", fullIoc=sub, brandColor="#8b5cf6")
        g.add_edge(source_node_id, sid, "subdomain (crt.sh)")

    registrar = (report.get("rdap") or {}).get("registrar")
    if registrar:
        rid = _node_id("org", registrar)
        g.add_node(rid, registrar, "connection", description="RDAP Registrar", brandColor="#14b8a6")
        g.add_edge(source_node_id, rid, "registered via")

    for asn_item in (report.get("asn") or [])[:3]:
        asn_label = " · ".join(p for p in [asn_item.get("asn"), asn_item.get("org")] if p)
        if asn_label:
            aid = _node_id("asn", asn_label)
            desc = " · ".join(p for p in [asn_item.get("prefix"), asn_item.get("country")] if p)
            g.add_node(aid, asn_label, "connection", description=desc or "ASN / BGP Owner", brandColor="#10b981")
            g.add_edge(source_node_id, aid, "hosted on ASN")

    for lh in (report.get("live_hosts") or [])[:8]:
        host = lh.get("host")
        if host and host != report.get("target"):
            lid = _node_id("domain", host)
            techs = ", ".join((lh.get("technologies") or [])[:4])
            desc = f"HTTP {lh.get('status_code', '')} {lh.get('title') or ''} {f'[{techs}]' if techs else ''}".strip()
            g.add_node(lid, host, "threat_intel", ioc_type="domain", fullIoc=host, url=lh.get("url"), description=desc, brandColor="#8b5cf6")
            g.add_edge(source_node_id, lid, f"live web ({lh.get('status_code', 'HTTP')})")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"{len(summary.get('resolved_ips') or [])} IPs, {len(summary.get('open_ports') or [])} ports, {len(summary.get('cves') or [])} CVEs, {summary.get('live_hosts_count', 0)} live web, {summary.get('subdomains_count', 0)} subdomains (+{len(g.nodes)} nodes)",
    }


def build_cti_pivot_graph(source_node_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Convert a CTI lookup result into expandable threat graph nodes and edges."""
    g = _GraphBuilder(source_node_id)
    sources = report.get("sources") or {}
    ts = report.get("threat_score") or {}
    score = ts.get("score", 0)
    sev = ts.get("severity", "unknown")

    kev = sources.get("cisa_kev") or {}
    if kev.get("in_kev"):
        kid = _node_id("kev", report.get("ioc", ""))
        g.add_node(
            kid,
            f"CISA KEV ({kev.get('product') or 'Exploited'})",
            "threat_intel",
            severity="critical",
            threat_score=100,
            description=f"Actively exploited (ransomware: {kev.get('known_ransomware_campaign_use')})",
            brandColor="#ef4444",
        )
        g.add_edge(source_node_id, kid, "actively exploited")

    epss = sources.get("epss") or {}
    if epss.get("found"):
        eid = _node_id("epss", report.get("ioc", ""))
        pct = epss.get("probability_percent", 0)
        g.add_node(
            eid,
            f"EPSS {pct}%",
            "activity",
            description=f"Exploitation probability {pct}% (percentile {epss.get('percentile')}%)",
            brandColor="#f97316" if pct >= 50 else "#3b82f6",
        )
        g.add_edge(source_node_id, eid, "exploit probability")

    idb = sources.get("internetdb") or {}
    if idb.get("found"):
        ioc_norm = str(report.get("ioc") or "").strip().lower()
        for port in (idb.get("ports") or [])[:12]:
            pid = _node_id("port", f"{ioc_norm}:{port}")
            g.add_node(pid, f"TCP/{port}", "activity", brandColor="#0ea5e9")
            g.add_edge(source_node_id, pid, "open port")
        for cve in (idb.get("vulns") or [])[:12]:
            cve_up = str(cve or "").strip().upper()
            if not cve_up:
                continue
            cid = _node_id("cve", cve_up)
            g.add_node(cid, cve_up, "threat_intel", ioc_type="cve", fullIoc=cve_up, severity="high", threat_score=75, brandColor="#ef4444")
            g.add_edge(source_node_id, cid, "vulnerable to")

    tf = sources.get("threatfox") or {}
    if tf.get("found"):
        malware = (tf.get("results") or [{}])[0].get("malware") or "Malware"
        mid = _node_id("malware", malware)
        g.add_node(mid, malware, "threat_intel", severity="critical", threat_score=90, description="ThreatFox malware family", brandColor="#ef4444")
        g.add_edge(source_node_id, mid, "associated malware")

    mb = sources.get("malwarebazaar") or {}
    if mb.get("found"):
        sig = (mb.get("samples") or [{}])[0].get("signature") or "MalwareBazaar Sample"
        mid = _node_id("malware", sig)
        g.add_node(mid, sig, "threat_intel", severity="critical", threat_score=95, description="MalwareBazaar signature", brandColor="#ef4444")
        g.add_edge(source_node_id, mid, "malware family")

    # Key-powered CTI enrichment nodes (VirusTotal, AbuseIPDB, Shodan full API, AlienVault OTX)
    vt = sources.get("virustotal") or {}
    if vt and not vt.get("error"):
        mal = int(vt.get("malicious") or 0)
        susp = int(vt.get("suspicious") or 0)
        if mal > 0 or susp > 0:
            vtid = _node_id("vt", f"{report.get('ioc')}:{mal}")
            g.add_node(
                vtid,
                f"VT: {vt.get('detection_ratio') or f'{mal} malicious'}",
                "threat_intel",
                severity="critical" if mal >= 5 else "high" if mal > 0 else "medium",
                threat_score=min(100, mal * 10 + susp * 3),
                description=f"VirusTotal: {mal} malicious, {susp} suspicious engines",
                brandColor="#ef4444" if mal > 0 else "#f59e0b",
            )
            g.add_edge(source_node_id, vtid, "VirusTotal verdict")

    abuse = sources.get("abuseipdb") or {}
    if abuse and not abuse.get("error"):
        conf = int(abuse.get("abuse_confidence_score") or 0)
        if conf >= 25 or abuse.get("is_tor"):
            abid = _node_id("abuse", f"{report.get('ioc')}:{conf}")
            g.add_node(
                abid,
                f"AbuseIPDB {conf}%{' (Tor)' if abuse.get('is_tor') else ''}",
                "threat_intel",
                severity="critical" if conf >= 75 else "high" if abuse.get("is_tor") else "medium",
                threat_score=conf,
                description=f"ISP: {abuse.get('isp') or 'N/A'} · Reports: {abuse.get('total_reports', 0)}",
                brandColor="#f97316",
            )
            g.add_edge(source_node_id, abid, "abuse telemetry")
        if abuse.get("isp"):
            isp_id = _node_id("org", abuse["isp"])
            country = abuse.get("country") or abuse.get("country_code") or ""
            desc = f"ISP ({country})" if country else "ISP"
            g.add_node(isp_id, abuse["isp"], "connection", description=desc, brandColor="#14b8a6")
            g.add_edge(source_node_id, isp_id, "ISP / network")

    sh = sources.get("shodan") or {}
    sh_has_data = bool(
        sh.get("found")
        or sh.get("org")
        or sh.get("hostnames")
        or sh.get("ports")
        or sh.get("vulns")
        or sh.get("subdomains")
    )
    if sh and not sh.get("error") and sh_has_data:
        ioc_norm = str(report.get("ioc") or "").strip().lower()
        if sh.get("org"):
            org_id = _node_id("org", sh["org"])
            g.add_node(org_id, sh["org"], "connection", description=f"Shodan Org ({sh.get('asn') or 'ASN'})", brandColor="#14b8a6")
            g.add_edge(source_node_id, org_id, "Shodan org")
        for host in (sh.get("hostnames") or [])[:6]:
            hid = _node_id("domain", host)
            g.add_node(hid, host, "threat_intel", ioc_type="domain", fullIoc=host, description="Shodan reverse hostname", brandColor="#8b5cf6")
            g.add_edge(source_node_id, hid, "hostname (Shodan)")
        for port in (sh.get("ports") or [])[:12]:
            pid = _node_id("port", f"{ioc_norm}:{port}")
            g.add_node(pid, f"TCP/{port}", "activity", description="Open port (Shodan API)", brandColor="#0ea5e9")
            g.add_edge(source_node_id, pid, "open port")
        for cve in (sh.get("vulns") or [])[:12]:
            cve_up = str(cve or "").strip().upper()
            if not cve_up:
                continue
            cid = _node_id("cve", cve_up)
            g.add_node(cid, cve_up, "threat_intel", ioc_type="cve", fullIoc=cve_up, severity="high", threat_score=75, brandColor="#ef4444")
            g.add_edge(source_node_id, cid, "vulnerable to")

    otx = sources.get("alienvault_otx") or {}
    if otx and not otx.get("error"):
        for pulse in (otx.get("pulses") or [])[:5]:
            pname = pulse.get("name") if isinstance(pulse, dict) else str(pulse)
            if pname:
                plid = _node_id("pulse", pname)
                g.add_node(plid, pname[:44], "threat_intel", severity="medium", description="AlienVault OTX Threat Pulse", brandColor="#f97316")
                g.add_edge(source_node_id, plid, "OTX threat pulse")

    # Always attach a CTI verdict badge if no deeper sub-artifacts were returned
    if not g.nodes:
        vid = _node_id("verdict", f"{report.get('ioc')}:{score}")
        g.add_node(
            vid,
            f"CTI: {sev.upper()} ({score}/100)",
            "threat_intel",
            severity=sev,
            threat_score=score,
            brandColor="#ef4444" if score >= 60 else ("#eab308" if score >= 20 else "#22c55e"),
        )
        g.add_edge(source_node_id, vid, "cti verdict")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"CTI Score {score}/100 ({sev.upper()}) (+{len(g.nodes)} nodes)",
    }


def run_pivot_transform(
    transform: str,
    value: str,
    source_node_id: str,
    api_keys: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one named graph pivot transform and return expandable Cytoscape elements."""
    tf = (transform or "").strip().lower()
    raw_val = (value or "").strip()
    keys = api_keys or {}

    if not raw_val:
        raise ValueError("Pivot value is required")
    if not source_node_id:
        raise ValueError("source_node_id is required")

    if tf == "username_hunt":
        clean_user = validate_username(raw_val)
        report = asyncio.run(hunt_username_async(clean_user))
        graph = build_username_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": clean_user, **graph, "raw": report}

    if tf == "email_intel":
        clean_email = validate_email(raw_val)
        report = asyncio.run(analyze_email_async(clean_email, github_token=keys.get("github", "")))
        graph = build_email_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": clean_email, **graph, "raw": report}

    if tf == "domain_recon":
        dom_val = _clean_domain_from_value(raw_val)
        clean_target, _ = normalize_target(dom_val)
        report = asyncio.run(recon_target_async(clean_target))
        graph = build_domain_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": clean_target, **graph, "raw": report}

    if tf == "cti_lookup":
        refanged = refang(raw_val).strip()
        if detect_ioc_type(refanged) == "unknown":
            raise ValueError(f"{raw_val!r} is not a recognized IP, domain, URL, hash, or CVE")
        report = lookup_ioc(refanged, keys)
        graph = build_cti_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": report["ioc"], **graph, "raw": report}

    if tf == "deep_enrich":
        # Key-powered multi-source pivot: chains recon + CTI feeds (VT, Shodan, AbuseIPDB, OTX, InternetDB, KEV/EPSS)
        refanged = refang(raw_val).strip()
        nodes_by_id: dict[str, dict[str, Any]] = {}
        edges_by_id: dict[str, dict[str, Any]] = {}
        parts: list[str] = []

        def _merge(sub: dict[str, Any]) -> None:
            for n in sub.get("nodes") or []:
                nodes_by_id.setdefault(n["id"], n)
            for e in sub.get("edges") or []:
                edges_by_id.setdefault(e["id"], e)

        if "@" in refanged and " " not in refanged:
            clean_email = validate_email(refanged)
            er = asyncio.run(analyze_email_async(clean_email, github_token=keys.get("github", "")))
            g_em = build_email_pivot_graph(source_node_id, er)
            _merge(g_em)
            parts.append(f"Email ({er.get('risk_level', 'CLEAN')})")
            dom = (er.get("domain_info") or {}).get("domain")
            if dom and (er.get("domain_info") or {}).get("domain_type") == "custom_or_corporate":
                dr = asyncio.run(recon_target_async(dom))
                dom_nid = _node_id("domain", dom)
                _merge(build_domain_pivot_graph(dom_nid if dom_nid in nodes_by_id else source_node_id, dr))
                parts.append(f"Domain {dom}")
        else:
            ioc_kind = detect_ioc_type(refanged)
            if ioc_kind in ("domain", "ip", "url"):
                dom_val = _clean_domain_from_value(refanged)
                clean_target, _ = normalize_target(dom_val)
                dr = asyncio.run(recon_target_async(clean_target))
                _merge(build_domain_pivot_graph(source_node_id, dr))
                parts.append(f"Recon ({len((dr.get('summary') or {}).get('open_ports') or [])} ports)")
                cr = lookup_ioc(clean_target, keys)
                _merge(build_cti_pivot_graph(source_node_id, cr))
                ts = cr.get("threat_score") or {}
                parts.append(f"CTI {ts.get('score', 0)}/100")
            elif ioc_kind in ("cve", "hash"):
                cr = lookup_ioc(refanged, keys)
                _merge(build_cti_pivot_graph(source_node_id, cr))
                ts = cr.get("threat_score") or {}
                parts.append(f"CTI {ts.get('score', 0)}/100")
            else:
                clean_user = validate_username(refanged)
                ur = asyncio.run(hunt_username_async(clean_user))
                _merge(build_username_pivot_graph(source_node_id, ur))
                parts.append(f"{ur.get('total_found', 0)} accounts")
                for em in ((ur.get("pivots") or {}).get("emails") or [])[:1]:
                    er = asyncio.run(analyze_email_async(em, github_token=keys.get("github", "")))
                    em_nid = _node_id("email", em)
                    _merge(build_email_pivot_graph(em_nid if em_nid in nodes_by_id else source_node_id, er))
                    parts.append(f"Email {em}")

        return {
            "transform": tf,
            "value": refanged,
            "nodes": list(nodes_by_id.values()),
            "edges": list(edges_by_id.values()),
            "summary": f"Deep enrich ({' + '.join(parts)}): +{len(nodes_by_id)} nodes",
        }

    raise ValueError(
        f"Unknown transform {transform!r} (valid: username_hunt, email_intel, domain_recon, cti_lookup, deep_enrich)"
    )
