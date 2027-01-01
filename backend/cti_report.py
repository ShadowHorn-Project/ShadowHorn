"""CTI Report Generator for ShadowHorn.

Produces structured report dicts for:
  1. Investigation-scoped reports (multiple IOCs grouped by case)
  2. Individual IOC deep-dive reports

Reads the normalized source schemas produced by threat_intel/aggregator.py
(VirusTotal, Shodan, Shodan InternetDB, AbuseIPDB, AlienVault OTX,
ThreatFox, URLhaus, MalwareBazaar, NVD, CISA KEV, FIRST EPSS).
"""

import datetime
from bson import ObjectId
from db import get_mongo_client
from threat_intel.aggregator import detect_ioc_type
from threat_intel.ioc_parser import refang

_SEVERITY_MAP = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "clean": 0,
    "info": 0,
    "unknown": -1,
}


def _severity_rank(label: str) -> int:
    return _SEVERITY_MAP.get((label or "unknown").lower().strip(), -1)


def _severity_color_name(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "clean"


def _resolve_severity(ts: dict) -> tuple[int, str]:
    """Return (score, severity) preserving 'unknown' when all feeds errored."""
    if not isinstance(ts, dict):
        return 0, "unknown"
    score = int(round(float(ts.get("score") or 0)))
    raw_sev = (ts.get("severity") or "").strip().lower()
    if raw_sev == "unknown" and score == 0:
        return 0, "unknown"
    if raw_sev in _SEVERITY_MAP:
        return score, raw_sev
    return score, _severity_color_name(score)


def _is_valid_source(val) -> bool:
    return isinstance(val, dict) and bool(val) and not val.get("error")


def _safe(val, fallback="N/A"):
    if val is None or val == "":
        return fallback
    return str(val)


# ---------------------------------------------------------------------------
# Normalized source summary extractors
# ---------------------------------------------------------------------------

def _extract_vt_summary(vt: dict) -> dict:
    # Support normalized virustotal.py flat keys AND legacy last_analysis_stats
    stats = vt.get("last_analysis_stats") if isinstance(vt.get("last_analysis_stats"), dict) else {}
    malicious = int(vt.get("malicious") if vt.get("malicious") is not None else stats.get("malicious", 0) or 0)
    suspicious = int(vt.get("suspicious") if vt.get("suspicious") is not None else stats.get("suspicious", 0) or 0)
    total = int(
        vt.get("total_engines")
        if vt.get("total_engines") is not None
        else sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
    )
    status = "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else "clean")
    return {
        "key": "virustotal",
        "source": "VirusTotal",
        "status": status,
        "detected": malicious,
        "suspicious": suspicious,
        "total_engines": total,
        "detection_ratio": vt.get("detection_ratio") or f"{malicious}/{total}",
        "reputation": vt.get("reputation", "N/A"),
        "tags": vt.get("tags") or [],
        "highlights": {
            "Detection Ratio": vt.get("detection_ratio") or f"{malicious}/{total}",
            "Suspicious": suspicious,
            "Reputation": vt.get("reputation"),
            "AS Owner": vt.get("as_owner") or None,
            "Country": vt.get("country") or None,
            "Tags": ", ".join((vt.get("tags") or [])[:6]) or None,
        },
    }


def _extract_shodan_summary(sh: dict) -> dict:
    ports = sh.get("ports") or []
    vulns = sh.get("vulns") or []
    country = sh.get("country") or sh.get("country_name") or "N/A"
    status = "vulnerable" if vulns else ("found" if sh.get("found") or ports else "clean")
    return {
        "key": "shodan",
        "source": "Shodan",
        "status": status,
        "org": sh.get("org") or "N/A",
        "os": sh.get("os") or "N/A",
        "ports": ports,
        "vulns": vulns,
        "country": country,
        "isp": sh.get("isp") or "N/A",
        "highlights": {
            "Organization": sh.get("org") or None,
            "ISP": sh.get("isp") or None,
            "Country": country if country != "N/A" else None,
            "Open Ports": ", ".join(str(p) for p in ports[:12]) or None,
            "Vulnerabilities": ", ".join(str(v) for v in vulns[:8]) or None,
        },
    }


def _extract_internetdb_summary(idb: dict) -> dict:
    ports = idb.get("ports") or []
    vulns = idb.get("vulns") or idb.get("cves") or []
    cpes = idb.get("cpes") or []
    tags = idb.get("tags") or []
    status = "vulnerable" if vulns else ("found" if idb.get("found") or ports else "clean")
    return {
        "key": "internetdb",
        "source": "Shodan InternetDB",
        "status": status,
        "ports": ports,
        "vulns": vulns,
        "cpes": cpes,
        "tags": tags,
        "highlights": {
            "Open Ports": ", ".join(str(p) for p in ports[:15]) or None,
            "CVEs": f"{len(vulns)} ({', '.join(str(v) for v in vulns[:6])})" if vulns else None,
            "CPEs": ", ".join(str(c) for c in cpes[:4]) or None,
            "Tags": ", ".join(str(t) for t in tags[:6]) or None,
        },
    }


def _extract_abuseipdb_summary(ab: dict) -> dict:
    data = ab.get("data") if isinstance(ab.get("data"), dict) else ab
    conf = int(
        data.get("abuse_confidence_score")
        if data.get("abuse_confidence_score") is not None
        else data.get("abuseConfidenceScore", 0) or 0
    )
    reports = int(
        data.get("total_reports")
        if data.get("total_reports") is not None
        else data.get("totalReports", 0) or 0
    )
    country = data.get("country") or data.get("countryCode") or "N/A"
    is_tor = bool(data.get("is_tor") if data.get("is_tor") is not None else data.get("isTor", False))
    status = "abusive" if conf >= 50 else ("suspicious" if conf > 0 or is_tor else "clean")
    return {
        "key": "abuseipdb",
        "source": "AbuseIPDB",
        "status": status,
        "abuse_confidence": conf,
        "total_reports": reports,
        "country": country,
        "isp": data.get("isp") or "N/A",
        "domain": data.get("domain") or "N/A",
        "is_tor": is_tor,
        "highlights": {
            "Abuse Confidence": f"{conf}%",
            "Total Reports": reports,
            "ISP": data.get("isp") or None,
            "Country": country if country != "N/A" else None,
            "Tor Exit Node": "Yes" if is_tor else None,
        },
    }


def _extract_otx_summary(otx: dict) -> dict:
    # Normalized alienvault_otx.py stores top-level pulse_count & pulses
    if "pulses" in otx and isinstance(otx["pulses"], list):
        pulses = otx["pulses"]
        pulse_count = int(otx.get("pulse_count") if otx.get("pulse_count") is not None else len(pulses))
    else:
        pulses = (otx.get("pulse_info") or {}).get("pulses") or []
        pulse_count = int((otx.get("pulse_info") or {}).get("count") or len(pulses))
    pulse_names = [p.get("name", "") for p in pulses[:5] if isinstance(p, dict) and p.get("name")]
    tags = sorted({t for p in pulses if isinstance(p, dict) for t in (p.get("tags") or []) if t})[:10]
    status = "flagged" if pulse_count > 0 else "clean"
    return {
        "key": "alienvault_otx",
        "source": "AlienVault OTX",
        "status": status,
        "pulse_count": pulse_count,
        "pulse_names": pulse_names,
        "tags": tags,
        "highlights": {
            "Pulses": pulse_count,
            "Top Pulses": "; ".join(pulse_names[:3]) or None,
            "Tags": ", ".join(tags[:6]) or None,
        },
    }


def _extract_abusech_summary(sources: dict) -> dict | None:
    """Aggregate normalized threatfox, urlhaus, malwarebazaar (and legacy abuse_ch)."""
    legacy = sources.get("abuse_ch") if isinstance(sources.get("abuse_ch"), dict) else {}
    tf = sources.get("threatfox") if _is_valid_source(sources.get("threatfox")) else legacy.get("threatfox")
    uh = sources.get("urlhaus") if _is_valid_source(sources.get("urlhaus")) else legacy.get("urlhaus")
    mb = sources.get("malwarebazaar") if _is_valid_source(sources.get("malwarebazaar")) else legacy.get("malware_bazaar")

    if not any(isinstance(x, dict) and not x.get("error") for x in (tf, uh, mb)):
        return None

    threats = []
    if isinstance(tf, dict) and tf.get("found"):
        threats.extend(tf.get("results") or tf.get("data") or [])
    elif isinstance(tf, list):
        threats.extend(tf)

    urlhaus_count = 0
    if isinstance(uh, dict) and uh.get("found"):
        urlhaus_count = int(uh.get("url_count") or len(uh.get("urls") or []) or 1)

    bazaar_samples = []
    if isinstance(mb, dict) and mb.get("found"):
        bazaar_samples = mb.get("samples") or ([mb] if mb.get("sha256_hash") else [])

    families = sorted({
        str(t.get("malware") or t.get("signature") or "").strip()
        for t in (threats + bazaar_samples)
        if isinstance(t, dict) and (t.get("malware") or t.get("signature"))
    })[:6]

    has_hits = bool(threats or urlhaus_count or bazaar_samples)
    return {
        "key": "threatfox",
        "source": "abuse.ch",
        "status": "malicious" if has_hits else "clean",
        "threatfox_hits": len(threats),
        "urlhaus_urls": urlhaus_count,
        "bazaar_samples": len(bazaar_samples),
        "malware_families": families,
        "highlights": {
            "ThreatFox Hits": len(threats) or None,
            "URLhaus Malicious URLs": urlhaus_count or None,
            "MalwareBazaar Samples": len(bazaar_samples) or None,
            "Malware Families": ", ".join(families) or None,
        },
    }


def _extract_nvd_summary(nvd: dict) -> dict:
    # Normalized nvd_cve.py stores a flat CVE dict (cve_id, description, score, severity)
    if nvd.get("cve_id") or nvd.get("found"):
        cve_id = nvd.get("cve_id", "N/A")
        score = nvd.get("score") or 0
        sev = (nvd.get("severity") or "").upper()
        desc = (nvd.get("description") or "")[:240]
        status = "vulnerable" if score >= 7.0 else ("flagged" if score > 0 else "found")
        return {
            "key": "nvd",
            "source": "NVD/CVE",
            "status": status,
            "cve_count": 1,
            "cve_id": cve_id,
            "cvss_score": score,
            "cvss_severity": sev,
            "cves": [{"id": cve_id, "score": score, "severity": sev, "description": desc}],
            "highlights": {
                "CVE": cve_id,
                "CVSS": f"{score} ({sev})" if score else None,
                "Published": str(nvd.get("published") or "")[:10] or None,
                "Status": nvd.get("status") or None,
            },
        }

    vulns = nvd.get("vulnerabilities") or []
    return {
        "key": "nvd",
        "source": "NVD/CVE",
        "status": "vulnerable" if vulns else "clean",
        "cve_count": len(vulns),
        "cves": [
            {
                "id": v.get("cve", {}).get("id", "N/A"),
                "description": (
                    v.get("cve", {}).get("descriptions", [{}])[0].get("value", "")[:200]
                    if v.get("cve", {}).get("descriptions")
                    else "N/A"
                ),
            }
            for v in vulns[:5]
            if isinstance(v, dict)
        ],
        "highlights": {"Related CVEs": len(vulns) or None},
    }


def _extract_kev_summary(kev: dict) -> dict:
    in_kev = bool(kev.get("in_kev"))
    return {
        "key": "cisa_kev",
        "source": "CISA KEV",
        "status": "malicious" if in_kev else "clean",
        "in_kev": in_kev,
        "vendor": kev.get("vendor") or "N/A",
        "product": kev.get("product") or "N/A",
        "date_added": kev.get("date_added") or "N/A",
        "ransomware": kev.get("known_ransomware_campaign_use") or "Unknown",
        "highlights": {
            "Actively Exploited (KEV)": "YES" if in_kev else "No",
            "Vendor / Product": f"{kev.get('vendor', '')} {kev.get('product', '')}".strip() or None,
            "Date Added": kev.get("date_added") or None,
            "Ransomware Use": kev.get("known_ransomware_campaign_use") or None,
        },
    }


def _extract_epss_summary(epss: dict) -> dict:
    prob = float(epss.get("probability_percent") or 0.0)
    pct = float(epss.get("percentile") or 0.0)
    status = "flagged" if prob >= 50.0 else ("suspicious" if prob >= 10.0 else "clean")
    return {
        "key": "epss",
        "source": "FIRST EPSS",
        "status": status,
        "probability_percent": prob,
        "percentile": pct,
        "highlights": {
            "30-Day Exploit Probability": f"{prob:.2f}%",
            "Percentile": f"{pct:.1f}%",
            "Date": epss.get("date") or None,
        },
    }


def _build_source_findings(sources: dict) -> list:
    if not isinstance(sources, dict):
        return []
    findings = []
    if _is_valid_source(sources.get("virustotal")):
        findings.append(_extract_vt_summary(sources["virustotal"]))
    if _is_valid_source(sources.get("shodan")):
        findings.append(_extract_shodan_summary(sources["shodan"]))
    if _is_valid_source(sources.get("internetdb")):
        findings.append(_extract_internetdb_summary(sources["internetdb"]))
    if _is_valid_source(sources.get("abuseipdb")):
        findings.append(_extract_abuseipdb_summary(sources["abuseipdb"]))
    if _is_valid_source(sources.get("alienvault_otx")):
        findings.append(_extract_otx_summary(sources["alienvault_otx"]))
    ab_summary = _extract_abusech_summary(sources)
    if ab_summary:
        findings.append(ab_summary)
    if _is_valid_source(sources.get("nvd")):
        findings.append(_extract_nvd_summary(sources["nvd"]))
    if _is_valid_source(sources.get("cisa_kev")):
        findings.append(_extract_kev_summary(sources["cisa_kev"]))
    if _is_valid_source(sources.get("epss")):
        findings.append(_extract_epss_summary(sources["epss"]))
    return findings


def _summarize_key_findings(source_findings: list) -> list[str]:
    key_findings = []
    for f in source_findings:
        src = f.get("source", "")
        if src == "VirusTotal" and f.get("detected", 0) > 0:
            key_findings.append(f"VirusTotal: {f['detected']}/{f['total_engines']} engines flagged as malicious")
        elif src == "AbuseIPDB" and f.get("abuse_confidence", 0) > 0:
            key_findings.append(f"AbuseIPDB: {f['abuse_confidence']}% abuse confidence ({f['total_reports']} reports)")
        elif src == "AlienVault OTX" and f.get("pulse_count", 0) > 0:
            key_findings.append(f"AlienVault OTX: Referenced in {f['pulse_count']} threat intelligence pulse(s)")
        elif src in ("Shodan", "Shodan InternetDB"):
            ports = f.get("ports") or []
            vulns = f.get("vulns") or []
            if ports:
                key_findings.append(f"{src}: {len(ports)} open port(s) detected ({', '.join(str(p) for p in ports[:8])})")
            if vulns:
                key_findings.append(f"{src}: {len(vulns)} known vulnerability/ies ({', '.join(str(v) for v in vulns[:5])})")
        elif src == "abuse.ch":
            if f.get("threatfox_hits", 0):
                key_findings.append(f"ThreatFox: {f['threatfox_hits']} threat(s) linked")
            if f.get("urlhaus_urls", 0):
                key_findings.append(f"URLhaus: {f['urlhaus_urls']} malicious URL(s)")
            if f.get("bazaar_samples", 0):
                key_findings.append(f"MalwareBazaar: {f['bazaar_samples']} confirmed malware sample(s)")
        elif src == "NVD/CVE" and f.get("cve_count", 0):
            if f.get("cvss_score"):
                key_findings.append(f"NVD: {f.get('cve_id', 'CVE')} rated CVSS {f['cvss_score']} ({f.get('cvss_severity', 'N/A')})")
            else:
                key_findings.append(f"NVD: {f['cve_count']} related CVE(s)")
        elif src == "CISA KEV" and f.get("in_kev"):
            key_findings.append(f"CISA KEV: Confirmed actively exploited vulnerability ({f.get('vendor', '')} {f.get('product', '')})".strip())
        elif src == "FIRST EPSS" and f.get("probability_percent", 0) >= 10:
            key_findings.append(f"FIRST EPSS: {f['probability_percent']:.1f}% 30-day exploitation probability (percentile {f.get('percentile', 0):.1f}%)")
    return key_findings


def _auto_recommendations(ioc_type: str, severity: str, sources: dict) -> list:
    recs = []
    sev = severity.lower()

    if sev in ("critical", "high"):
        recs.append(f"URGENT: Immediately block this {ioc_type} at perimeter firewalls and EDR solutions.")
        recs.append("Conduct a forensic investigation to determine the scope of exposure.")
        recs.append("Check internal logs for any communication with this indicator in the past 90 days.")
    elif sev == "medium":
        recs.append(f"Monitor traffic involving this {ioc_type} closely for the next 72 hours.")
        recs.append("Add to watchlists in your SIEM platform for automated alerting.")
    elif sev == "unknown":
        recs.append("No intelligence feeds returned active data — configure API keys in Settings or retry lookup.")
    else:
        recs.append("No immediate action required. Continue standard monitoring.")

    vt = sources.get("virustotal") if _is_valid_source(sources.get("virustotal")) else {}
    vt_mal = int(
        vt.get("malicious")
        if vt.get("malicious") is not None
        else (vt.get("last_analysis_stats") or {}).get("malicious", 0) or 0
    )
    if vt_mal > 5:
        recs.append(f"VirusTotal flagged by {vt_mal} engines — add indicator to perimeter and EDR blocklists.")

    ab = sources.get("abuseipdb") if _is_valid_source(sources.get("abuseipdb")) else {}
    ab_data = ab.get("data") if isinstance(ab.get("data"), dict) else ab
    ab_conf = int(
        ab_data.get("abuse_confidence_score")
        if ab_data.get("abuse_confidence_score") is not None
        else ab_data.get("abuseConfidenceScore", 0) or 0
    )
    ab_tor = bool(ab_data.get("is_tor") if ab_data.get("is_tor") is not None else ab_data.get("isTor", False))
    if ab_conf >= 75:
        recs.append("High abuse confidence on AbuseIPDB — strong indicator of malicious activity.")
    if ab_tor:
        recs.append("IP is a known Tor exit node — evaluate risk based on your threat model.")

    sh = sources.get("shodan") if _is_valid_source(sources.get("shodan")) else {}
    idb = sources.get("internetdb") if _is_valid_source(sources.get("internetdb")) else {}
    vulns = sh.get("vulns") or idb.get("vulns") or []
    if vulns:
        recs.append(f"Exposed host has {len(vulns)} known CVE(s) — verify patch status and restrict exposed services.")

    kev = sources.get("cisa_kev") if _is_valid_source(sources.get("cisa_kev")) else {}
    if kev.get("in_kev"):
        recs.append("CRITICAL: CVE is listed in the CISA Known Exploited Vulnerabilities catalog — prioritize emergency patching.")

    return recs


def _auto_recommendations_investigation(severity_dist: dict, type_dist: dict, top_threats: list) -> list:
    recs = []
    critical = severity_dist.get("critical", 0)
    high = severity_dist.get("high", 0)

    if critical > 0:
        recs.append(f"CRITICAL: {critical} indicator(s) rated critical — initiate incident response procedures immediately.")
    if high > 0:
        recs.append(f"{high} high-severity indicator(s) detected — prioritize blocking and forensic review.")
    if critical + high == 0:
        recs.append("No critical or high-severity indicators found. Maintain standard monitoring posture.")

    if type_dist.get("ip", 0) > 3:
        recs.append("Multiple suspicious IPs identified — consider network segmentation review.")
    if type_dist.get("hash", 0) > 0:
        recs.append("Malicious file hashes detected — run endpoint scans with updated signatures.")
    if type_dist.get("domain", 0) > 0 or type_dist.get("url", 0) > 0:
        recs.append("Suspicious domains/URLs found — update DNS blocklists and web proxy rules.")

    if top_threats:
        names = [t.get("ioc", "?") for t in top_threats[:3]]
        recs.append(f"Top threats to prioritize: {', '.join(names)}")

    recs.append("Generate a follow-up report in 7 days to track remediation progress.")
    return recs


# ---------------------------------------------------------------------------
# Main report generators
# ---------------------------------------------------------------------------

def generate_investigation_report(investigation_id: str, mongo_uri: str) -> dict:
    if not investigation_id or not ObjectId.is_valid(investigation_id):
        return {"error": "Invalid investigation ID"}

    client = get_mongo_client(mongo_uri)
    db = client["data_db"]
    inv_col = db["investigations"]
    ti_col = db["threat_intel"]

    inv = inv_col.find_one({"_id": ObjectId(investigation_id)})
    if not inv:
        return {"error": "Investigation not found"}

    iocs = list(ti_col.find({"investigation_id": investigation_id}))
    total_iocs = len(iocs)

    severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0, "unknown": 0}
    type_dist = {}
    scores = []
    top_threats = []
    detailed_findings = []
    sources_seen = set()

    for doc in iocs:
        score, sev = _resolve_severity(doc.get("threat_score", {}))
        severity_dist[sev] = severity_dist.get(sev, 0) + 1
        scores.append(score)

        ioc_type = (doc.get("ioc_type") or "unknown").lower()
        type_dist[ioc_type] = type_dist.get(ioc_type, 0) + 1

        sources = doc.get("sources") if isinstance(doc.get("sources"), dict) else {}
        for src_name, src_val in sources.items():
            if _is_valid_source(src_val):
                sources_seen.add(src_name)

        top_threats.append({
            "ioc": doc.get("ioc", "?"),
            "ioc_type": ioc_type,
            "score": score,
            "severity": sev,
        })

        findings = _build_source_findings(sources)
        item_key_findings = _summarize_key_findings(findings)
        detailed_findings.append({
            "ioc": doc.get("ioc", "?"),
            "ioc_type": ioc_type,
            "score": score,
            "severity": sev,
            "key_findings": item_key_findings,
            "source_findings": findings,
        })

    top_threats.sort(key=lambda x: x["score"], reverse=True)
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0
    max_score = max(scores) if scores else 0
    overall_risk = _severity_color_name(max_score) if any(s != "unknown" for s in [t["severity"] for t in top_threats]) else "unknown"

    recs = _auto_recommendations_investigation(severity_dist, type_dist, top_threats)

    executive_summary = (
        f"Investigation \"{inv.get('name', 'Untitled')}\" contains {total_iocs} indicator(s) "
        f"of compromise. The average threat score is {avg_score}/100 with a maximum of "
        f"{max_score}/100. "
    )
    if severity_dist.get("critical", 0):
        executive_summary += f"{severity_dist['critical']} critical indicator(s) require immediate attention. "
    if severity_dist.get("high", 0):
        executive_summary += f"{severity_dist['high']} high-severity indicator(s) detected. "
    executive_summary += f"Data was gathered from {len(sources_seen)} active intelligence source(s)."

    return {
        "type": "investigation",
        "report_type": "investigation",
        "meta": {
            "investigation_id": investigation_id,
            "investigation_name": inv.get("name", "Untitled"),
            "description": inv.get("description", ""),
            "tags": inv.get("tags", []),
            "status": inv.get("status", "active"),
            "total_iocs": total_iocs,
            "average_score": avg_score,
            "max_score": max_score,
            "risk_level": overall_risk,
            "generated_at": datetime.datetime.utcnow().isoformat(),
        },
        "executive_summary": executive_summary,
        "severity_distribution": severity_dist,
        "stats": {
            "total_iocs": total_iocs,
            "avg_score": avg_score,
            "max_score": max_score,
            "severity_distribution": severity_dist,
            "type_distribution": type_dist,
            "sources_used": sorted(sources_seen),
        },
        "top_threats": top_threats[:10],
        "detailed_findings": detailed_findings,
        "recommendations": recs,
    }


def generate_ioc_report(ioc_value: str, mongo_uri: str) -> dict:
    clean_ioc = refang(ioc_value or "").strip()
    if detect_ioc_type(clean_ioc) == "cve":
        clean_ioc = clean_ioc.upper()

    client = get_mongo_client(mongo_uri)
    db = client["data_db"]
    ti_col = db["threat_intel"]

    doc = ti_col.find_one({"ioc": clean_ioc})
    if not doc and clean_ioc != ioc_value:
        doc = ti_col.find_one({"ioc": ioc_value})
    if not doc:
        return {"error": f"No threat intelligence data found for IOC: {clean_ioc or ioc_value}"}

    ioc_label = doc.get("ioc") or clean_ioc
    ts = doc.get("threat_score", {})
    score, severity = _resolve_severity(ts)
    ioc_type = (doc.get("ioc_type") or "unknown").lower()

    sources = doc.get("sources") if isinstance(doc.get("sources"), dict) else {}
    source_findings = _build_source_findings(sources)

    score_breakdown = {}
    if isinstance(ts, dict):
        for k, v in ts.items():
            if k != "score":
                score_breakdown[k] = v

    recs = _auto_recommendations(ioc_type, severity, sources)
    key_findings = _summarize_key_findings(source_findings)
    if not key_findings:
        key_findings.append("No significant findings across queried intelligence sources.")

    executive_summary = (
        f"IOC \"{ioc_label}\" (type: {ioc_type}) has an overall threat score of {score}/100, "
        f"classified as {severity.upper()} severity. "
    )
    if severity in ("critical", "high"):
        executive_summary += "This indicator poses a significant risk and warrants immediate investigation. "
    elif severity == "medium":
        executive_summary += "This indicator shows moderate risk and should be monitored. "
    elif severity == "unknown":
        executive_summary += "No active intelligence feeds returned data for this indicator. "
    else:
        executive_summary += "This indicator shows low risk based on available intelligence. "
    executive_summary += f"Analysis drew from {len(source_findings)} active intelligence source(s)."

    return {
        "type": "ioc",
        "report_type": "ioc_deep_dive",
        "meta": {
            "ioc": ioc_label,
            "ioc_type": ioc_type,
            "score": score,
            "severity": severity,
            "risk_level": severity,
            "generated_at": datetime.datetime.utcnow().isoformat(),
        },
        "executive_summary": executive_summary,
        "threat_score": score,
        "severity": severity,
        "score_breakdown": score_breakdown,
        "key_findings": key_findings,
        "source_findings": source_findings,
        "recommendations": recs,
    }
