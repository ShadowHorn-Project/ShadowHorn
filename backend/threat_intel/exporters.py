"""
Industry-Standard Threat Intelligence Exporters:
  - STIX 2.1 JSON Bundle (compatible with OpenCTI, MISP, Splunk, Microsoft Sentinel)
  - RFC-4180 CSV with spreadsheet formula-injection neutralization
"""

from __future__ import annotations

import csv
import io
import re
import uuid
from datetime import datetime, timezone
from typing import Any

SHADOWHORN_NAMESPACE = uuid.UUID("a3f5d1e2-6b7c-4f8a-9c2d-0e1f2a3b4c5d")
SHADOWHORN_IDENTITY_ID = "identity--5a8b0c7d-3e2f-4a1b-9c8d-7e6f5a4b3c2d"
_HEX_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _escape_stix_value(val: str) -> str:
    clean = _CONTROL_CHARS_RE.sub("", str(val or ""))
    return clean.replace("\\", "\\\\").replace("'", "\\'")


def _build_stix_pattern(ioc: str, ioc_type: str) -> str | None:
    escaped = _escape_stix_value(ioc)
    if not escaped:
        return None
    if ioc_type == "ip":
        if ":" in escaped:
            return f"[ipv6-addr:value = '{escaped.lower()}']"
        return f"[ipv4-addr:value = '{escaped}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{escaped.lower()}']"
    if ioc_type == "url":
        return f"[url:value = '{escaped}']"
    if ioc_type == "hash":
        h = _CONTROL_CHARS_RE.sub("", str(ioc or "")).strip().lower()
        if not _HEX_HASH_RE.match(h):
            return None
        if len(h) == 64:
            return f"[file:hashes.'SHA-256' = '{h}']"
        if len(h) == 40:
            return f"[file:hashes.'SHA-1' = '{h}']"
        if len(h) == 32:
            return f"[file:hashes.MD5 = '{h}']"
    return None


def _stable_stix_id(sdo_type: str, key: str) -> str:
    return f"{sdo_type}--{uuid.uuid5(SHADOWHORN_NAMESPACE, f'{sdo_type}:{key}')}"


def export_stix_bundle(
    iocs: list[dict[str, Any]], investigation: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Build a STIX 2.1 compliant JSON bundle from ShadowHorn IOC lookup documents."""
    now = _iso_now()
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": SHADOWHORN_IDENTITY_ID,
            "created": now,
            "modified": now,
            "name": "ShadowHorn Threat Intelligence Platform",
            "identity_class": "system",
        }
    ]

    object_refs: list[str] = []
    seen_sdo_ids: set[str] = {SHADOWHORN_IDENTITY_ID}

    for doc in iocs:
        if not isinstance(doc, dict):
            continue
        ioc_val = _CONTROL_CHARS_RE.sub("", str(doc.get("ioc") or "")).strip()
        ioc_type = (doc.get("ioc_type") or "unknown").strip().lower()
        if not ioc_val:
            continue

        ts = doc.get("threat_score") or {}
        score = max(0, min(100, int(ts.get("score") or 0)))
        severity = str(ts.get("severity") or "unknown").lower()
        sources = doc.get("sources") or {}

        labels = [f"severity:{severity}", f"ioc-type:{ioc_type}"]
        if (sources.get("cisa_kev") or {}).get("in_kev"):
            labels.append("cisa-kev")
        if (sources.get("threatfox") or {}).get("found"):
            labels.append("threatfox")
        if (sources.get("urlhaus") or {}).get("found"):
            labels.append("urlhaus")
        if (sources.get("malwarebazaar") or {}).get("found"):
            labels.append("malwarebazaar")

        if ioc_type == "cve":
            cve_id = ioc_val.upper()
            sdo_id = _stable_stix_id("vulnerability", cve_id)
            if sdo_id in seen_sdo_ids:
                continue
            seen_sdo_ids.add(sdo_id)

            nvd = sources.get("nvd") or {}
            epss = sources.get("epss") or {}
            kev = sources.get("cisa_kev") or {}
            desc_parts = []
            if nvd.get("description"):
                desc_parts.append(str(nvd["description"]))
            if epss.get("found"):
                desc_parts.append(
                    f"EPSS: {epss.get('probability_percent')}% (percentile {epss.get('percentile')}%)"
                )
            if kev.get("in_kev"):
                desc_parts.append(
                    f"CISA KEV Actively Exploited (added {kev.get('date_added')}, ransomware: {kev.get('known_ransomware_campaign_use')})"
                )

            vuln_obj = {
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": sdo_id,
                "created_by_ref": SHADOWHORN_IDENTITY_ID,
                "created": now,
                "modified": now,
                "name": cve_id,
                "description": " | ".join(desc_parts) or f"Vulnerability {cve_id}",
                "labels": labels,
                "confidence": score,
                "external_references": [
                    {
                        "source_name": "cve",
                        "external_id": cve_id,
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    }
                ],
            }
            objects.append(vuln_obj)
            object_refs.append(sdo_id)
            continue

        pattern = _build_stix_pattern(ioc_val, ioc_type)
        if not pattern:
            continue

        norm_key = ioc_val.lower() if ioc_type in ("domain", "hash", "ip") else ioc_val
        sdo_id = _stable_stix_id("indicator", f"{ioc_type}:{norm_key}")
        if sdo_id in seen_sdo_ids:
            continue
        seen_sdo_ids.add(sdo_id)

        ind_obj = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": sdo_id,
            "created_by_ref": SHADOWHORN_IDENTITY_ID,
            "created": now,
            "modified": now,
            "name": f"{ioc_type.upper()}: {ioc_val}",
            "description": f"ShadowHorn CTI threat score {score}/100 ({severity.upper()}).",
            "indicator_types": ["malicious-activity"] if score >= 60 else ["anomalous-activity" if score >= 20 else "benign"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "confidence": score,
            "labels": labels,
        }
        objects.append(ind_obj)
        object_refs.append(sdo_id)

    if investigation and object_refs:
        inv_name = investigation.get("name") or "ShadowHorn Investigation"
        inv_id = str(investigation.get("id") or inv_name)
        report_obj: dict[str, Any] = {
            "type": "report",
            "spec_version": "2.1",
            "id": _stable_stix_id("report", inv_id),
            "created_by_ref": SHADOWHORN_IDENTITY_ID,
            "created": now,
            "modified": now,
            "name": inv_name,
            "description": investigation.get("description") or f"ShadowHorn CTI investigation containing {len(object_refs)} indicator(s).",
            "report_types": ["threat-report"],
            "published": now,
            "object_refs": object_refs,
        }
        clean_tags = [str(t).strip() for t in (investigation.get("tags") or []) if str(t).strip()]
        if clean_tags:
            report_obj["labels"] = clean_tags
        objects.append(report_obj)

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "|", "\t", "\r", "\n")


def _safe_csv_cell(val: Any) -> str:
    """Neutralize spreadsheet formula injection including leading whitespace, LF, and pipe."""
    s = "" if val is None else str(val)
    # Collapse embedded newlines to prevent multi-line row spoofing
    if "\r" in s or "\n" in s:
        s = re.sub(r"[\r\n]+", " ", s)
    stripped = s.lstrip(" \t")
    if (s and s[0] in _CSV_FORMULA_TRIGGERS) or (stripped and stripped[0] in _CSV_FORMULA_TRIGGERS):
        return "'" + s
    return s


def export_csv(iocs: list[dict[str, Any]]) -> str:
    """Export IOC lookup results as RFC-4180 CSV with formula-injection protection on all columns."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "ioc",
        "ioc_type",
        "threat_score",
        "severity",
        "cisa_kev",
        "epss_percent",
        "open_ports",
        "vt_malicious",
        "abuseipdb_confidence",
        "otx_pulses",
        "abusech_hit",
        "looked_up_at",
    ])

    for doc in iocs:
        if not isinstance(doc, dict):
            continue
        ts = doc.get("threat_score") or {}
        sources = doc.get("sources") or {}
        vt = sources.get("virustotal") or {}
        ab = sources.get("abuseipdb") or {}
        otx = sources.get("alienvault_otx") or {}
        kev = sources.get("cisa_kev") or {}
        epss = sources.get("epss") or {}
        idb = sources.get("internetdb") or {}
        sh = sources.get("shodan") or {}
        ports = idb.get("ports") or sh.get("ports") or []
        abusech_hit = any(
            isinstance(sources.get(k), dict) and not sources[k].get("error") and sources[k].get("found")
            for k in ("threatfox", "urlhaus", "malwarebazaar")
        )
        writer.writerow([
            _safe_csv_cell(doc.get("ioc", "")),
            _safe_csv_cell(doc.get("ioc_type", "")),
            _safe_csv_cell(ts.get("score", 0)),
            _safe_csv_cell(ts.get("severity", "unknown")),
            "yes" if kev.get("in_kev") else "no",
            _safe_csv_cell(epss.get("probability_percent", "")),
            _safe_csv_cell(";".join(str(p) for p in ports)),
            _safe_csv_cell(vt.get("malicious", "")),
            _safe_csv_cell(ab.get("abuse_confidence_score", "")),
            _safe_csv_cell(otx.get("pulse_count", "")),
            "yes" if abusech_hit else "no",
            _safe_csv_cell(doc.get("looked_up_at", "")),
        ])

    return buf.getvalue()
