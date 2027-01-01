"""
abuse.ch collectors: ThreatFox, URLhaus, and MalwareBazaar.
abuse.ch now requires a free Auth-Key header (https://auth.abuse.ch/).
"""

import os
import requests

TIMEOUT = 30


def _resolve_key(api_key: str = "") -> str:
    return (api_key or os.environ.get("ABUSECH_AUTH_KEY") or "").strip()


def _missing_key_response() -> dict:
    return {
        "error": "abuse.ch Auth-Key not configured (get a free key at https://auth.abuse.ch/ and add it in Settings -> API Keys)",
        "requires_api_key": True,
    }


def _headers(api_key: str) -> dict:
    return {
        "Auth-Key": api_key,
        "Accept": "application/json",
        "User-Agent": "ShadowHorn-CTI/1.2 (+https://github.com/ShadowHorn-Project/ShadowHorn)",
    }


# ---------------------------------------------------------------------------
# ThreatFox — IOC sharing platform (IPs, domains, URLs, hashes)
# ---------------------------------------------------------------------------
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"


def threatfox_search_ioc(ioc: str, api_key: str = "") -> dict:
    """Search ThreatFox for a specific IOC (IP, domain, hash, URL)."""
    key = _resolve_key(api_key)
    if not key:
        return _missing_key_response()

    try:
        resp = requests.post(
            THREATFOX_API,
            headers=_headers(key),
            json={"query": "search_ioc", "search_term": ioc},
            timeout=TIMEOUT,
        )
        if resp.status_code == 401:
            return {"error": "abuse.ch Auth-Key rejected (HTTP 401). Update key in Settings -> API Keys.", "requires_api_key": True}
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {"error": "Unexpected ThreatFox response format"}

        qstatus = data.get("query_status")
        if qstatus == "no_result":
            return {"ioc": ioc, "found": False, "results": []}
        if qstatus != "ok":
            return {"error": f"ThreatFox query_status: {qstatus or 'unknown'}"}

        raw_items = data.get("data")
        if not isinstance(raw_items, list):
            return {"ioc": ioc, "found": False, "results": []}

        results = []
        for item in raw_items[:20]:
            if not isinstance(item, dict):
                continue
            results.append({
                "ioc": item.get("ioc", ""),
                "ioc_type": item.get("ioc_type", ""),
                "threat_type": item.get("threat_type", ""),
                "malware": item.get("malware", ""),
                "malware_alias": item.get("malware_alias", ""),
                "confidence_level": item.get("confidence_level", 0),
                "first_seen": item.get("first_seen_utc", ""),
                "last_seen": item.get("last_seen_utc", ""),
                "reporter": item.get("reporter", ""),
                "tags": item.get("tags") or [],
                "reference": item.get("reference", ""),
            })

        return {"ioc": ioc, "found": len(results) > 0, "count": len(results), "results": results}
    except (requests.RequestException, ValueError) as e:
        return {"error": str(e)}


def threatfox_recent(days: int = 1, limit: int = 30, api_key: str = "") -> dict:
    """Fetch recent IOCs from ThreatFox (for threat feeds)."""
    key = _resolve_key(api_key)
    if not key:
        return _missing_key_response()

    try:
        resp = requests.post(
            THREATFOX_API,
            headers=_headers(key),
            json={"query": "get_iocs", "days": days},
            timeout=TIMEOUT,
        )
        if resp.status_code == 401:
            return {"error": "abuse.ch Auth-Key rejected (HTTP 401).", "requires_api_key": True}
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {"error": "Unexpected ThreatFox response format"}
        if data.get("query_status") != "ok":
            return {"error": f"ThreatFox query_status: {data.get('query_status') or 'unknown'}"}

        raw_items = data.get("data")
        items = raw_items[:limit] if isinstance(raw_items, list) else []
        results = []
        for item in items:
            if not isinstance(item, dict):
                continue
            results.append({
                "ioc": item.get("ioc", ""),
                "ioc_type": item.get("ioc_type", ""),
                "threat_type": item.get("threat_type", ""),
                "malware": item.get("malware", ""),
                "confidence_level": item.get("confidence_level", 0),
                "first_seen": item.get("first_seen_utc", ""),
                "tags": item.get("tags") or [],
            })

        return {"days": days, "count": len(results), "results": results}
    except (requests.RequestException, ValueError) as e:
        return {"error": str(e)}


# ---------------------------------------------------------------------------
# URLhaus — Malicious URL tracking
# ---------------------------------------------------------------------------
URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"


def urlhaus_lookup_url(url: str, api_key: str = "") -> dict:
    """Look up a specific URL in URLhaus."""
    key = _resolve_key(api_key)
    if not key:
        return _missing_key_response()

    try:
        resp = requests.post(
            f"{URLHAUS_API}/url/",
            headers=_headers(key),
            data={"url": url},
            timeout=TIMEOUT,
        )
        if resp.status_code == 401:
            return {"error": "abuse.ch Auth-Key rejected (HTTP 401).", "requires_api_key": True}
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {"error": "Unexpected URLhaus response format"}

        qstatus = data.get("query_status")
        if qstatus == "no_results":
            return {"url": url, "found": False}
        if qstatus != "ok":
            return {"error": f"URLhaus query_status: {qstatus or 'unknown'}"}

        return {
            "url": url,
            "found": True,
            "url_status": data.get("url_status", ""),
            "threat": data.get("threat", ""),
            "host": data.get("host", ""),
            "date_added": data.get("date_added", ""),
            "last_online": data.get("last_online", ""),
            "tags": data.get("tags") or [],
            "blacklists": data.get("blacklists", {}),
            "reporter": data.get("reporter", ""),
            "payloads": [
                {
                    "filename": p.get("filename", ""),
                    "file_type": p.get("file_type", ""),
                    "sha256": p.get("sha256_hash", ""),
                    "signature": p.get("signature", ""),
                    "virustotal_percent": p.get("virustotal", {}).get("percent", 0) if isinstance(p.get("virustotal"), dict) else 0,
                }
                for p in (data.get("payloads") or [])[:10]
                if isinstance(p, dict)
            ],
        }
    except (requests.RequestException, ValueError) as e:
        return {"error": str(e)}


def urlhaus_lookup_host(host: str, api_key: str = "") -> dict:
    """Look up a host (IP or domain) in URLhaus."""
    key = _resolve_key(api_key)
    if not key:
        return _missing_key_response()

    try:
        resp = requests.post(
            f"{URLHAUS_API}/host/",
            headers=_headers(key),
            data={"host": host},
            timeout=TIMEOUT,
        )
        if resp.status_code == 401:
            return {"error": "abuse.ch Auth-Key rejected (HTTP 401).", "requires_api_key": True}
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {"error": "Unexpected URLhaus response format"}

        qstatus = data.get("query_status")
        if qstatus in ("no_results", "invalid_host"):
            return {"host": host, "found": False}
        if qstatus != "ok":
            return {"error": f"URLhaus query_status: {qstatus or 'unknown'}"}

        raw_urls = data.get("urls")
        urls = []
        for u in (raw_urls[:20] if isinstance(raw_urls, list) else []):
            if not isinstance(u, dict):
                continue
            urls.append({
                "url": u.get("url", ""),
                "url_status": u.get("url_status", ""),
                "threat": u.get("threat", ""),
                "date_added": u.get("date_added", ""),
                "tags": u.get("tags") or [],
            })

        return {
            "host": host,
            "found": True,
            "url_count": data.get("urls_online", 0),
            "blacklists": data.get("blacklists", {}),
            "urls": urls,
        }
    except (requests.RequestException, ValueError) as e:
        return {"error": str(e)}


# ---------------------------------------------------------------------------
# MalwareBazaar — Malware sample sharing
# ---------------------------------------------------------------------------
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"


def malwarebazaar_lookup_hash(file_hash: str, api_key: str = "") -> dict:
    """Look up a file hash (MD5, SHA1, SHA256) in MalwareBazaar."""
    key = _resolve_key(api_key)
    if not key:
        return _missing_key_response()

    try:
        resp = requests.post(
            MALWAREBAZAAR_API,
            headers=_headers(key),
            data={"query": "get_info", "hash": file_hash},
            timeout=TIMEOUT,
        )
        if resp.status_code == 401:
            return {"error": "abuse.ch Auth-Key rejected (HTTP 401).", "requires_api_key": True}
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {"error": "Unexpected MalwareBazaar response format"}

        qstatus = data.get("query_status")
        if qstatus in ("hash_not_found", "no_results"):
            return {"hash": file_hash, "found": False}
        if qstatus != "ok":
            return {"error": f"MalwareBazaar query_status: {qstatus or 'unknown'}"}

        raw_samples = data.get("data")
        if not isinstance(raw_samples, list):
            return {"hash": file_hash, "found": False}

        samples = []
        for item in raw_samples[:5]:
            if not isinstance(item, dict):
                continue
            intel = item.get("intelligence") if isinstance(item.get("intelligence"), dict) else {}
            samples.append({
                "sha256": item.get("sha256_hash", ""),
                "sha1": item.get("sha1_hash", ""),
                "md5": item.get("md5_hash", ""),
                "file_type": item.get("file_type", ""),
                "file_size": item.get("file_size", 0),
                "signature": item.get("signature", ""),
                "first_seen": item.get("first_seen", ""),
                "last_seen": item.get("last_seen", ""),
                "reporter": item.get("reporter", ""),
                "tags": item.get("tags") or [],
                "intelligence": {
                    "clamav": intel.get("clamav") or [],
                    "downloads": intel.get("downloads", 0),
                    "uploads": intel.get("uploads", ""),
                    "mail": intel.get("mail"),
                },
                "delivery_method": item.get("delivery_method", ""),
                "origin_country": item.get("origin_country", ""),
            })

        return {
            "hash": file_hash,
            "found": len(samples) > 0,
            "count": len(samples),
            "samples": samples,
        }
    except (requests.RequestException, ValueError) as e:
        return {"error": str(e)}


def malwarebazaar_recent(limit: int = 20, api_key: str = "") -> dict:
    """Fetch recent malware samples (for threat feeds)."""
    key = _resolve_key(api_key)
    if not key:
        return _missing_key_response()

    try:
        resp = requests.post(
            MALWAREBAZAAR_API,
            headers=_headers(key),
            data={"query": "get_recent", "selector": "time"},
            timeout=TIMEOUT,
        )
        if resp.status_code == 401:
            return {"error": "abuse.ch Auth-Key rejected (HTTP 401).", "requires_api_key": True}
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {"error": "Unexpected MalwareBazaar response format"}
        if data.get("query_status") != "ok":
            return {"error": f"MalwareBazaar query_status: {data.get('query_status') or 'unknown'}"}

        raw_samples = data.get("data")
        samples = []
        for item in (raw_samples[:limit] if isinstance(raw_samples, list) else []):
            if not isinstance(item, dict):
                continue
            samples.append({
                "sha256": item.get("sha256_hash", ""),
                "file_type": item.get("file_type", ""),
                "file_size": item.get("file_size", 0),
                "signature": item.get("signature", ""),
                "first_seen": item.get("first_seen", ""),
                "tags": item.get("tags") or [],
                "origin_country": item.get("origin_country", ""),
            })

        return {"count": len(samples), "samples": samples}
    except (requests.RequestException, ValueError) as e:
        return {"error": str(e)}
