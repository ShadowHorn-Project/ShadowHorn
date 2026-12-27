#!/usr/bin/env python3
"""Keyless compromise & info-stealer check (ProxyNova COMB, HudsonRock, XposedOrNot)."""

import json
import logging
import re
from datetime import datetime
from urllib.parse import quote_plus

import requests

from storage_utils import safe_write_json, sanitize_filename_part

logger = logging.getLogger(__name__)
USER_AGENT = "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-Project/ShadowHorn)"


def is_email(input_str):
    return re.match(r"[^@]+@[^@]+\.[^@]+", str(input_str or "")) is not None


def fetch_comb_leaks(username_or_email, limit=100):
    encoded = quote_plus(username_or_email)
    url = f"https://api.proxynova.com/comb?query={encoded}&start=0&limit={limit}"
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            leaks = data.get("lines", [])
            return {"comb_leaks_found": len(leaks), "comb_leaks": leaks}, None
        return {"comb_leaks_found": 0, "comb_leaks": []}, f"ProxyNova COMB returned HTTP {resp.status_code}"
    except Exception as exc:
        logger.warning("COMB lookup failed: %s", exc)
        return {"comb_leaks_found": 0, "comb_leaks": []}, "ProxyNova COMB temporarily unreachable"


def fetch_hudsonrock(username_or_email):
    encoded = quote_plus(username_or_email)
    if is_email(username_or_email):
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={encoded}"
    else:
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={encoded}"

    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=12)
        if resp.status_code == 200:
            return resp.json(), None
        return {"message": "No data found", "stealers": []}, f"HudsonRock returned HTTP {resp.status_code}"
    except Exception as exc:
        logger.warning("HudsonRock lookup failed: %s", exc)
        return {"message": "No data found", "stealers": []}, "HudsonRock temporarily unreachable"


def fetch_xposedornot_breaches(email):
    """Free keyless breach check via XposedOrNot for email identifiers."""
    if not is_email(email):
        return {"breach_count": 0, "breaches": []}, None
    url = f"https://api.xposedornot.com/v1/check-email/{quote_plus(email)}"
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            raw = data.get("breaches") or []
            names = raw[0] if raw and isinstance(raw[0], list) else raw
            clean = [str(n) for n in names if n]
            return {"breach_count": len(clean), "breaches": clean}, None
        if resp.status_code == 404:
            return {"breach_count": 0, "breaches": []}, None
        return {"breach_count": 0, "breaches": []}, f"XposedOrNot returned HTTP {resp.status_code}"
    except Exception as exc:
        logger.warning("XposedOrNot lookup failed: %s", exc)
        return {"breach_count": 0, "breaches": []}, "XposedOrNot temporarily unreachable"


def compute_score(comb_data, hudson_data, xposed_data=None):
    score = 0
    status = "SAFE"

    if comb_data["comb_leaks_found"] > 0:
        score += min(comb_data["comb_leaks_found"] * 5, 45)
    if hudson_data.get("total_user_services", 0) > 0 or len(hudson_data.get("stealers") or []) > 0:
        score += max(35, min(hudson_data.get("total_user_services", 0) * 5, 50))
    if xposed_data and xposed_data.get("breach_count", 0) > 0:
        score += min(xposed_data["breach_count"] * 8, 40)

    score = min(score, 100)
    if score >= 50:
        status = "COMPROMISED"
    elif score >= 20:
        status = "AT RISK"

    return score, status


def save_compromise_result(username_or_email, result):
    safe_ident = sanitize_filename_part(username_or_email, fallback="compromise")
    timestamp = int(datetime.utcnow().timestamp())
    return safe_write_json(
        f"{safe_ident}_Compromise_{timestamp}.json",
        result,
        cleanup_glob=f"{safe_ident}_Compromise_*.json",
        indent=4,
    )


def check_user_compromise(username_or_email):
    comb_data, w1 = fetch_comb_leaks(username_or_email)
    hudson_data, w2 = fetch_hudsonrock(username_or_email)
    xposed_data, w3 = fetch_xposedornot_breaches(username_or_email)

    warnings = [w for w in (w1, w2, w3) if w]
    score, risk_status = compute_score(comb_data, hudson_data, xposed_data)

    result = {
        "username_or_email": username_or_email,
        "comb_leaks_found": comb_data["comb_leaks_found"],
        "comb_leaks": comb_data["comb_leaks"],
        "hudsonrock_data": hudson_data,
        "xposedornot_breaches": xposed_data,
        "compromise_score": score,
        "status": risk_status,
        "warnings": warnings,
        "notice": "; ".join(warnings) if warnings else None,
        "collected_at": datetime.now().isoformat(),
    }

    save_compromise_result(username_or_email, result)
    return result


if __name__ == "__main__":
    user = input("Enter username or email to check: ").strip()
    result = check_user_compromise(user)
    print(json.dumps(result, indent=2))
