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
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def is_email(input_str):
    return _EMAIL_RE.match(str(input_str or "").strip()) is not None


def _redact_comb_line(line: str) -> str:
    """Mask plaintext passwords in email:password COMB entries before storage."""
    s = str(line or "").strip()
    for sep in (":", ";", "|"):
        if sep in s:
            ident, secret = s.split(sep, 1)
            masked = "*" * min(max(len(secret.strip()), 6), 12)
            return f"{ident}{sep}{masked}"
    return s


def fetch_comb_leaks(username_or_email, limit=100):
    target = str(username_or_email or "").strip()
    encoded = quote_plus(target)
    url = f"https://api.proxynova.com/comb?query={encoded}&start=0&limit={limit}"
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            raw_leaks = data.get("lines", []) if isinstance(data, dict) else []
            target_low = target.lower()
            email_mode = is_email(target)
            filtered = []
            for raw in raw_leaks:
                s = str(raw or "").strip()
                if not s:
                    continue
                if email_mode:
                    # Require exact email match before delimiter to avoid substring noise
                    head = re.split(r"[:;|]", s, maxsplit=1)[0].strip().lower()
                    if head != target_low:
                        continue
                filtered.append(_redact_comb_line(s))
            return {"comb_leaks_found": len(filtered), "comb_leaks": filtered}, None
        return {"comb_leaks_found": 0, "comb_leaks": []}, f"ProxyNova COMB returned HTTP {resp.status_code}"
    except Exception as exc:
        logger.warning("COMB lookup failed: %s", exc)
        return {"comb_leaks_found": 0, "comb_leaks": []}, "ProxyNova COMB temporarily unreachable"


def fetch_hudsonrock(username_or_email):
    target = str(username_or_email or "").strip()
    encoded = quote_plus(target)
    if is_email(target):
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={encoded}"
    else:
        url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={encoded}"

    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, timeout=12)
        if resp.status_code == 200:
            body = resp.json()
            return (body if isinstance(body, dict) else {"message": "No data found", "stealers": []}), None
        if resp.status_code == 404:
            return {"message": "No data found", "stealers": []}, None
        return {"message": "No data found", "stealers": []}, f"HudsonRock returned HTTP {resp.status_code}"
    except Exception as exc:
        logger.warning("HudsonRock lookup failed: %s", exc)
        return {"message": "No data found", "stealers": []}, "HudsonRock temporarily unreachable"


def fetch_xposedornot_breaches(email):
    """Free keyless breach check via XposedOrNot for email identifiers."""
    if not is_email(email):
        return {"breach_count": 0, "breaches": []}, None
    url = f"https://api.xposedornot.com/v1/check-email/{quote_plus(email.strip())}"
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            raw = data.get("breaches") or [] if isinstance(data, dict) else []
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

    comb_count = int((comb_data or {}).get("comb_leaks_found") or 0)
    total_user_svcs = int((hudson_data or {}).get("total_user_services") or 0)
    stealers = (hudson_data or {}).get("stealers") or []
    xposed_count = int((xposed_data or {}).get("breach_count") or 0)

    if comb_count > 0:
        score += min(comb_count * 5, 45)
    if total_user_svcs > 0 or len(stealers) > 0:
        score += max(35, min(total_user_svcs * 5, 50))
    if xposed_count > 0:
        score += min(xposed_count * 8, 40)

    score = min(score, 100)
    if score >= 50:
        status = "COMPROMISED"
    elif score >= 8:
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
    expected_feeds = 3 if is_email(username_or_email) else 2
    score, risk_status = compute_score(comb_data, hudson_data, xposed_data)
    if len(warnings) >= expected_feeds and score == 0:
        risk_status = "UNAVAILABLE"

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
