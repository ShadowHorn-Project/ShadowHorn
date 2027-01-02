#!/usr/bin/env python3
"""BreachDirectory RapidAPI collector with safe caching and graceful error handling."""

import datetime
import logging
from urllib.parse import quote

import requests

from storage_utils import safe_write_json, sanitize_filename_part

logger = logging.getLogger(__name__)


def fetch_breachdirectory(username_or_email: str, api_key: str):
    """Query BreachDirectory API for email/username leaks."""
    if not api_key:
        return {
            "status": "requires_api_key",
            "success": False,
            "found": 0,
            "result": [],
            "notice": "Optional RapidAPI BreachDirectory key not configured. Add it in Settings -> API Keys to enable.",
        }

    encoded_term = quote(username_or_email)
    url = f"https://breachdirectory.p.rapidapi.com/?func=auto&term={encoded_term}"
    headers = {
        "x-rapidapi-host": "breachdirectory.p.rapidapi.com",
        "x-rapidapi-key": api_key,
    }

    try:
        resp = requests.get(url, headers=headers, timeout=12)
        if resp.status_code == 200:
            body = resp.json()
            if not isinstance(body, dict):
                result = {
                    "status": "unavailable",
                    "success": False,
                    "found": 0,
                    "result": [],
                    "notice": "Unexpected non-object response from BreachDirectory API.",
                }
            elif body.get("success") is False and body.get("message"):
                result = {
                    "status": "unavailable",
                    "success": False,
                    "found": 0,
                    "result": [],
                    "notice": f"BreachDirectory API error: {body.get('message')}",
                }
            else:
                body.setdefault("status", "ok" if body.get("found", 0) else "no_results")
                result = body
        elif resp.status_code in (401, 403):
            result = {
                "status": "unavailable",
                "success": False,
                "found": 0,
                "result": [],
                "notice": f"RapidAPI rejected the BreachDirectory key (HTTP {resp.status_code}). Check Settings -> API Keys.",
            }
        elif resp.status_code == 429:
            result = {
                "status": "rate_limited",
                "success": False,
                "found": 0,
                "result": [],
                "notice": "BreachDirectory RapidAPI quota reached (HTTP 429). Try again later.",
            }
        else:
            result = {
                "status": "unavailable",
                "success": False,
                "found": 0,
                "result": [],
                "notice": f"BreachDirectory API returned HTTP {resp.status_code}.",
            }
    except requests.RequestException as exc:
        logger.warning("BreachDirectory request failed: %s", exc)
        result = {
            "status": "unavailable",
            "success": False,
            "found": 0,
            "result": [],
            "notice": "Could not reach BreachDirectory API right now.",
        }

    safe_ident = sanitize_filename_part(username_or_email, fallback="breach")
    timestamp = int(datetime.datetime.utcnow().timestamp())
    safe_write_json(
        f"{safe_ident}_BreachDirectory_{timestamp}.json",
        result,
        cleanup_glob=f"{safe_ident}_BreachDirectory_*.json",
        indent=4,
    )
    return result
