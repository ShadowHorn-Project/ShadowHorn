#!/usr/bin/env python3
"""
GitHub OSINT Collector (Flask + React Ready Version)
Usage: collect_osint(username, token)
"""

import logging
import time
from datetime import datetime
from urllib.parse import quote

import requests

from storage_utils import safe_write_json, sanitize_filename_part

BASE = "https://api.github.com"
PER_PAGE = 100

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def get_auth_headers(token):
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-Project/ShadowHorn)",
    }
    if token:
        headers["Authorization"] = f"token {token}"
    return headers


def safe_get(url, token, params=None):
    """Returns (payload, warning, wait_seconds)."""
    headers = get_auth_headers(token)
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=15)
    except requests.RequestException as exc:
        logger.warning("GitHub request error for %s: %s", url, exc)
        return {}, "Could not reach GitHub API (network timeout or connection error).", 0

    if resp.status_code == 200:
        try:
            return resp.json(), None, 0
        except ValueError:
            return {}, "GitHub API returned unexpected non-JSON response.", 0

    if resp.status_code == 404:
        return {}, "HTTP 404: GitHub user was not found.", 0

    if resp.status_code == 401:
        return {}, "HTTP 401: Configured GitHub token was rejected. Check Settings -> API Keys.", 0

    if resp.status_code == 429 or (
        resp.status_code == 403
        and ("X-RateLimit-Reset" in resp.headers or "Retry-After" in resp.headers or "rate limit" in resp.text.lower())
    ):
        if "Retry-After" in resp.headers:
            try:
                wait = max(int(resp.headers["Retry-After"]), 1)
            except ValueError:
                wait = 60
        else:
            reset_time = int(resp.headers.get("X-RateLimit-Reset", time.time() + 60))
            wait = max(reset_time - int(time.time()), 0)
        hint = " Add a free GitHub PAT in Settings for 5,000 req/hr." if not token else ""
        warning = f"GitHub API rate limit reached (resets in ~{wait}s).{hint}"
        logger.warning(warning)
        return {}, warning, wait

    logger.warning("GitHub API request failed: HTTP %s", resp.status_code)
    return {}, f"GitHub API returned HTTP {resp.status_code}.", 0


def _enc_user(username):
    return quote(str(username or "").strip().lstrip("@"), safe="")


def collect_user(username, token):
    data, warning, wait = safe_get(f"{BASE}/users/{_enc_user(username)}", token)
    if not isinstance(data, dict):
        return {}, warning, wait
    fields = [
        "login", "id", "name", "avatar_url", "html_url", "bio",
        "company", "blog", "location", "email", "twitter_username",
        "public_repos", "followers", "following",
        "created_at", "updated_at",
    ]
    return {k: data.get(k) for k in fields if k in data}, warning, wait


def collect_top_repos(username, token):
    repos, warning, wait = safe_get(
        f"{BASE}/users/{_enc_user(username)}/repos", token, {"sort": "updated", "per_page": 15}
    )
    result = []
    if isinstance(repos, list):
        for r in repos:
            if not isinstance(r, dict):
                continue
            result.append({
                "name": r.get("name"),
                "html_url": r.get("html_url"),
                "description": r.get("description"),
                "language": r.get("language"),
                "created_at": r.get("created_at"),
                "updated_at": r.get("updated_at"),
                "stargazers_count": r.get("stargazers_count"),
                "forks_count": r.get("forks_count"),
            })
    return result, warning, wait


def collect_commit_emails(username, token):
    """Mine public PushEvent commits for real author emails and display names."""
    events, warning, wait = safe_get(
        f"{BASE}/users/{_enc_user(username)}/events/public", token, params={"per_page": 100}
    )
    emails = set()
    author_names = set()
    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict) or ev.get("type") != "PushEvent":
                continue
            commits = (ev.get("payload") or {}).get("commits") or []
            for commit in commits:
                author = commit.get("author") or {}
                em = (author.get("email") or "").strip().lower()
                name = (author.get("name") or "").strip()
                if em and "users.noreply.github.com" not in em and "@" in em:
                    emails.add(em)
                if name:
                    author_names.add(name)
    return {
        "emails": sorted(emails),
        "author_names": sorted(author_names)[:15],
    }, warning, wait


def collect_gpg_and_ssh_keys(username, token):
    """Inspect public GPG keys (often exposing real emails) and SSH key count."""
    enc = _enc_user(username)
    gpg_raw, w1, wait1 = safe_get(f"{BASE}/users/{enc}/gpg_keys", token)
    if wait1 > 0 or (w1 and "rate limit" in w1.lower()):
        return {"gpg_key_ids": [], "gpg_emails": [], "ssh_key_count": 0}, w1, wait1
    ssh_raw, w2, wait2 = safe_get(f"{BASE}/users/{enc}/keys", token)

    gpg_emails = set()
    gpg_key_ids = []
    if isinstance(gpg_raw, list):
        for k in gpg_raw:
            if not isinstance(k, dict):
                continue
            if k.get("key_id"):
                gpg_key_ids.append(k["key_id"])
            for em_obj in k.get("emails") or []:
                em = (em_obj.get("email") or "").strip().lower()
                if em and "users.noreply.github.com" not in em:
                    gpg_emails.add(em)

    ssh_count = len(ssh_raw) if isinstance(ssh_raw, list) else 0
    return {
        "gpg_key_ids": gpg_key_ids,
        "gpg_emails": sorted(gpg_emails),
        "ssh_key_count": ssh_count,
    }, (w1 or w2), max(wait1, wait2)


def collect_gists(username, token):
    raw, warning, wait = safe_get(
        f"{BASE}/users/{_enc_user(username)}/gists", token, params={"per_page": 10}
    )
    gists = []
    if isinstance(raw, list):
        for g in raw:
            if not isinstance(g, dict):
                continue
            gists.append({
                "id": g.get("id"),
                "description": g.get("description"),
                "html_url": g.get("html_url"),
                "files": list((g.get("files") or {}).keys())[:5],
                "created_at": g.get("created_at"),
            })
    return gists, warning, wait


def collect_followers_sample(username, token):
    data, warning, wait = safe_get(
        f"{BASE}/users/{_enc_user(username)}/followers", token, {"per_page": 10}
    )
    if not isinstance(data, list):
        return [], warning, wait
    return [
        {"login": f.get("login"), "html_url": f.get("html_url")}
        for f in data
        if isinstance(f, dict)
    ], warning, wait


def collect_following_sample(username, token):
    data, warning, wait = safe_get(
        f"{BASE}/users/{_enc_user(username)}/following", token, {"per_page": 10}
    )
    if not isinstance(data, list):
        return [], warning, wait
    return [
        {"login": f.get("login"), "html_url": f.get("html_url")}
        for f in data
        if isinstance(f, dict)
    ], warning, wait


def collect_orgs(username, token):
    data, warning, wait = safe_get(f"{BASE}/users/{_enc_user(username)}/orgs", token)
    if not isinstance(data, list):
        return [], warning, wait
    return [
        {"login": o.get("login"), "html_url": o.get("html_url")}
        for o in data
        if isinstance(o, dict)
    ], warning, wait


def _is_rate_limit(warning, wait):
    return wait > 0 or bool(warning and "rate limit" in warning.lower())


def collect_osint(username, token=""):
    logger.info("Collecting GitHub OSINT for: %s", username)
    result = {
        "user": {},
        "repos": [],
        "followers_sample": [],
        "following_sample": [],
        "orgs": [],
        "commit_intel": {"emails": [], "author_names": []},
        "keys": {"gpg_key_ids": [], "gpg_emails": [], "ssh_key_count": 0},
        "gists": [],
        "discovered_emails": [],
        "top_languages": [],
    }
    warnings = []
    max_wait = 0

    user_data, warning, wait = collect_user(username, token)
    result["user"] = user_data
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    # Short-circuit cleanly on 404, 401, or rate-limit to preserve quota
    if warning and "404" in warning:
        return {
            "status": "not_found",
            "notice": f"GitHub user '{username}' was not found.",
            "data": result,
            "warnings": warnings,
            "wait_seconds": 0,
        }
    if _is_rate_limit(warning, wait):
        return {
            "status": "rate_limited",
            "notice": warning,
            "data": result,
            "warnings": warnings,
            "wait_seconds": max_wait,
        }
    if warning and not user_data:
        return {
            "status": "unavailable",
            "notice": warning,
            "data": result,
            "warnings": warnings,
            "wait_seconds": 0,
        }

    steps = [
        ("repos", collect_top_repos),
        ("followers_sample", collect_followers_sample),
        ("following_sample", collect_following_sample),
        ("orgs", collect_orgs),
        ("commit_intel", collect_commit_emails),
        ("keys", collect_gpg_and_ssh_keys),
        ("gists", collect_gists),
    ]
    rate_limited = False
    for key, fn in steps:
        val, step_warn, step_wait = fn(username, token)
        result[key] = val
        if step_warn and step_warn not in warnings:
            warnings.append(step_warn)
        if step_wait:
            max_wait = max(max_wait, step_wait)
        if _is_rate_limit(step_warn, step_wait):
            rate_limited = True
            break

    all_emails = set((result["commit_intel"] or {}).get("emails") or []) | set(
        (result["keys"] or {}).get("gpg_emails") or []
    )
    if user_data.get("email"):
        all_emails.add(str(user_data["email"]).strip().lower())
    result["discovered_emails"] = sorted(all_emails)

    lang_counts = {}
    for r in result["repos"]:
        lang = r.get("language")
        if lang:
            lang_counts[lang] = lang_counts.get(lang, 0) + 1
    result["top_languages"] = sorted(lang_counts.items(), key=lambda kv: -kv[1])[:8]

    status = "partial" if rate_limited else "ok"
    notice = warnings[0] if rate_limited and warnings else None
    return {
        "status": status,
        "notice": notice,
        "data": result,
        "warnings": warnings,
        "wait_seconds": max_wait,
    }


def save_github_result(username, data):
    safe_user = sanitize_filename_part(username, fallback="github_user")
    timestamp = int(datetime.utcnow().timestamp())
    return safe_write_json(
        f"{safe_user}_GitHub_{timestamp}.json",
        data,
        cleanup_glob=f"{safe_user}_GitHub_*.json",
    )


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 github_collector.py <username> [token]")
        sys.exit(1)

    username = sys.argv[1]
    token = sys.argv[2] if len(sys.argv) > 2 else ""

    result = collect_osint(username, token)
    path = save_github_result(username, result)
    print(f"GitHub OSINT ({result['status']}) -> {path}")
