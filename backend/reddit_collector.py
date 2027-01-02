#!/usr/bin/env python3
"""
Reddit OSINT Collector (Flask + React Ready)
Usage: collect_osint(username)
"""

import logging
import re
import time
from collections import Counter
from datetime import datetime
from urllib.parse import quote, urlparse

import requests

from storage_utils import safe_write_json, sanitize_filename_part

BASES = ("https://www.reddit.com", "https://old.reddit.com")
HEADERS = {
    "User-Agent": "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-Project/ShadowHorn)",
    "Accept": "application/json",
}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def safe_get(path: str):
    """Fetch a Reddit JSON path with polite fallback to old.reddit.com on 403/429.

    Returns (json_dict, status_code).
    """
    last_status = 0
    for base in BASES:
        url = f"{base}{path}"
        try:
            resp = requests.get(url, headers=HEADERS, timeout=10)
            last_status = resp.status_code
            if resp.status_code == 200:
                try:
                    return resp.json(), 200
                except ValueError:
                    return {}, 502
            if resp.status_code == 404:
                return {}, 404
            if resp.status_code in (403, 429):
                logger.warning("Reddit returned HTTP %s for %s", resp.status_code, url)
                continue
            logger.warning("Unexpected Reddit HTTP %s for %s", resp.status_code, url)
            return {}, resp.status_code
        except requests.RequestException as exc:
            logger.warning("Reddit request error for %s: %s", url, exc)
            last_status = 0
    return {}, last_status


def extract_external_links(text):
    if not text:
        return []
    urls = re.findall(r'(https?://[^\s)\]>"]+)', text)
    filtered = []
    for u in urls:
        clean = u.rstrip(".,;:")
        domain = urlparse(clean).netloc.lower()
        if domain and "reddit.com" not in domain and "redd.it" not in domain:
            filtered.append(clean)
    return sorted(set(filtered))


def fetch_trophies(username):
    data, code = safe_get(f"/api/v1/user/{quote(str(username), safe='')}/trophies.json")
    if code != 200 or not data:
        return []
    trophies = data.get("data", {}).get("trophies", [])
    return [t["data"].get("name") for t in trophies if isinstance(t, dict) and isinstance(t.get("data"), dict)]


def _fmt_utc_ts(val):
    """Format a numeric Unix timestamp cleanly; never fabricate current time on None."""
    if val is None or val == "":
        return None
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(float(val)))
    except (ValueError, TypeError, OSError):
        return None


def fetch_user_info(username):
    data, code = safe_get(f"/user/{quote(str(username), safe='')}/about.json")
    if code != 200 or not data:
        return {}, code
    user = data.get("data", {})
    if not user or user.get("is_suspended"):
        return {
            "username": user.get("name") or username,
            "is_suspended": bool(user.get("is_suspended")),
        }, 200
    return {
        "username": user.get("name"),
        "id": user.get("id"),
        "account_created_utc": user.get("created_utc"),
        "account_creation_date": _fmt_utc_ts(user.get("created_utc")),
        "profile_image": user.get("icon_img"),
        "karma": {
            "total": user.get("total_karma"),
            "link_karma": user.get("link_karma"),
            "comment_karma": user.get("comment_karma"),
        },
        "trophies": fetch_trophies(username),
    }, 200


def fetch_posts(username, limit=50):
    data, code = safe_get(f"/user/{quote(str(username), safe='')}/submitted.json?limit={limit}")
    if code != 200 or not data:
        return []
    posts = []
    for p in data.get("data", {}).get("children", []):
        post = p.get("data") or {}
        posts.append({
            "id": post.get("id"),
            "title": post.get("title"),
            "body": post.get("selftext"),
            "subreddit": post.get("subreddit"),
            "timestamp": _fmt_utc_ts(post.get("created_utc")),
            "upvotes": post.get("ups"),
            "downvotes": post.get("downs"),
            "url": f"https://reddit.com{post.get('permalink', '')}",
            "media_url": post.get("url_overridden_by_dest"),
            "external_links": extract_external_links(post.get("selftext", "")),
        })
    return posts


def fetch_comments(username, limit=50):
    data, code = safe_get(f"/user/{quote(str(username), safe='')}/comments.json?limit={limit}")
    if code != 200 or not data:
        return []
    comments = []
    for c in data.get("data", {}).get("children", []):
        comment = c.get("data") or {}
        comments.append({
            "id": comment.get("id"),
            "content": comment.get("body"),
            "subreddit": comment.get("subreddit"),
            "timestamp": _fmt_utc_ts(comment.get("created_utc")),
            "score": comment.get("score"),
            "link_url": f"https://reddit.com{comment.get('permalink', '')}",
            "external_links": extract_external_links(comment.get("body", "")),
        })
    return comments


def analyze_activity(posts, comments):
    all_subs = [p["subreddit"] for p in posts if p.get("subreddit")] + [
        c["subreddit"] for c in comments if c.get("subreddit")
    ]
    active_subs = Counter(all_subs).most_common(5)

    timestamps = [p["timestamp"] for p in posts + comments if p.get("timestamp")]
    hours = [int(t.split(" ")[1].split(":")[0]) for t in timestamps if " " in t]
    hour_counts = Counter(hours)
    active_hours = hour_counts.most_common(5)

    inferred_tz_hint = None
    if len(hours) >= 5:
        quiet_start = min(
            range(24),
            key=lambda h: sum(hour_counts.get((h + offset) % 24, 0) for offset in range(6)),
        )
        sleep_mid_utc = (quiet_start + 3) % 24
        offset = 4 - sleep_mid_utc
        if offset > 12:
            offset -= 24
        elif offset < -12:
            offset += 24
        inferred_tz_hint = f"UTC{offset:+d} (estimated from {len(hours)} timestamps)"

    return {
        "most_active_subreddits": active_subs,
        "active_hours_utc": active_hours,
        "inferred_timezone": inferred_tz_hint,
        "total_posts": len(posts),
        "total_comments": len(comments),
    }


def collect_external_links(posts, comments):
    links = []
    for p in posts + comments:
        links.extend(p.get("external_links", []))
    return sorted(set(links))


def collect_osint(username):
    logger.info("[+] Collecting Reddit OSINT for user: %s", username)
    user_info, code = fetch_user_info(username)

    if code == 404:
        return {
            "status": "not_found",
            "notice": f"Reddit user 'u/{username}' was not found.",
            "meta": {"username": username, "collected_at": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())},
            "user_info": {},
            "posts": [],
            "comments": [],
            "activity_metrics": analyze_activity([], []),
            "external_links": [],
        }

    if code in (403, 429):
        return {
            "status": "rate_limited",
            "notice": f"Reddit temporarily rate-limited unauthenticated JSON lookups (HTTP {code}). Try again shortly.",
            "meta": {"username": username, "collected_at": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())},
            "user_info": {},
            "posts": [],
            "comments": [],
            "activity_metrics": analyze_activity([], []),
            "external_links": [],
        }

    if code != 200:
        return {
            "status": "unavailable",
            "notice": "Could not reach Reddit public JSON API right now.",
            "meta": {"username": username, "collected_at": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())},
            "user_info": {},
            "posts": [],
            "comments": [],
            "activity_metrics": analyze_activity([], []),
            "external_links": [],
        }

    posts = fetch_posts(username)
    comments = fetch_comments(username)
    activity = analyze_activity(posts, comments)
    external_links = collect_external_links(posts, comments)

    return {
        "status": "ok",
        "notice": None,
        "meta": {
            "username": username,
            "collected_at": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
        },
        "user_info": user_info,
        "posts": posts,
        "comments": comments,
        "activity_metrics": activity,
        "external_links": external_links,
    }


def save_reddit_result(username, data):
    safe_user = sanitize_filename_part(username, fallback="reddit_user")
    timestamp = int(datetime.utcnow().timestamp())
    return safe_write_json(
        f"{safe_user}_Reddit_{timestamp}.json",
        data,
        cleanup_glob=f"{safe_user}_Reddit_*.json",
    )


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 reddit_collector.py <username>")
        sys.exit(1)

    username = sys.argv[1]
    result = collect_osint(username)
    path = save_reddit_result(username, result)
    print(f"Reddit OSINT ({result['status']}) -> {path}")
