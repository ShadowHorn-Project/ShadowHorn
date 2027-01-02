#!/usr/bin/env python3
"""
Twitter OSINT Collector (Non-blocking, Flask-friendly)
Saves results safely via storage_utils.
"""

import logging
import time
from datetime import datetime
from urllib.parse import quote

import requests

from storage_utils import safe_write_json, sanitize_filename_part

MAX_TWEETS = 50
MAX_FOLLOWERS = 50
MAX_FOLLOWING = 50

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def get_headers(token):
    return {"Authorization": f"Bearer {token}"}


def safe_request(url, token, params=None):
    """Perform API request. Returns data, wait_seconds, or structured status/notice."""
    headers = get_headers(token)
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=15)
    except requests.RequestException as exc:
        logger.warning("Twitter API request error: %s", exc)
        return {"status": "unavailable", "notice": "Could not reach Twitter/X API (network error)."}

    if resp.status_code == 200:
        try:
            body = resp.json()
            if "data" not in body and body.get("errors"):
                detail = body["errors"][0].get("detail") or "Account not found."
                return {"status": "not_found", "notice": detail}
            return {"data": body.get("data", [])}
        except ValueError:
            return {"status": "unavailable", "notice": "Unexpected non-JSON response from Twitter/X API."}

    if resp.status_code == 429:
        reset_time = int(resp.headers.get("x-rate-limit-reset", time.time() + 60))
        wait = max(reset_time - int(time.time()), 0)
        logger.warning("Twitter rate limit hit. Need to wait %ss", wait)
        return {
            "status": "rate_limited",
            "notice": f"Twitter/X API rate limit reached (resets in ~{wait}s).",
            "wait_seconds": wait + 1,
        }

    if resp.status_code in (401, 403):
        return {
            "status": "unavailable",
            "notice": f"Twitter/X API rejected the Bearer token (HTTP {resp.status_code}). Check Settings -> API Keys or API tier.",
        }

    if resp.status_code == 404:
        return {"status": "not_found", "notice": "Twitter/X account was not found."}

    logger.warning("Twitter API request failed: HTTP %s", resp.status_code)
    return {"status": "unavailable", "notice": f"Twitter/X API returned HTTP {resp.status_code}."}


def get_user(username, token):
    enc = quote(str(username or "").strip().lstrip("@"), safe="")
    url = f"https://api.twitter.com/2/users/by/username/{enc}"
    params = {
        "user.fields": (
            "id,name,username,created_at,description,location,url,"
            "verified,profile_image_url,public_metrics,pinned_tweet_id,protected"
        )
    }
    resp = safe_request(url, token, params)
    return resp.get("data") or resp


def get_user_tweets(user_id, token, max_results=MAX_TWEETS):
    url = f"https://api.twitter.com/2/users/{quote(str(user_id), safe='')}/tweets"
    params = {
        "max_results": min(max_results, 100),
        "tweet.fields": "id,text,created_at,public_metrics,entities,lang",
    }
    return safe_request(url, token, params)


def get_followers(user_id, token, limit=MAX_FOLLOWERS):
    url = f"https://api.twitter.com/2/users/{quote(str(user_id), safe='')}/followers"
    params = {"user.fields": "id,name,username,profile_image_url,verified,public_metrics", "max_results": limit}
    return safe_request(url, token, params)


def get_following(user_id, token, limit=MAX_FOLLOWING):
    url = f"https://api.twitter.com/2/users/{quote(str(user_id), safe='')}/following"
    params = {"user.fields": "id,name,username,profile_image_url,verified,public_metrics", "max_results": limit}
    return safe_request(url, token, params)


def collect_osint(username, token):
    if not token:
        return {
            "status": "requires_api_key",
            "notice": "Optional Twitter/X Bearer token not configured. Add it in Settings -> API Keys to enable.",
        }

    logger.info("Collecting Twitter OSINT for: %s", username)
    user = get_user(username, token)
    if not isinstance(user, dict) or user.get("status") in ("unavailable", "not_found", "rate_limited") or "wait_seconds" in user:
        return user if isinstance(user, dict) else {"status": "unavailable", "notice": "Twitter/X lookup failed."}

    user_id = user.get("id")
    if not user_id:
        return {"status": "not_found", "notice": "Twitter/X account was not found."}
    data = {
        "status": "ok",
        "meta": {"username": username, "collected_at": int(time.time())},
        "user": user,
    }
    notices = []

    tweets = get_user_tweets(user_id, token)
    if "wait_seconds" in tweets:
        data["tweets"] = tweets
        data["status"] = "partial"
        data["notice"] = tweets.get("notice")
        return data
    if tweets.get("status") == "unavailable":
        notices.append(tweets.get("notice") or "Tweets unavailable for this API tier.")
    data["tweets"] = tweets.get("data", []) if isinstance(tweets.get("data"), list) else []

    followers = get_followers(user_id, token)
    if "wait_seconds" in followers:
        data["followers"] = followers
        data["status"] = "partial"
        data["notice"] = followers.get("notice")
        return data
    if followers.get("status") == "unavailable":
        notices.append(followers.get("notice") or "Followers endpoint unavailable for this API tier.")
    data["followers"] = followers.get("data", []) if isinstance(followers.get("data"), list) else []

    following = get_following(user_id, token)
    if "wait_seconds" in following:
        data["following"] = following
        data["status"] = "partial"
        data["notice"] = following.get("notice")
        return data
    if following.get("status") == "unavailable":
        notices.append(following.get("notice") or "Following endpoint unavailable for this API tier.")
    data["following"] = following.get("data", []) if isinstance(following.get("data"), list) else []

    if notices:
        data["status"] = "partial"
        data["notice"] = "; ".join(dict.fromkeys(notices))

    return data


def save_twitter_result(username, data):
    safe_user = sanitize_filename_part(username, fallback="twitter_user")
    timestamp = int(datetime.utcnow().timestamp())
    return safe_write_json(
        f"{safe_user}_Twitter_{timestamp}.json",
        data,
        cleanup_glob=f"{safe_user}_Twitter_*.json",
    )
