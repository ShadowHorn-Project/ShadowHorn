import os
import re
import json
import logging
import asyncio
import nest_asyncio
import datetime
import queue
import threading
from pathlib import Path
from flask import Flask, request, jsonify, make_response, Response, stream_with_context
from flask_cors import CORS
from db import get_mongo_client
from storage_utils import (
    FALLBACK_RESULTS_DIR,
    iter_results_dirs,
    safe_write_json,
    sanitize_filename_part,
)

# -----------------------------
# OSINT Collectors
# -----------------------------
from github_collector import collect_osint as github_osint
from twitter_collector import collect_osint as twitter_osint
from reddit_collector import collect_osint as reddit_osint
from medium_collector import collect_osint as medium_osint
from stackoverflow_collector import collect_osint as stackoverflow_osint
from snapchat_collector import collect_osint as snapchat_osint
from compromise_checker import check_user_compromise as compromise_osint
from breach_directory import fetch_breachdirectory
from profile_osint import ProfileOSINT
from duckduckgo_collector import collect_osint_sync
from username_hunter import hunt_username_async, get_catalog_summary, stream_username_hunt
from email_osint import analyze_email_async
from domain_recon import recon_target_async, normalize_target
from graph_pivot import (
    build_domain_pivot_graph,
    build_email_pivot_graph,
    build_username_pivot_graph,
    run_pivot_transform,
)
from cases import (
    create_case,
    delete_case,
    get_case,
    list_cases,
    render_case_html,
    render_case_markdown,
    sync_graph_into_case,
    update_case,
)
from unified_profiler import (
    apply_profile_updates,
    enrich_existing_profile_async,
    render_profile_html,
    run_unified_profile_async,
)
from ai_engine import (
    analyze_graph_with_ai,
    analyze_profile_with_ai,
    call_llm,
    list_available_ai_models,
)

# -----------------------------
# AI Correlation Module
# -----------------------------
from openai_correlation import run_correlation, detect_backends, choose_backend, run_deep_clean_correlation
from intel_report import generate_intel_report
from comprehensive_report import generate_comprehensive_report
from report_pdf import build_pdf_bytes
from pdf_theme import sanitize_tlp

# -----------------------------
# Authentication Module
# -----------------------------
from auth import register_auth_routes, require_auth, ensure_default_user, get_jwt_secret
from secret_store import encrypt_secret, decrypt_secret, mask_secret

# -----------------------------
# Threat Intelligence Module
# -----------------------------
from threat_intel import (
    lookup_ioc,
    lookup_bulk_iocs,
    detect_ioc_type,
    get_threat_feeds,
    refang,
    export_stix_bundle,
    export_csv,
)
from threat_intel.nvd_cve import lookup_cve, search_cves
from cti_report import generate_investigation_report, generate_ioc_report
from cti_report_pdf import build_investigation_report_pdf, build_ioc_report_pdf
from bson import ObjectId

# -----------------------------
# Apply nest_asyncio
# -----------------------------
nest_asyncio.apply()

# -----------------------------
# Flask App
# -----------------------------
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB request body limit
_default_cors_origins = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080"
_cors_origins = [
    o.strip()
    for o in os.environ.get("CORS_ORIGINS", _default_cors_origins).split(",")
    if o.strip()
]
CORS(app, resources={r"/api/*": {"origins": _cors_origins}})

# -----------------------------
# Register Auth Routes
# -----------------------------
register_auth_routes(app)

# -----------------------------
# MongoDB Connection
# -----------------------------
MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")
client = get_mongo_client(MONGO_URI)

settings_db = client["settings_db"]
api_collection = settings_db["api_keys"]

data_db = client["data_db"]

collections = {
    "Username Hunter": data_db["username_hunter"],
    "Email Intel": data_db["email_intel"],
    "Domain Recon": data_db["domain_recon"],
    "GitHub": data_db["github"],
    "Twitter": data_db["twitter"],
    "Reddit": data_db["reddit"],
    "Medium": data_db["medium"],
    "StackOverflow": data_db["stackoverflow"],
    "Snapchat": data_db["snapchat"],
    "ProfileOSINT": data_db["profile_osint"],
    "Search Engines": data_db["search_engines"],
    "BreachDirectory": data_db["breachdirectory"],
    "Compromise Check": data_db["compromise"]
}

# -----------------------------
# OSINT Results Folder (resolved lazily via storage_utils)
# -----------------------------
OSINT_RESULTS_DIR = Path("osint_results")


@app.errorhandler(413)
def handle_payload_too_large(_exc):
    return jsonify({
        "status": "error",
        "error": "Request payload too large (maximum allowed size is 10 MB).",
    }), 413


@app.errorhandler(500)
def handle_internal_error(exc):
    logging.exception("Unhandled backend exception: %s", exc)
    return jsonify({
        "status": "error",
        "error": "An unexpected server error occurred. Check backend logs for details.",
    }), 500


def parse_int_param(raw, default: int, min_val: int, max_val: int) -> int:
    """Safely parse and clamp an integer query/body parameter."""
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, val))


def _get_json_dict() -> dict:
    """Return the parsed JSON body as a dict, or an empty dict if missing/non-object."""
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _iso_timestamp(val) -> str:
    """Normalize datetime or ISO string values to a sortable ISO-8601 string."""
    if val is None:
        return ""
    if isinstance(val, datetime.datetime):
        if val.tzinfo is not None:
            val = val.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        return val.isoformat()
    if isinstance(val, str):
        return val.strip()
    return str(val)


def _internal_error(context: str, exc: Exception, status: int = 500, include_status_field: bool = False):
    """Log the full exception server-side and return a sanitized error payload to clients."""
    logging.exception("%s failed: %s", context, exc)
    payload = {"error": f"{context} failed. Check backend logs for details."}
    if include_status_field:
        payload["status"] = "error"
    return jsonify(payload), status


def sanitize_identifier(identifier: str) -> str:
    """Remove path traversal characters and dangerous patterns from identifiers."""
    identifier = identifier.strip()
    identifier = identifier.replace("..", "").replace("/", "").replace("\\", "")
    identifier = re.sub(r"[^\w@.\-+]", "_", identifier)
    return identifier[:200]

# -----------------------------
# Platform Name Mapping (for query parsing)
# -----------------------------
PLATFORM_ALIASES = {
    "generic": "Generic",
    "github": "GitHub",
    "twitter": "Twitter",
    "reddit": "Reddit",
    "medium": "Medium",
    "stackoverflow": "StackOverflow",
    "snapchat": "Snapchat",
    "breachdirectory": "BreachDirectory",
    "breach": "BreachDirectory",
    "compromise": "Compromise Check",
    "compromisecheck": "Compromise Check",
    "searchengines": "Search Engines",
    "search": "Search Engines",
    "profileosint": "ProfileOSINT",
    "profile": "ProfileOSINT",
    "usernamehunter": "Username Hunter",
    "hunter": "Username Hunter",
    "emailintel": "Email Intel",
    "email": "Email Intel",
    "domainrecon": "Domain Recon",
    "domain": "Domain Recon",
}

def parse_username_query(username_input: str) -> dict:
    """
    Parse username input which can be either:
    1. Simple username: "furious-05" -> {"Generic": "furious-05"}
    2. Query syntax: "Generic=user1;snapchat=user2;reddit=user3" -> {"Generic": "user1", "Snapchat": "user2", "Reddit": "user3"}
    
    Returns a dict mapping platform names to usernames.
    """
    username_input = username_input.strip()
    
    # Check if it's query syntax (contains = and ;)
    if "=" in username_input:
        result = {}
        # Split by semicolon, handle trailing semicolons
        parts = [p.strip() for p in username_input.split(";") if p.strip()]
        
        for part in parts:
            if "=" not in part:
                continue
            
            key, _, value = part.partition("=")
            key = key.strip().lower()
            value = value.strip()
            
            if not key or not value:
                continue
            
            # Map alias to canonical platform name
            platform = PLATFORM_ALIASES.get(key, key.title())
            
            # Support multiple usernames for same platform (comma-separated)
            if platform in result:
                existing = result[platform]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    result[platform] = [existing, value]
            else:
                result[platform] = value
        
        return result if result else {"Generic": username_input}
    
    # Simple username - use as Generic
    return {"Generic": username_input} if username_input else {}

# -----------------------------
# Load API Keys
# -----------------------------
SECRET_KEY_FIELDS = (
    "twitter",
    "github",
    "breachDirectory",
    "openRouter",
    "gemini",
    "anthropic",
    "openai",
    "virusTotal",
    "shodan",
    "abuseIPDB",
    "alienVaultOTX",
    "abuseCH",
)
PREF_KEY_FIELDS = ("aiModel", "correlationModel")


def _get_key_encryption_secret() -> str:
    try:
        return get_jwt_secret()
    except Exception:
        return (os.environ.get("JWT_SECRET") or "").strip()


def get_saved_keys():
    doc = api_collection.find_one() or {}
    master = _get_key_encryption_secret() if any(
        isinstance(doc.get(k), str) and doc.get(k, "").startswith("enc:v1:")
        for k in SECRET_KEY_FIELDS
    ) else ""
    out = {}
    for field in SECRET_KEY_FIELDS:
        raw = doc.get(field, "")
        if isinstance(raw, str) and raw.startswith("enc:v1:") and master:
            out[field] = decrypt_secret(raw, master)
        elif isinstance(raw, str):
            out[field] = raw
        else:
            out[field] = ""
    out["aiModel"] = str(doc.get("aiModel") or "auto").strip() or "auto"
    out["correlationModel"] = str(doc.get("correlationModel") or "").strip()
    return out


# -----------------------------
# Save JSON to Folder
# -----------------------------
def save_platform_json(identifier, platform, data):
    timestamp = int(datetime.datetime.utcnow().timestamp())
    safe_ident = sanitize_filename_part(identifier, fallback="target")
    safe_plat = sanitize_filename_part(platform, fallback="collector")
    return safe_write_json(
        f"{safe_ident}_{safe_plat}_{timestamp}.json",
        data,
        primary_dir=str(OSINT_RESULTS_DIR),
        indent=2,
    )

# -----------------------------
# Async OSINT Collector
# -----------------------------
async def collect_async(username, full_name, keyword, selected_platforms, api_keys, mode="fast", prompt=None, platform_usernames=None, email="", domain=""):
    """
    Collect OSINT data from multiple platforms.
    
    Args:
        username: Default/fallback username (for backward compatibility)
        full_name: Full name for profile-based searches
        keyword: Additional keyword for searches
        selected_platforms: List of platforms to query
        api_keys: Dict of API keys
        mode: Collection mode (fast/deep/self)
        prompt: Custom prompt for self mode
        platform_usernames: Dict mapping platform names to specific usernames
                           e.g., {"GitHub": "user1", "Snapchat": "user2"}
                           If not provided, falls back to `username` for all platforms.
        email: Optional target email address for keyless Email Intel and breach checks.
    """
    results = {}
    identifier = email or username or full_name
    tasks = []
    
    # Helper to get username for a specific platform
    def get_username_for(platform_name):
        if platform_usernames:
            # Check for platform-specific username
            if platform_name in platform_usernames:
                return platform_usernames[platform_name]
            # Check for Generic fallback
            if "Generic" in platform_usernames:
                return platform_usernames["Generic"]
        return username

    async def run_sync(platform_name, func):
        try:
            res = await asyncio.to_thread(func)
            results[platform_name] = res
        except Exception:
            logging.exception("%s collector failed", platform_name)
            results[platform_name] = {
                "status": "unavailable",
                "notice": f"{platform_name} collector is temporarily unavailable. Check backend logs for details.",
            }

    # Username Hunter (454+ platforms, async, zero API keys)
    uh_user = get_username_for("Username Hunter")
    if "Username Hunter" in selected_platforms or not selected_platforms:
        if uh_user:
            async def hunter_task(u=uh_user):
                try:
                    results["Username Hunter"] = await hunt_username_async(u)
                except Exception:
                    logging.exception("Username Hunter collector failed")
                    results["Username Hunter"] = {
                        "status": "unavailable",
                        "notice": "Username Hunter temporarily failed. Please retry.",
                    }
            tasks.append(hunter_task())
        elif selected_platforms:
            results["Username Hunter"] = {
                "status": "skipped",
                "notice": "Requires a username input.",
            }

    # Email Intel (DNS MX/SPF/DMARC, Gravatar, PGP, XposedOrNot, GitHub, HudsonRock)
    target_email = (email or "").strip()
    if not target_email and "@" in (identifier or ""):
        target_email = identifier.strip()
    if "Email Intel" in selected_platforms or not selected_platforms:
        if target_email:
            gh_tok = api_keys.get("github", "")
            async def email_task(em=target_email, tok=gh_tok):
                try:
                    results["Email Intel"] = await analyze_email_async(em, github_token=tok)
                except Exception:
                    logging.exception("Email Intel collector failed")
                    results["Email Intel"] = {
                        "status": "unavailable",
                        "notice": "Email Intel temporarily failed. Please retry.",
                    }
            tasks.append(email_task())
        elif selected_platforms:
            results["Email Intel"] = {
                "status": "skipped",
                "notice": "Requires an email address input.",
            }

    # Domain Recon (DNS DoH, crt.sh subdomains, RDAP, Shodan InternetDB, TLS, HTTP headers)
    recon_input = (domain or "").strip()
    if not recon_input and target_email:
        email_dom = target_email.rsplit("@", 1)[-1].lower()
        # Only auto-recon custom/organization domains from email (skip generic consumer webmail)
        if email_dom not in {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "proton.me", "protonmail.com"}:
            recon_input = email_dom
    if "Domain Recon" in selected_platforms or not selected_platforms:
        if recon_input:
            async def domain_task(tgt=recon_input):
                try:
                    results["Domain Recon"] = await recon_target_async(tgt)
                except Exception:
                    logging.exception("Domain Recon collector failed")
                    results["Domain Recon"] = {
                        "status": "unavailable",
                        "notice": "Domain Recon temporarily failed. Please retry.",
                    }
            tasks.append(domain_task())
        elif selected_platforms:
            results["Domain Recon"] = {
                "status": "skipped",
                "notice": "Requires a domain or IP address input.",
            }

    # GitHub (works keyless via public API; uses token when configured for higher limits)
    gh_user = get_username_for("GitHub")
    if "GitHub" in selected_platforms or not selected_platforms:
        if gh_user:
            token = api_keys.get("github", "")
            tasks.append(run_sync(
                "GitHub",
                lambda u=gh_user, t=token: github_osint(u, t)
            ))
        elif selected_platforms:
            results["GitHub"] = {"status": "skipped", "notice": "Requires a username input."}

    # Twitter (optional API key)
    tw_user = get_username_for("Twitter")
    if "Twitter" in selected_platforms or not selected_platforms:
        token = api_keys.get("twitter", "")
        if not token:
            results["Twitter"] = {
                "status": "requires_api_key",
                "notice": "Optional Twitter/X Bearer token not configured. Add it in Settings -> API Keys to enable.",
            }
        elif tw_user:
            tasks.append(run_sync("Twitter", lambda u=tw_user, t=token: twitter_osint(u, t)))
        elif selected_platforms:
            results["Twitter"] = {"status": "skipped", "notice": "Requires a username input."}

    # Reddit
    rd_user = get_username_for("Reddit")
    if "Reddit" in selected_platforms or not selected_platforms:
        if rd_user:
            tasks.append(run_sync("Reddit", lambda u=rd_user: reddit_osint(u)))
        elif selected_platforms:
            results["Reddit"] = {"status": "skipped", "notice": "Requires a username input."}

    # Medium (supports either explicit Medium username or discovery via full name)
    md_user = get_username_for("Medium")
    if "Medium" in selected_platforms or not selected_platforms:
        if md_user or full_name:
            tasks.append(run_sync("Medium", lambda u=md_user: medium_osint(username=u, full_name=full_name)))
        elif selected_platforms:
            results["Medium"] = {"status": "skipped", "notice": "Requires a username or full name input."}

    # StackOverflow
    so_user = get_username_for("StackOverflow")
    if "StackOverflow" in selected_platforms or not selected_platforms:
        if so_user:
            tasks.append(run_sync("StackOverflow", lambda u=so_user: stackoverflow_osint(u)))
        elif selected_platforms:
            results["StackOverflow"] = {"status": "skipped", "notice": "Requires a username input."}

    # Snapchat
    sc_user = get_username_for("Snapchat")
    if "Snapchat" in selected_platforms or not selected_platforms:
        if sc_user:
            tasks.append(run_sync(
                "Snapchat",
                lambda u=sc_user: snapchat_osint(u, str(OSINT_RESULTS_DIR))
            ))
        elif selected_platforms:
            results["Snapchat"] = {"status": "skipped", "notice": "Requires a username input."}

    # BreachDirectory (optional RapidAPI key)
    bd_user = get_username_for("BreachDirectory") or identifier
    if "BreachDirectory" in selected_platforms or not selected_platforms:
        bd_key = api_keys.get("breachDirectory", "")
        if not bd_key:
            results["BreachDirectory"] = {
                "status": "requires_api_key",
                "notice": "Optional RapidAPI BreachDirectory key not configured. Add it in Settings -> API Keys to enable.",
            }
        elif bd_user:
            tasks.append(run_sync("BreachDirectory", lambda u=bd_user, k=bd_key: fetch_breachdirectory(u, k)))
        elif selected_platforms:
            results["BreachDirectory"] = {"status": "skipped", "notice": "Requires a username or email input."}

    # Compromise Check
    cc_user = get_username_for("Compromise Check") or identifier
    if "Compromise Check" in selected_platforms or not selected_platforms:
        if cc_user:
            tasks.append(run_sync("Compromise Check", lambda u=cc_user: compromise_osint(u)))
        elif selected_platforms:
            results["Compromise Check"] = {"status": "skipped", "notice": "Requires a username or email input."}

    # ProfileOSINT (async)
    profile_query = full_name or username or email
    if profile_query and ("ProfileOSINT" in selected_platforms or not selected_platforms):
        async def profile_task(q=profile_query):
            try:
                tool = ProfileOSINT()
                payload = await tool.collect_osint_data(q, keyword)
                if mode == "self" and prompt:
                    payload["notes"] = f"Self-defined correlation applied with prompt: {prompt}"
                results["ProfileOSINT"] = payload
            except Exception:
                logging.exception("ProfileOSINT collector failed")
                results["ProfileOSINT"] = {
                    "status": "unavailable",
                    "notice": "ProfileOSINT search is temporarily unavailable.",
                }
        tasks.append(profile_task())

    # Search Engines (works with full_name, username, email, domain, or keyword)
    search_seed = full_name or username or email or domain or keyword
    search_kw = keyword if search_seed != keyword else ""
    if "Search Engines" in selected_platforms or not selected_platforms:
        if search_seed:
            tasks.append(run_sync(
                "Search Engines",
                lambda q=search_seed, kw=search_kw: collect_osint_sync(q, kw)
            ))
        elif selected_platforms:
            results["Search Engines"] = {
                "status": "skipped",
                "notice": "Requires a name, username, email, domain, or keyword.",
            }

    await asyncio.gather(*tasks)
    return results

# -----------------------------
# Collect Profile Route
# -----------------------------
@app.route("/api/collect-profile", methods=["POST"])
@require_auth
def collect_profile_route():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "JSON object payload is required"}), 400

    username_input = str(data.get("username") or "").strip()
    email = str(data.get("email") or "").strip()
    domain = str(data.get("domain") or "").strip()
    full_name = str(data.get("fullname") or "").strip()
    keyword = str(data.get("keyword") or "").strip()
    selected_platforms = data.get("platforms") if isinstance(data.get("platforms"), list) else []
    mode = str(data.get("mode") or "fast").strip()
    prompt = data.get("prompt")

    api_keys = get_saved_keys()
    
    # Parse username input for query-based syntax
    # Supports: "username" OR "Generic=user1;snapchat=user2;reddit=user3"
    platform_usernames = parse_username_query(username_input)
    
    # For backward compatibility, extract a default username
    username = platform_usernames.get("Generic", "")
    if not username and platform_usernames:
        # Use first available username as fallback
        username = next(iter(platform_usernames.values()), "")
        if isinstance(username, list):
            username = username[0] if username else ""
    
    identifier = email or domain or username or full_name or keyword

    if not identifier and not platform_usernames:
        return jsonify({"error": "Provide at least username, email, domain, fullname, or keyword"}), 400
    
    if not identifier and platform_usernames:
        identifier = "_".join([f"{k}_{v}" if isinstance(v, str) else f"{k}_{v[0]}" 
                               for k, v in list(platform_usernames.items())[:3]])

    identifier = sanitize_identifier(identifier)

    results = asyncio.run(
        collect_async(
            username, 
            full_name, 
            keyword, 
            selected_platforms, 
            api_keys, 
            mode=mode, 
            prompt=prompt,
            platform_usernames=platform_usernames,
            email=email,
            domain=domain,
        )
    )

    # Save JSON files and MongoDB (never overwrite valid records with error/skipped stubs)
    _NON_PERSIST_STATUSES = {"skipped", "requires_api_key"}
    _ERROR_STATUSES = {"rate_limited", "unavailable"}
    for platform, result in results.items():
        st = str((result or {}).get("status") or "").strip().lower() if isinstance(result, dict) else ""
        if st in _NON_PERSIST_STATUSES:
            continue
        if st in _ERROR_STATUSES or (isinstance(result, dict) and result.get("error") and not result.get("data")):
            # Preserve existing valid record if one already exists
            try:
                if platform in collections and collections[platform].find_one({"identifier": identifier}):
                    continue
            except Exception:
                pass
            continue
        save_platform_json(identifier, platform, result)
        try:
            doc_data = {
                "identifier": identifier,
                "collected_at": datetime.datetime.utcnow(),
                "data": result,
                "query_usernames": platform_usernames
            }
            collections[platform].update_one(
                {"identifier": identifier},
                {"$set": doc_data},
                upsert=True
            )
        except Exception as e:
            print(f"MongoDB save error for {platform}: {e}")

    return jsonify({"status": "success", "identifier": identifier, "results": results})

# -----------------------------
# Run-Correlation Route (AI)
# -----------------------------
@app.route("/api/run-correlation", methods=["POST"])
@require_auth
def run_correlation_route():
    """
    Frontend POSTs JSON:
    {
        "mode": "fast" | "deep" | "self",
        "prompt": "custom instruction for self mode"  <- optional
    }
    """
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "fast")
    custom_prompt = data.get("prompt", "")
    # Optional backend hint from UI: "auto" | "local_flan" | "openrouter"
    backend_hint = (data.get("backend") or "auto").strip().lower()
    # Accept `identifier`, or fall back to `username`, then `email` (email treated as identifier)
    raw_ident = (data.get("identifier") or data.get("username") or data.get("email") or "").strip()
    identifier = sanitize_identifier(raw_ident)
    overwrite = bool(data.get("overwrite", False))

    if not identifier:
        return jsonify({"status": "error", "error": "Provide `identifier` (email, username, or fullname) in request body — or include `username` matching the data collection username."}), 400

    # If identifier provided, ensure there is collected data with that key in data_db (optional check)
    # This helps ensure correlation runs on existing collected data. If no data exists, caller may still proceed.
    try:
        found_any = False
        for coll in collections.values():
            if coll.find_one({"identifier": identifier}):
                found_any = True
                break
        if not found_any:
            print(f"[WARN] No collected data found in data_db for identifier: {identifier}")
    except Exception:
        pass

    # Prepare correlation storage collection
    corr_db = client.get_database("data_correlation")
    corr_collection = corr_db.get_collection("correlations")

    # If existing data exists and overwrite not requested, inform caller
    existing = corr_collection.find_one({"identifier": identifier})
    if existing and not overwrite:
        return jsonify({
            "status": "exists",
            "message": "Correlation data already exists for this identifier. Set 'overwrite': true to replace it.",
            "existing_collected_at": existing.get("collected_at")
        }), 200

    # If overwrite requested, remove previous documents for this identifier
    if existing and overwrite:
        try:
            corr_collection.delete_many({"identifier": identifier})
        except Exception as e:
            print(f"Failed to remove existing correlation docs for {identifier}: {e}")

    try:
        status = detect_backends(mongo_uri=MONGO_URI)

        # -----------------------------
        # Backend strategy by hint
        # -----------------------------
        def run_single(backend_name: str):
            return run_correlation(
                mode=mode,
                custom_prompt=custom_prompt,
                identifier=identifier,
                mongo_uri=MONGO_URI,
                backend=backend_name,
                include_backend=True,
                preferred_model=data.get("model"),
            )

        chosen_hint = backend_hint or "auto"

        # 1) Explicit local FLAN: no fallback
        if chosen_hint == "local_flan":
            if not status.get("local_flan", {}).get("configured"):
                return jsonify({
                    "status": "error",
                    "error": "Local correlation engine (FLAN) is not configured on this system.",
                    "primary_backend": "local_flan",
                }), 500

            result = run_single("local_flan")
            if isinstance(result, dict) and result.get("error"):
                return jsonify({
                    "status": "error",
                    "error": result.get("error"),
                    "primary_backend": "local_flan",
                    "primary_error": result.get("error"),
                }), 500

        # 2) Explicit OpenRouter: ask UI before falling back
        elif chosen_hint == "openrouter":
            if not status.get("openrouter", {}).get("configured"):
                return jsonify({
                    "status": "error",
                    "error": "OpenRouter is not configured.",
                    "primary_backend": "openrouter",
                }), 500

            result = run_single("openrouter")
            if not isinstance(result, dict) or result.get("error"):
                err_msg = result.get("error") if isinstance(result, dict) else "Correlation returned invalid output"
                resp = {
                    "status": "error",
                    "error": err_msg,
                    "primary_backend": "openrouter",
                    "primary_error": err_msg,
                }
                if isinstance(result, dict):
                    for key in ("raw_response", "cleaned_attempt", "model_used", "models_tried"):
                        if key in result:
                            resp[key] = result[key]
                return jsonify(resp), 500

        # 3) Auto: try OpenRouter first, then local, silently
        else:  # auto or unknown
            ordered = []
            if status.get("openrouter", {}).get("configured"):
                ordered.append("openrouter")
            if status.get("local_flan", {}).get("configured"):
                ordered.append("local_flan")

            if not ordered:
                return jsonify({
                    "status": "error",
                    "error": "No correlation backend is configured (OpenRouter or local).",
                    "backends": status,
                }), 500

            last_error = None
            last_backend = None
            result = None
            for b in ordered:
                candidate = run_single(b)
                if isinstance(candidate, dict) and not candidate.get("error"):
                    result = candidate
                    break
                last_error = candidate.get("error") if isinstance(candidate, dict) else str(candidate)
                last_backend = b

            if result is None:
                return jsonify({
                    "status": "error",
                    "error": last_error or "All correlation backends failed.",
                    "primary_backend": ordered[0],
                    "primary_error": last_error,
                }), 500

        if not isinstance(result, dict) or result.get("error"):
            return jsonify({
                "status": "error",
                "error": result.get("error") if isinstance(result, dict) else "Correlation returned invalid output",
            }), 500

        # Store result under same identifier key as data_db
        doc = {
            "identifier": identifier,
            "mode": mode,
            "prompt": custom_prompt,
            "collected_at": datetime.datetime.utcnow(),
            "result": result
        }
        corr_collection.update_one({"identifier": identifier}, {"$set": doc}, upsert=True)

        return jsonify({"status": "success", "result": result}), 200
    except Exception as e:
        return _internal_error("Correlation", e, status=500, include_status_field=True)


# -----------------------------
# Deep Clean Correlation Route (SSE for real-time progress)
# -----------------------------
@app.route("/api/run-deep-clean", methods=["POST"])
@require_auth
def run_deep_clean_route():
    """
    Deep Clean Correlation Mode with real-time progress via Server-Sent Events.
    
    Frontend POSTs JSON:
    {
        "identifier": "username or email",
        "model": "optional preferred model"
    }
    
    Returns SSE stream with progress updates, then final result.
    """
    data = request.get_json(silent=True) or {}
    raw_identifier = (data.get("identifier") or data.get("username") or "").strip()
    identifier = sanitize_identifier(raw_identifier)
    preferred_model = data.get("model")
    overwrite = bool(data.get("overwrite", False))
    
    if not identifier:
        return jsonify({"status": "error", "error": "Identifier is required"}), 400
    
    # Queue for progress messages
    progress_queue = queue.Queue()
    result_holder = {"result": None, "error": None}
    
    def progress_callback(step: str, platform: str, status: str):
        """Called by run_deep_clean_correlation to report progress."""
        progress_queue.put({
            "type": "progress",
            "step": step,
            "platform": platform,
            "status": status,
        })
    
    def run_deep_clean_thread():
        """Run the deep clean in a separate thread."""
        try:
            result = run_deep_clean_correlation(
                identifier=identifier,
                mongo_uri=MONGO_URI,
                preferred_model=preferred_model,
                progress_callback=progress_callback,
            )
            if not isinstance(result, dict) or result.get("error"):
                result_holder["error"] = (
                    result.get("error") if isinstance(result, dict) else "Deep clean returned invalid output"
                )
            else:
                result_holder["result"] = result
        except Exception as e:
            logging.exception("Deep clean correlation failed: %s", e)
            result_holder["error"] = "Deep clean correlation failed. Check backend logs for details."
        finally:
            progress_queue.put({"type": "done"})
    
    def generate_sse():
        """Generator for SSE stream."""
        # Start the deep clean in a thread
        thread = threading.Thread(target=run_deep_clean_thread)
        thread.start()
        
        # Stream progress events
        while True:
            try:
                msg = progress_queue.get(timeout=120)  # 2 min timeout
                
                if msg["type"] == "done":
                    # Send final result
                    if result_holder["error"]:
                        final = {"status": "error", "error": result_holder["error"]}
                    else:
                        final = {"status": "success", "result": result_holder["result"]}
                    
                    # Store the result in data_correlation DB
                    if result_holder["result"] and not result_holder["error"]:
                        try:
                            corr_db = client.get_database("data_correlation")
                            corr_collection = corr_db.get_collection("correlations")
                            
                            # Remove existing if overwrite
                            if overwrite:
                                corr_collection.delete_many({"identifier": identifier})
                            
                            doc = {
                                "identifier": identifier,
                                "mode": "deep_clean",
                                "collected_at": datetime.datetime.utcnow(),
                                "result": result_holder["result"]
                            }
                            corr_collection.update_one(
                                {"identifier": identifier}, 
                                {"$set": doc}, 
                                upsert=True
                            )
                        except Exception as e:
                            print(f"Failed to store deep clean result: {e}")
                    
                    yield f"data: {json.dumps(final)}\n\n"
                    break
                else:
                    # Send progress event
                    yield f"data: {json.dumps(msg)}\n\n"
                    
            except queue.Empty:
                # Timeout - send heartbeat
                yield f"data: {json.dumps({'type': 'heartbeat'})}\n\n"
        
        thread.join(timeout=5)
    
    return Response(
        generate_sse(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )

# -----------------------------
# API Key Routes
# -----------------------------
@app.route("/api/get-keys", methods=["GET"])
@require_auth
def get_keys():
    """Return masked key previews and configuration flags (never plaintext secrets)."""
    keys = get_saved_keys()
    masked = {field: mask_secret(keys.get(field, "")) for field in SECRET_KEY_FIELDS}
    configured = {field: bool(keys.get(field, "")) for field in SECRET_KEY_FIELDS}
    payload = {
        "masked": masked,
        "configured": configured,
        "aiModel": keys.get("aiModel", "auto") or "auto",
        "correlationModel": keys.get("correlationModel", ""),
    }
    resp = make_response(jsonify(payload), 200)
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    return resp


@app.route("/api/status", methods=["GET"])
@require_auth
def api_status():
    """Return API key presence and MongoDB connectivity status."""
    keys = get_saved_keys()
    status = {
        "twitter": bool(keys.get("twitter")),
        "github": bool(keys.get("github")),
        "breachDirectory": bool(keys.get("breachDirectory")),
        "openRouter": bool(keys.get("openRouter")),
        "gemini": bool(keys.get("gemini")),
        "anthropic": bool(keys.get("anthropic")),
        "openai": bool(keys.get("openai")),
        "virusTotal": bool(keys.get("virusTotal")),
        "shodan": bool(keys.get("shodan")),
        "abuseIPDB": bool(keys.get("abuseIPDB")),
        "alienVaultOTX": bool(keys.get("alienVaultOTX")),
        "abuseCH": bool(keys.get("abuseCH")),
    }
    # MongoDB ping
    mongo_ok = False
    try:
        client.admin.command('ping')
        mongo_ok = True
    except Exception:
        mongo_ok = False

    return jsonify({"apis": status, "mongodb": mongo_ok}), 200


@app.route("/api/correlation/backends", methods=["GET"])
@require_auth
def correlation_backends_status():
    """Expose correlation backend capabilities and default selection for the UI."""
    try:
        status = detect_backends(mongo_uri=MONGO_URI)
        default_backend = choose_backend(mongo_uri=MONGO_URI)
        return jsonify({
            "backends": status,
            "default_backend": default_backend,
        }), 200
    except Exception as e:
        return _internal_error("Correlation backend check", e)


@app.route("/api/dashboard-summary", methods=["GET"])
@require_auth
def dashboard_summary():
    """Provide counts and last-collected identifiers across main collections and correlation info."""
    try:
        summary = {}
        # counts per collection in data_db
        for name, coll in collections.items():
            try:
                count = coll.count_documents({})
            except Exception:
                count = 0
            # last document by collected_at
            last = None
            try:
                doc = coll.find_one(sort=[("collected_at", -1)])
                if doc:
                    last = {"identifier": doc.get("identifier"), "collected_at": doc.get("collected_at")}
            except Exception:
                last = None
            summary[name] = {"count": count, "last": last}

        # correlation collection
        corr_db = client.get_database("data_correlation")
        corr_coll = corr_db.get_collection("correlations")
        try:
            corr_count = corr_coll.count_documents({})
            corr_last_doc = corr_coll.find_one(sort=[("collected_at", -1)])
            corr_last = {"identifier": corr_last_doc.get("identifier"), "collected_at": corr_last_doc.get("collected_at")} if corr_last_doc else None
        except Exception:
            corr_count = 0
            corr_last = None

        return jsonify({"collections": summary, "correlation": {"count": corr_count, "last": corr_last}}), 200
    except Exception as e:
        return _internal_error("Dashboard summary", e)


@app.route("/api/trends", methods=["GET"])
@require_auth
def api_trends():
    """Return per-day counts for the last N days for each collection and correlations."""
    try:
        days = parse_int_param(request.args.get("days"), default=14, min_val=1, max_val=365)
        now = datetime.datetime.utcnow()
        dates = []
        date_to_idx = {}
        for i in range(days - 1, -1, -1):
            d = (now - datetime.timedelta(days=i)).date().isoformat()
            date_to_idx[d] = len(dates)
            dates.append(d)

        start_dt = datetime.datetime.fromisoformat(dates[0] + "T00:00:00")
        end_dt = datetime.datetime.fromisoformat(dates[-1] + "T00:00:00") + datetime.timedelta(days=1)

        def _count_by_day(coll) -> list[int]:
            bucket = [0] * days
            try:
                pipeline = [
                    {"$match": {"collected_at": {"$gte": start_dt, "$lt": end_dt}}},
                    {
                        "$group": {
                            "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$collected_at"}},
                            "cnt": {"$sum": 1},
                        }
                    },
                ]
                for row in coll.aggregate(pipeline):
                    day_key = row.get("_id")
                    if day_key in date_to_idx:
                        bucket[date_to_idx[day_key]] = int(row.get("cnt") or 0)
            except Exception:
                # Fallback for collections/drivers without $dateToString support
                for idx, day in enumerate(dates):
                    day_start = datetime.datetime.fromisoformat(day + "T00:00:00")
                    day_end = day_start + datetime.timedelta(days=1)
                    try:
                        bucket[idx] = coll.count_documents({"collected_at": {"$gte": day_start, "$lt": day_end}})
                    except Exception:
                        bucket[idx] = 0
            return bucket

        counts = {}
        for name, coll in collections.items():
            counts[name] = _count_by_day(coll)

        try:
            corr_db = client.get_database("data_correlation")
            corr_coll = corr_db.get_collection("correlations")
            counts["Correlation"] = _count_by_day(corr_coll)
        except Exception:
            counts["Correlation"] = [0] * days

        return jsonify({"dates": dates, "counts": counts}), 200
    except Exception as e:
        return _internal_error("Trends query", e)


@app.route("/api/profiles", methods=["GET"])
@require_auth
def api_profiles():
    """Return aggregated list of collected profiles (identifiers) with platforms and extracted usernames/handles."""
    try:
        profiles = {}
        for name, coll in collections.items():
            try:
                cursor = coll.find({}, {"identifier": 1, "data": 1, "collected_at": 1})
            except Exception:
                continue

            for doc in cursor:
                ident = doc.get("identifier")
                if not ident:
                    continue
                entry = profiles.setdefault(ident, {"identifier": ident, "platforms": set(), "usernames": set(), "last_collected": None})
                entry["platforms"].add(name)

                data = doc.get("data") or {}

                def add_if_handle(val):
                    if isinstance(val, str):
                        cleaned = val.strip()
                        if cleaned and len(cleaned) <= 80 and "://" not in cleaned and "\n" not in cleaned:
                            entry["usernames"].add(cleaned)

                if isinstance(data, dict):
                    # common username-like fields (never search titles/snippets/URLs)
                    for key in ("login", "username", "screen_name", "handle"):
                        v = data.get(key)
                        if isinstance(v, dict):
                            add_if_handle(v.get("login") or v.get("username") or v.get("screen_name") or v.get("handle"))
                        else:
                            add_if_handle(v)

                    # lists of items or results
                    for arr_key in ("items", "results"):
                        arr = data.get(arr_key)
                        if isinstance(arr, list):
                            for it in arr:
                                if isinstance(it, dict):
                                    for k in ("login", "username", "screen_name", "handle"):
                                        add_if_handle(it.get(k))
                                    plat = it.get("platform")
                                    if isinstance(plat, str) and plat.strip():
                                        entry["platforms"].add(plat.strip())

                # update last_collected using normalized ISO strings so datetime vs str never raises TypeError
                cc_iso = _iso_timestamp(doc.get("collected_at"))
                if cc_iso and (not entry["last_collected"] or cc_iso > entry["last_collected"]):
                    entry["last_collected"] = cc_iso

        out = []
        for ident, info in profiles.items():
            out.append({
                "identifier": ident,
                "platforms": sorted(list(info["platforms"])),
                "usernames": sorted(list(info["usernames"]))[:10],
                "last_collected": info["last_collected"]
            })

        out.sort(key=lambda x: x["last_collected"] or "", reverse=True)
        return jsonify({"profiles": out, "total": len(out)}), 200
    except Exception as e:
        return _internal_error("Profiles query", e)


@app.route("/api/recent-top", methods=["GET"])
@require_auth
def api_recent_top():
    """Return recent correlation docs and top identifiers across collections."""
    try:
        limit = parse_int_param(request.args.get("limit"), default=10, min_val=1, max_val=100)
        # recent correlations
        corr_db = client.get_database("data_correlation")
        corr_coll = corr_db.get_collection("correlations")
        recent = []
        try:
            for doc in corr_coll.find().sort("collected_at", -1).limit(limit):
                recent.append({"identifier": doc.get("identifier"), "collected_at": doc.get("collected_at")})
        except Exception:
            recent = []

        # top identifiers by total docs across collections
        counts = {}
        for name, coll in collections.items():
            try:
                pipeline = [{"$group": {"_id": "$identifier", "cnt": {"$sum": 1}}}]
                for r in coll.aggregate(pipeline):
                    ident = r.get("_id")
                    if not ident:
                        continue
                    counts[ident] = counts.get(ident, 0) + r.get("cnt", 0)
            except Exception:
                continue

        top = sorted([{"identifier": k, "count": v} for k, v in counts.items()], key=lambda x: x["count"], reverse=True)[:limit]

        return jsonify({"recent_correlations": recent, "top_identifiers": top}), 200
    except Exception as e:
        return _internal_error("Recent activity query", e)

@app.route("/api/save-keys", methods=["POST"])
@require_auth
def save_keys():
    """Validate, encrypt at rest, and partially update API keys & model preferences."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "JSON object payload is required"}), 400

    allowed_fields = set(SECRET_KEY_FIELDS) | set(PREF_KEY_FIELDS)
    update_doc = {}
    master = _get_key_encryption_secret()

    for field in SECRET_KEY_FIELDS:
        if field not in data:
            continue
        val = data.get(field)
        if val is None:
            continue
        if not isinstance(val, str):
            return jsonify({"error": f"Field '{field}' must be a string"}), 400
        cleaned = val.strip()
        if len(cleaned) > 512:
            return jsonify({"error": f"Field '{field}' exceeds maximum length (512)"}), 400
        # Ignore masked preview strings accidentally echoed back by older clients
        if "••••••••" in cleaned:
            continue
        if cleaned == "":
            update_doc[field] = ""
        elif master:
            update_doc[field] = encrypt_secret(cleaned, master)
        else:
            update_doc[field] = cleaned

    for field in PREF_KEY_FIELDS:
        if field not in data:
            continue
        val = data.get(field)
        if val is None:
            continue
        if not isinstance(val, str):
            return jsonify({"error": f"Field '{field}' must be a string"}), 400
        cleaned = val.strip()[:200]
        if field == "aiModel" and not cleaned:
            cleaned = "auto"
        update_doc[field] = cleaned

    if not update_doc:
        # Ensure unknown keys cannot silently pass when nothing valid was sent
        unknown = [k for k in data.keys() if k not in allowed_fields and k != "_id"]
        if unknown:
            return jsonify({"error": f"Unsupported settings field(s): {', '.join(unknown[:5])}"}), 400
        return jsonify({"message": "No API key changes to save"}), 200

    api_collection.update_one({}, {"$set": update_doc}, upsert=True)
    return jsonify({"message": "API keys saved successfully"}), 200


# -----------------------------
# Node Visualization API Routes
# -----------------------------
@app.route("/api/list-identifiers", methods=["GET"])
@require_auth
def list_identifiers():
    """Return list of all identifiers with their collection history."""
    try:
        identifiers = {}
        for name, coll in collections.items():
            try:
                cursor = coll.find({}, {"identifier": 1, "collected_at": 1})
                for doc in cursor:
                    ident = doc.get("identifier")
                    if not ident:
                        continue
                    if ident not in identifiers:
                        identifiers[ident] = {"platforms": [], "last_collected": None}
                    identifiers[ident]["platforms"].append(name)
                    cc_iso = _iso_timestamp(doc.get("collected_at"))
                    if cc_iso and (not identifiers[ident]["last_collected"] or cc_iso > identifiers[ident]["last_collected"]):
                        identifiers[ident]["last_collected"] = cc_iso
            except Exception:
                continue

        result = []
        for ident, info in identifiers.items():
            result.append({
                "identifier": ident,
                "platforms": info["platforms"],
                "last_collected": info["last_collected"]
            })
        result.sort(key=lambda x: x["last_collected"] or "", reverse=True)
        return jsonify({"identifiers": result}), 200
    except Exception as e:
        return _internal_error("List identifiers", e)


@app.route("/api/get-correlation/<identifier>", methods=["GET"])
@require_auth
def get_correlation(identifier):
    """Fetch correlation data for a specific identifier."""
    try:
        corr_db = client.get_database("data_correlation")
        corr_coll = corr_db.get_collection("correlations")
        doc = corr_coll.find_one({"identifier": identifier})
        
        if not doc:
            return jsonify({"error": "No correlation data found for this identifier. Run correlation first."}), 404
        
        # Return correlation result and metadata
        return jsonify({
            "identifier": identifier,
            "mode": doc.get("mode"),
            "collected_at": doc.get("collected_at"),
            "result": doc.get("result"),
            "prompt": doc.get("prompt")
        }), 200
    except Exception as e:
        return _internal_error("Get correlation", e)


@app.route("/api/get-osint-data/<identifier>", methods=["GET"])
@require_auth
def get_osint_data(identifier):
    """Fetch raw OSINT collection data for visualization."""
    try:
        osint_data = {}
        for name, coll in collections.items():
            try:
                doc = coll.find_one({"identifier": identifier})
                if doc and doc.get("data"):
                    osint_data[name] = {
                        "data": doc.get("data"),
                        "collected_at": doc.get("collected_at")
                    }
            except Exception:
                continue
        
        if not osint_data:
            return jsonify({"error": "No OSINT data found for this identifier"}), 404
        
        return jsonify({
            "identifier": identifier,
            "sources": osint_data
        }), 200
    except Exception as e:
        return _internal_error("Get OSINT data", e)


@app.route("/api/report/pdf", methods=["POST"])
@require_auth
def api_report_pdf():
    """Generate a professional PDF from a provided report JSON structure.
    Expected body: { "report": {..}, "filename": "optional" }
    """
    try:
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON request body"}), 400
        report = payload.get("report")
        if not isinstance(report, dict) or not report:
            return jsonify({"error": "Missing 'report' payload"}), 400

        pdf_theme = (payload.get("theme") or "dark").strip().lower()
        tlp = (payload.get("tlp") or "TLP:CLEAR").strip().upper()
        pdf_bytes = build_pdf_bytes(report, theme=pdf_theme, tlp=tlp)
        meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
        ident = sanitize_filename_part(meta.get("identifier") or meta.get("name") or "report", fallback="report", max_len=40)
        dept = sanitize_filename_part(meta.get("department") or "report", fallback="report", max_len=30).lower()
        import random
        rand = random.randint(100000, 999999)
        filename = f"{ident}_{dept}_{rand}.pdf"

        resp = make_response(pdf_bytes)
        resp.headers.set('Content-Type', 'application/pdf')
        resp.headers.set('Content-Disposition', 'attachment', filename=filename)
        return resp
    except Exception:
        logging.exception("OSINT PDF export failed")
        return jsonify({"error": "PDF generation failed"}), 500


@app.route("/api/report/intel", methods=["POST"])
@require_auth
def api_report_intel():
  """Generate an AI-powered intelligence narrative for the report page.

  Expects JSON body:
  {
      "identifier": "...",            # required, must already have correlation
      "department": "osint|threat-intel|pentesting|malware-rev",  # optional, default osint
      "backend": "auto|local_flan|openrouter"  # optional hint
  }

  This does not re-run correlation; it loads the existing correlation document and asks
  the configured AI backend to produce a department-focused prose brief. For this route
  we prefer the local FLAN engine first, then fall back to OpenRouter/DeepSeek.
  """
  try:
      payload = _get_json_dict()
      identifier = str(payload.get("identifier") or "").strip()
      department = str(payload.get("department") or "osint").strip()
      backend_hint = str(payload.get("backend") or "auto").strip().lower()

      if not identifier:
          return jsonify({"error": "Missing 'identifier' in request body"}), 400

      result = generate_intel_report(
          identifier=identifier,
          department=department,
          backend=backend_hint,
          mongo_uri=MONGO_URI,
      )

      if isinstance(result, dict) and result.get("error"):
          return jsonify({"error": result.get("error"), "backend_used": result.get("backend_used")}), 500

      return jsonify({
          "status": "success",
          "identifier": identifier,
          "department": department,
          "backend_used": result.get("backend_used"),
          "narrative": result.get("narrative", ""),
      }), 200
  except Exception as e:
      return _internal_error("Intel report generation", e)


@app.route("/api/report/comprehensive", methods=["POST"])
@require_auth
def api_report_comprehensive():
  """Generate a single comprehensive intelligence report.

  This endpoint generates a complete, unified report after correlation.
  No department selection needed - the report includes all intelligence aspects.

  Expects JSON body:
  {
      "identifier": "..."  # required, must already have correlation
  }

  Returns:
  {
      "status": "success",
      "report": { ... complete report object ... }
  }
  """
  try:
      payload = _get_json_dict()
      identifier = str(payload.get("identifier") or "").strip()

      if not identifier:
          return jsonify({"error": "Missing 'identifier' in request body"}), 400

      result = generate_comprehensive_report(
          identifier=identifier,
          mongo_uri=MONGO_URI,
      )

      if isinstance(result, dict) and result.get("error"):
          return jsonify({"error": result.get("error")}), 500

      return jsonify({
          "status": "success",
          "identifier": identifier,
          "report": result,
      }), 200
  except Exception as e:
      return _internal_error("Comprehensive report generation", e)


# =============================================================================
# Threat Intelligence Routes
# =============================================================================

ti_collection = data_db["threat_intel"]
cve_collection = data_db["cve_lookups"]
inv_collection = data_db["investigations"]


# =============================================================================
# Investigation CRUD
# =============================================================================

@app.route("/api/investigations", methods=["POST"])
@require_auth
def create_investigation():
    """Create a new CTI investigation/case."""
    try:
        payload = _get_json_dict()
        name = str(payload.get("name") or "").strip()[:160]
        if not name:
            return jsonify({"error": "Investigation name is required"}), 400
        raw_tags = payload.get("tags")
        tags = [str(t).strip()[:40] for t in raw_tags[:50] if str(t).strip()] if isinstance(raw_tags, list) else []

        doc = {
            "name": name,
            "description": str(payload.get("description") or "").strip()[:2000],
            "tags": tags,
            "status": "active",
            "ioc_count": 0,
            "created_at": datetime.datetime.utcnow(),
            "updated_at": datetime.datetime.utcnow(),
        }
        result = inv_collection.insert_one(doc)
        doc["_id"] = str(result.inserted_id)
        doc["id"] = doc.pop("_id")
        return jsonify(doc), 201
    except Exception as e:
        return _internal_error("Create investigation", e)


@app.route("/api/investigations", methods=["GET"])
@require_auth
def list_investigations():
    """List all investigations, newest first."""
    try:
        limit = parse_int_param(request.args.get("limit"), default=100, min_val=1, max_val=500)
        cursor = inv_collection.find().sort("updated_at", -1).limit(limit)
        investigations = []
        for doc in cursor:
            doc["id"] = str(doc.pop("_id"))
            investigations.append(doc)
        return jsonify({"investigations": investigations}), 200
    except Exception as e:
        return _internal_error("List investigations", e)


@app.route("/api/investigations/<inv_id>", methods=["GET"])
@require_auth
def get_investigation(inv_id):
    """Get investigation details + its IOCs."""
    try:
        if not ObjectId.is_valid(inv_id):
            return jsonify({"error": "Invalid investigation ID"}), 400
        inv = inv_collection.find_one({"_id": ObjectId(inv_id)})
        if not inv:
            return jsonify({"error": "Investigation not found"}), 404
        inv["id"] = str(inv.pop("_id"))
        iocs = list(ti_collection.find(
            {"investigation_id": inv_id},
            {"_id": 0, "ioc": 1, "ioc_type": 1, "threat_score": 1, "looked_up_at": 1}
        ).sort("looked_up_at", -1))
        return jsonify({"investigation": inv, "iocs": iocs}), 200
    except Exception as e:
        return _internal_error("Get investigation", e)


@app.route("/api/investigations/<inv_id>", methods=["DELETE"])
@require_auth
def delete_investigation(inv_id):
    """Delete an investigation. Unlinks IOCs (does not delete TI data)."""
    try:
        if not ObjectId.is_valid(inv_id):
            return jsonify({"error": "Invalid investigation ID"}), 400
        res = inv_collection.delete_one({"_id": ObjectId(inv_id)})
        if res.deleted_count == 0:
            return jsonify({"error": "Investigation not found"}), 404
        ti_collection.update_many(
            {"investigation_id": inv_id},
            {"$unset": {"investigation_id": ""}}
        )
        return jsonify({"status": "deleted"}), 200
    except Exception as e:
        return _internal_error("Delete investigation", e)


@app.route("/api/investigations/<inv_id>", methods=["PATCH"])
@require_auth
def update_investigation(inv_id):
    """Update investigation name/description/status/tags."""
    try:
        if not ObjectId.is_valid(inv_id):
            return jsonify({"error": "Invalid investigation ID"}), 400
        payload = _get_json_dict()
        update = {"updated_at": datetime.datetime.utcnow()}
        if "name" in payload:
            name = str(payload.get("name") or "").strip()[:160]
            if not name:
                return jsonify({"error": "Investigation name cannot be empty"}), 400
            update["name"] = name
        if "description" in payload:
            update["description"] = str(payload.get("description") or "").strip()[:2000]
        if "status" in payload:
            status_val = str(payload.get("status") or "").strip().lower()
            if status_val not in {"active", "open", "in_progress", "closed"}:
                return jsonify({"error": "Invalid investigation status"}), 400
            update["status"] = status_val
        if "tags" in payload:
            if not isinstance(payload.get("tags"), list):
                return jsonify({"error": "tags must be a list of strings"}), 400
            update["tags"] = [str(t).strip()[:40] for t in payload["tags"][:50] if str(t).strip()]
        res = inv_collection.update_one({"_id": ObjectId(inv_id)}, {"$set": update})
        if res.matched_count == 0:
            return jsonify({"error": "Investigation not found"}), 404
        return jsonify({"status": "updated"}), 200
    except Exception as e:
        return _internal_error("Update investigation", e)


@app.route("/api/threat-intel/lookup", methods=["POST"])
@require_auth
def ti_lookup():
    """Universal IOC lookup. Auto-detects type and queries all relevant TI sources.

    Expects JSON: { "ioc": "8.8.8.8", "investigation_id"?: "abc123" }
    Optional: { "force": true } to skip cache.
    """
    try:
        payload = _get_json_dict()
        ioc_value = refang(str(payload.get("ioc") or "")).strip()
        force = bool(payload.get("force", False))
        investigation_id = str(payload.get("investigation_id") or "").strip() or None

        if not ioc_value:
            return jsonify({"error": "Missing 'ioc' in request body"}), 400
        if investigation_id and not ObjectId.is_valid(investigation_id):
            return jsonify({"error": "Invalid investigation_id"}), 400

        ioc_type = detect_ioc_type(ioc_value)
        if ioc_type == "unknown":
            return jsonify({
                "error": "Unrecognized IOC type. Supported: IP address, domain, URL, file hash (MD5/SHA1/SHA256), CVE ID."
            }), 400
        if ioc_type == "cve":
            ioc_value = ioc_value.upper()

        def _sync_inv_count(inv_id_str):
            if inv_id_str and ObjectId.is_valid(inv_id_str):
                cnt = ti_collection.count_documents({"investigation_id": inv_id_str})
                inv_collection.update_one(
                    {"_id": ObjectId(inv_id_str)},
                    {"$set": {"ioc_count": cnt, "updated_at": datetime.datetime.utcnow()}},
                )

        def _has_valid_source(sources_dict):
            if not isinstance(sources_dict, dict) or not sources_dict:
                return False
            return any(isinstance(v, dict) and not v.get("error") for v in sources_dict.values())

        # Check cache unless force refresh (24h TTL + skip all-errored entries)
        if not force:
            cached = ti_collection.find_one({"ioc": ioc_value})
            if cached:
                looked_at = cached.get("looked_up_at")
                is_fresh = (
                    isinstance(looked_at, datetime.datetime)
                    and (datetime.datetime.utcnow() - looked_at).total_seconds() < 86400
                )
                if is_fresh and _has_valid_source(cached.get("sources")):
                    cached.pop("_id", None)
                    prev_inv_id = cached.get("investigation_id")
                    if investigation_id and prev_inv_id != investigation_id:
                        ti_collection.update_one(
                            {"ioc": ioc_value},
                            {"$set": {"investigation_id": investigation_id}},
                        )
                        _sync_inv_count(prev_inv_id)
                        _sync_inv_count(investigation_id)
                        cached["investigation_id"] = investigation_id
                    cached["cached"] = True
                    return jsonify(cached), 200

        keys = get_saved_keys()
        result = lookup_ioc(ioc_value, keys)

        # Store in MongoDB when at least one source returned data (avoid poisoning cache with all-error stubs)
        now = datetime.datetime.utcnow()
        existing = ti_collection.find_one({"ioc": ioc_value}, {"investigation_id": 1})
        prev_inv_id = existing.get("investigation_id") if existing else None
        if _has_valid_source(result.get("sources")) or investigation_id:
            doc = {
                "ioc": ioc_value,
                "ioc_type": ioc_type,
                "sources": result.get("sources", {}),
                "threat_score": result.get("threat_score", {}),
                "looked_up_at": now,
            }
            if investigation_id:
                doc["investigation_id"] = investigation_id

            ti_collection.update_one({"ioc": ioc_value}, {"$set": doc}, upsert=True)
            if prev_inv_id and prev_inv_id != investigation_id:
                _sync_inv_count(prev_inv_id)
            if investigation_id:
                _sync_inv_count(investigation_id)

        result["looked_up_at"] = now
        result["cached"] = False
        if investigation_id:
            result["investigation_id"] = investigation_id
        return jsonify(result), 200
    except Exception as e:
        return _internal_error("Threat intel lookup", e)


@app.route("/api/threat-intel/result/<path:ioc_id>", methods=["GET"])
@require_auth
def ti_get_result(ioc_id):
    """Retrieve a stored TI lookup result."""
    try:
        doc = ti_collection.find_one({"ioc": ioc_id})
        if not doc:
            return jsonify({"error": "No TI data found for this IOC"}), 404
        doc.pop("_id", None)
        return jsonify(doc), 200
    except Exception as e:
        return _internal_error("Threat intel result lookup", e)


@app.route("/api/threat-intel/history", methods=["GET"])
@require_auth
def ti_history():
    """List past TI lookups with scores, ordered by most recent.
    Optional query param: investigation_id to filter by investigation.
    """
    try:
        limit = parse_int_param(request.args.get("limit"), default=50, min_val=1, max_val=500)
        investigation_id = request.args.get("investigation_id", "").strip()
        query = {}
        if investigation_id:
            query["investigation_id"] = investigation_id
        cursor = ti_collection.find(
            query,
            {"_id": 0, "ioc": 1, "ioc_type": 1, "threat_score": 1, "looked_up_at": 1, "investigation_id": 1}
        ).sort("looked_up_at", -1).limit(limit)

        history = list(cursor)
        return jsonify({"history": history, "total": len(history)}), 200
    except Exception as e:
        return _internal_error("Threat intel history query", e)


@app.route("/api/threat-intel/bulk-lookup", methods=["POST"])
@require_auth
def ti_bulk_lookup():
    """Refang, extract, and enrich multiple IOCs from raw logs or pasted text."""
    try:
        payload = _get_json_dict()
        raw_text = str(payload.get("text") or "")
        if isinstance(payload.get("iocs"), list):
            raw_text = "\n".join(str(x) for x in payload["iocs"])
        investigation_id = str(payload.get("investigation_id") or "").strip() or None
        max_iocs = parse_int_param(payload.get("max_iocs"), default=25, min_val=1, max_val=100)
        include_private = bool(payload.get("include_private_ips", False))

        if not raw_text.strip():
            return jsonify({"error": "Provide 'text' or 'iocs' containing indicators to enrich"}), 400
        if investigation_id and not ObjectId.is_valid(investigation_id):
            return jsonify({"error": "Invalid investigation_id"}), 400

        keys = get_saved_keys()
        report = lookup_bulk_iocs(
            raw_text, keys, max_iocs=max_iocs, include_private_ips=include_private
        )
        now = datetime.datetime.utcnow()
        affected_invs = set()
        if investigation_id:
            affected_invs.add(investigation_id)
        for item in report.get("results") or []:
            if item.get("error") and not item.get("sources"):
                continue
            prev = ti_collection.find_one({"ioc": item["ioc"]}, {"investigation_id": 1})
            if prev and prev.get("investigation_id"):
                affected_invs.add(str(prev["investigation_id"]))
            doc = {
                "ioc": item["ioc"],
                "ioc_type": item["ioc_type"],
                "sources": item.get("sources", {}),
                "threat_score": item.get("threat_score", {}),
                "looked_up_at": now,
            }
            if investigation_id:
                doc["investigation_id"] = investigation_id
            ti_collection.update_one({"ioc": item["ioc"]}, {"$set": doc}, upsert=True)

        for inv_id in affected_invs:
            if ObjectId.is_valid(inv_id):
                cnt = ti_collection.count_documents({"investigation_id": inv_id})
                inv_collection.update_one(
                    {"_id": ObjectId(inv_id)},
                    {"$set": {"ioc_count": cnt, "updated_at": now}},
                )

        return jsonify(report), 200
    except Exception as e:
        return _internal_error("Bulk threat intel lookup", e)


@app.route("/api/threat-intel/export/stix", methods=["GET"])
@require_auth
def ti_export_stix():
    """Export stored IOCs (optionally scoped to an investigation) as a STIX 2.1 bundle."""
    try:
        investigation_id = request.args.get("investigation_id", "").strip()
        if investigation_id and not ObjectId.is_valid(investigation_id):
            return jsonify({"error": "Invalid investigation_id"}), 400
        query = {"investigation_id": investigation_id} if investigation_id else {}
        inv_doc = None
        if investigation_id:
            raw_inv = inv_collection.find_one({"_id": ObjectId(investigation_id)})
            if raw_inv:
                raw_inv["id"] = str(raw_inv.pop("_id"))
                inv_doc = raw_inv

        iocs = list(ti_collection.find(query, {"_id": 0}).sort("looked_up_at", -1).limit(500))
        bundle = export_stix_bundle(iocs, investigation=inv_doc)
        resp = make_response(json.dumps(bundle, indent=2, default=str))
        resp.headers["Content-Type"] = "application/stix+json"
        resp.headers["Content-Disposition"] = 'attachment; filename="shadowhorn-cti-stix21.json"'
        return resp
    except Exception as e:
        return _internal_error("STIX export", e)


@app.route("/api/threat-intel/export/csv", methods=["GET"])
@require_auth
def ti_export_csv():
    """Export stored IOCs (optionally scoped to an investigation) as CSV."""
    try:
        investigation_id = request.args.get("investigation_id", "").strip()
        query = {"investigation_id": investigation_id} if investigation_id else {}
        iocs = list(ti_collection.find(query, {"_id": 0}).sort("looked_up_at", -1).limit(1000))
        csv_text = export_csv(iocs)
        resp = make_response(csv_text)
        resp.headers["Content-Type"] = "text/csv; charset=utf-8"
        resp.headers["Content-Disposition"] = 'attachment; filename="shadowhorn-cti-iocs.csv"'
        return resp
    except Exception as e:
        return _internal_error("CSV export", e)


@app.route("/api/threat-intel/feeds", methods=["GET"])
@require_auth
def ti_feeds():
    """Fetch recent threat feed data from abuse.ch and OTX."""
    try:
        limit = parse_int_param(request.args.get("limit"), default=20, min_val=1, max_val=100)
        keys = get_saved_keys()
        feeds = get_threat_feeds(keys, limit=limit)
        return jsonify(feeds), 200
    except Exception as e:
        return _internal_error("Threat feeds query", e)


@app.route("/api/threat-intel/cve/<cve_id>", methods=["GET"])
@require_auth
def ti_cve_lookup(cve_id):
    """Look up a specific CVE by ID."""
    try:
        cached = cve_collection.find_one({"cve_id": cve_id.upper()})
        if cached:
            cached.pop("_id", None)
            return jsonify(cached), 200

        result = lookup_cve(cve_id)
        if result.get("found"):
            result["looked_up_at"] = datetime.datetime.utcnow()
            cve_collection.update_one(
                {"cve_id": cve_id.upper()}, {"$set": result}, upsert=True
            )
        return jsonify(result), 200
    except Exception as e:
        return _internal_error("CVE lookup", e)


@app.route("/api/threat-intel/cve/search", methods=["GET"])
@require_auth
def ti_cve_search():
    """Search CVEs by keyword."""
    try:
        keyword = request.args.get("q", "").strip()
        limit = parse_int_param(request.args.get("limit"), default=20, min_val=1, max_val=100)
        if not keyword:
            return jsonify({"error": "Provide 'q' query parameter"}), 400

        result = search_cves(keyword, limit=limit)
        return jsonify(result), 200
    except Exception as e:
        return _internal_error("CVE search", e)


@app.route("/api/threat-intel/dashboard", methods=["GET"])
@require_auth
def ti_dashboard():
    """Summary stats for the dashboard TI card."""
    try:
        total_lookups = ti_collection.count_documents({})
        critical_count = ti_collection.count_documents({"threat_score.severity": "critical"})
        high_count = ti_collection.count_documents({"threat_score.severity": "high"})

        recent = list(ti_collection.find(
            {},
            {"_id": 0, "ioc": 1, "ioc_type": 1, "threat_score": 1, "looked_up_at": 1}
        ).sort("looked_up_at", -1).limit(5))

        last_lookup = ti_collection.find_one(sort=[("looked_up_at", -1)])
        last_at = last_lookup.get("looked_up_at") if last_lookup else None

        return jsonify({
            "total_lookups": total_lookups,
            "critical_count": critical_count,
            "high_count": high_count,
            "recent": recent,
            "last_lookup_at": last_at,
        }), 200
    except Exception as e:
        return _internal_error("Threat intel dashboard query", e)


# =============================================================================
# CTI Report Generation
# =============================================================================

@app.route("/api/report/cti/investigation", methods=["POST"])
@require_auth
def cti_investigation_report():
    """Generate a CTI investigation report for all IOCs in an investigation."""
    try:
        payload = _get_json_dict()
        investigation_id = str(payload.get("investigation_id") or "").strip()
        if not investigation_id:
            return jsonify({"error": "Missing investigation_id"}), 400
        result = generate_investigation_report(investigation_id, MONGO_URI)
        if result.get("error"):
            return jsonify(result), 400
        return jsonify({"status": "success", "report": result}), 200
    except Exception as e:
        return _internal_error("CTI investigation report", e)


@app.route("/api/report/cti/investigation/pdf", methods=["POST"])
@require_auth
def cti_investigation_report_pdf():
    """Generate PDF for a CTI investigation report."""
    try:
        payload = _get_json_dict()
        report = payload.get("report")
        if not isinstance(report, dict) or not report:
            return jsonify({"error": "Missing report data"}), 400
        pdf_theme = str(payload.get("theme") or "dark").strip().lower()
        tlp = sanitize_tlp(payload.get("tlp"), default="TLP:AMBER")
        pdf_bytes = build_investigation_report_pdf(report, theme=pdf_theme, tlp=tlp)
        meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
        inv_name = str(meta.get("investigation_name") or "investigation")
        safe_name = re.sub(r'[^a-zA-Z0-9_-]', '_', inv_name)[:40]
        filename = f"CTI_{safe_name}_{datetime.datetime.utcnow().strftime('%Y%m%d')}.pdf"
        response = make_response(pdf_bytes)
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response
    except Exception as e:
        return _internal_error("CTI investigation PDF export", e)


@app.route("/api/report/cti/ioc", methods=["POST"])
@require_auth
def cti_ioc_report():
    """Generate a deep-dive report for a single IOC."""
    try:
        payload = _get_json_dict()
        ioc_value = str(payload.get("ioc") or "").strip()
        if not ioc_value:
            return jsonify({"error": "Missing 'ioc' in request body"}), 400
        result = generate_ioc_report(ioc_value, MONGO_URI)
        if result.get("error"):
            return jsonify(result), 400
        return jsonify({"status": "success", "report": result}), 200
    except Exception as e:
        return _internal_error("CTI IOC report", e)


@app.route("/api/report/cti/ioc/pdf", methods=["POST"])
@require_auth
def cti_ioc_report_pdf():
    """Generate PDF for a single IOC deep-dive report."""
    try:
        payload = _get_json_dict()
        report = payload.get("report")
        if not isinstance(report, dict) or not report:
            return jsonify({"error": "Missing report data"}), 400
        pdf_theme = str(payload.get("theme") or "dark").strip().lower()
        tlp = sanitize_tlp(payload.get("tlp"), default="TLP:AMBER")
        pdf_bytes = build_ioc_report_pdf(report, theme=pdf_theme, tlp=tlp)
        meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
        ioc = str(meta.get("ioc") or "ioc")
        safe_ioc = re.sub(r'[^a-zA-Z0-9_.-]', '_', ioc)[:40]
        filename = f"IOC_{safe_ioc}_{datetime.datetime.utcnow().strftime('%Y%m%d')}.pdf"
        response = make_response(pdf_bytes)
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response
    except Exception as e:
        return _internal_error("CTI IOC PDF export", e)


@app.route("/api/data-stats", methods=["GET"])
@require_auth
def data_stats():
    """Return document counts across all data stores for the data-management UI."""
    try:
        stats = {
            "osint": {},
            "correlations": 0,
            "cleaned_data": 0,
            "unified_profiles": 0,
            "graph_cases": 0,
            "files": 0,
            "threat_intel": 0,
            "investigations": 0,
            "cve_lookups": 0,
        }

        for name, coll in collections.items():
            stats["osint"][name] = coll.estimated_document_count()

        try:
            corr_db = client.get_database("data_correlation")
            stats["correlations"] = corr_db.get_collection("correlations").estimated_document_count()
            stats["cleaned_data"] = corr_db.get_collection("cleaned_data").estimated_document_count()
        except Exception:
            pass

        try:
            stats["unified_profiles"] = data_db["unified_profiles"].estimated_document_count()
            stats["graph_cases"] = data_db["graph_cases"].estimated_document_count()
        except Exception:
            pass

        try:
            file_count = 0
            for rdir in iter_results_dirs(OSINT_RESULTS_DIR):
                if rdir.exists():
                    file_count += len(list(rdir.glob("*.json")))
            stats["files"] = file_count
        except Exception:
            pass

        stats["threat_intel"] = ti_collection.estimated_document_count()
        stats["investigations"] = inv_collection.estimated_document_count()
        stats["cve_lookups"] = cve_collection.estimated_document_count()

        return jsonify(stats), 200
    except Exception:
        logging.exception("Failed to collect data stats")
        return jsonify({"error": "Failed to compute storage statistics"}), 500


@app.route("/api/cleanup", methods=["POST"])
@require_auth
def api_cleanup():
    """Clean collected data. Supports selective OSINT collections, profiles, cases, files, and CTI.

    Expected JSON body:
    {
        "collections": true|false|["GitHub", "Domain Recon"],
        "correlations": true|false,
        "cleaned_data": true|false,
        "unified_profiles": true|false,
        "graph_cases": true|false,
        "files": true|false,
        "threat_intel": true|false,
        "investigations": true|false,
        "cve_lookups": true|false,
        "identifier": "...",
        "investigation_ids": ["id1", "id2"],
        "ioc_values": ["1.2.3.4", "evil.com"],
        "confirm_all": true|false
    }
    """
    try:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON request body"}), 400

        raw_collections = payload.get("collections")
        if isinstance(raw_collections, list):
            selected_collection_names = [
                name for name in raw_collections
                if isinstance(name, str) and name in collections
            ]
            clear_collections = len(selected_collection_names) > 0
        else:
            clear_collections = bool(raw_collections)
            selected_collection_names = list(collections.keys()) if clear_collections else []

        clear_correlations = bool(payload.get("correlations"))
        clear_cleaned = bool(payload.get("cleaned_data"))
        clear_profiles = bool(payload.get("unified_profiles"))
        clear_cases = bool(payload.get("graph_cases"))
        clear_files = bool(payload.get("files"))
        clear_ti = bool(payload.get("threat_intel"))
        clear_inv = bool(payload.get("investigations"))
        clear_cve = bool(payload.get("cve_lookups"))

        raw_ident = payload.get("identifier") or ""
        identifier = sanitize_identifier(raw_ident) if isinstance(raw_ident, str) else ""
        file_ident = sanitize_filename_part(raw_ident, fallback="") if isinstance(raw_ident, str) and raw_ident.strip() else ""

        investigation_ids = payload.get("investigation_ids") or []
        ioc_values = payload.get("ioc_values") or []
        if not isinstance(investigation_ids, list) or not all(isinstance(i, str) for i in investigation_ids):
            return jsonify({"error": "'investigation_ids' must be a list of strings"}), 400
        if not isinstance(ioc_values, list) or not all(isinstance(i, str) for i in ioc_values):
            return jsonify({"error": "'ioc_values' must be a list of strings"}), 400

        from bson import ObjectId as _ObjId
        if investigation_ids:
            invalid_ids = [i for i in investigation_ids if not _ObjId.is_valid(i)]
            if invalid_ids:
                return jsonify({"error": f"Invalid investigation_id(s): {', '.join(invalid_ids[:5])}"}), 400

        any_selected = (
            clear_collections or clear_correlations or clear_cleaned
            or clear_profiles or clear_cases or clear_files
            or clear_ti or clear_inv or clear_cve
        )
        has_scope = (
            identifier or investigation_ids or ioc_values
            or payload.get("confirm_all")
        )

        if not any_selected:
            return jsonify({"error": "Select at least one data type to clean."}), 400

        if not has_scope:
            return jsonify({"error": "Provide a scope (identifier, investigation IDs, IOC values) or use confirm_all for global cleanup."}), 400

        result = {
            "collections": {},
            "correlations": 0,
            "cleaned_data": 0,
            "unified_profiles": 0,
            "graph_cases": 0,
            "files_removed": 0,
            "threat_intel": 0,
            "investigations": 0,
            "cve_lookups": 0,
        }

        if clear_collections:
            for name in selected_collection_names:
                coll = collections[name]
                try:
                    if identifier:
                        res = coll.delete_many({"identifier": identifier})
                    else:
                        res = coll.delete_many({})
                    result["collections"][name] = res.deleted_count
                except Exception as e:
                    result["collections"][name] = f"error: {type(e).__name__}"

        if clear_correlations:
            try:
                corr_db = client.get_database("data_correlation")
                corr_coll = corr_db.get_collection("correlations")
                if identifier:
                    res = corr_coll.delete_many({"identifier": identifier})
                else:
                    res = corr_coll.delete_many({})
                result["correlations"] = res.deleted_count
            except Exception as e:
                result["correlations"] = f"error: {type(e).__name__}"

        if clear_cleaned:
            try:
                corr_db = client.get_database("data_correlation")
                cleaned_coll = corr_db.get_collection("cleaned_data")
                if identifier:
                    res = cleaned_coll.delete_many({"identifier": identifier})
                else:
                    res = cleaned_coll.delete_many({})
                result["cleaned_data"] = res.deleted_count
            except Exception as e:
                result["cleaned_data"] = f"error: {type(e).__name__}"

        if clear_profiles:
            try:
                prof_coll = data_db["unified_profiles"]
                if identifier:
                    res = prof_coll.delete_many({"target": identifier})
                else:
                    res = prof_coll.delete_many({})
                result["unified_profiles"] = res.deleted_count
            except Exception as e:
                result["unified_profiles"] = f"error: {type(e).__name__}"

        if clear_cases:
            try:
                cases_coll = data_db["graph_cases"]
                if identifier:
                    res = cases_coll.delete_many({"target": identifier})
                else:
                    res = cases_coll.delete_many({})
                result["graph_cases"] = res.deleted_count
            except Exception as e:
                result["graph_cases"] = f"error: {type(e).__name__}"

        if clear_files:
            try:
                count = 0
                if identifier or file_ident:
                    patterns = set()
                    if identifier:
                        patterns.add(f"{identifier}_*.json")
                        patterns.add(f"snapchat_{identifier}_*.json")
                    if file_ident:
                        patterns.add(f"{file_ident}_*.json")
                        patterns.add(f"snapchat_{file_ident}_*.json")
                else:
                    patterns = {"*.json"}

                seen_files: set[str] = set()
                for rdir in iter_results_dirs(OSINT_RESULTS_DIR):
                    if not rdir.exists():
                        continue
                    for pat in patterns:
                        for f in rdir.glob(pat):
                            key = str(f)
                            if key in seen_files:
                                continue
                            seen_files.add(key)
                            try:
                                f.unlink()
                                count += 1
                            except Exception:
                                continue
                result["files_removed"] = count
            except Exception as e:
                result["files_removed"] = f"error: {type(e).__name__}"

        if clear_ti:
            try:
                affected_inv_ids: set[str] = set()
                if ioc_values:
                    for doc in ti_collection.find({"ioc": {"$in": ioc_values}}, {"investigation_id": 1}):
                        if doc.get("investigation_id"):
                            affected_inv_ids.add(str(doc["investigation_id"]))
                    res = ti_collection.delete_many({"ioc": {"$in": ioc_values}})
                elif investigation_ids:
                    res = ti_collection.delete_many({"investigation_id": {"$in": investigation_ids}})
                else:
                    res = ti_collection.delete_many({})
                result["threat_intel"] = res.deleted_count

                # Keep investigation ioc_count accurate after individual IOC deletions
                for inv_id in affected_inv_ids:
                    if _ObjId.is_valid(inv_id):
                        remaining = ti_collection.count_documents({"investigation_id": inv_id})
                        inv_collection.update_one(
                            {"_id": _ObjId(inv_id)},
                            {"$set": {"ioc_count": remaining}},
                        )
            except Exception as e:
                result["threat_intel"] = f"error: {type(e).__name__}"

        if clear_inv:
            try:
                if investigation_ids:
                    obj_ids = [_ObjId(i) for i in investigation_ids]
                    res = inv_collection.delete_many({"_id": {"$in": obj_ids}})
                else:
                    res = inv_collection.delete_many({})
                result["investigations"] = res.deleted_count
            except Exception as e:
                result["investigations"] = f"error: {type(e).__name__}"

        if clear_cve:
            try:
                res = cve_collection.delete_many({})
                result["cve_lookups"] = res.deleted_count
            except Exception as e:
                result["cve_lookups"] = f"error: {type(e).__name__}"

        return jsonify({"status": "success", "details": result}), 200
    except Exception:
        logging.exception("Cleanup operation failed")
        return jsonify({"error": "Cleanup operation failed"}), 500


# -----------------------------
# Health Check Endpoint
# -----------------------------
@app.route("/api/osint/username-sites", methods=["GET"])
@require_auth
def osint_username_sites():
    """Return catalog size and category breakdown for the Username Hunter."""
    return jsonify(get_catalog_summary()), 200


@app.route("/api/osint/username-hunt", methods=["POST"])
@require_auth
def osint_username_hunt():
    """Run an instant multi-platform async username hunt (120+ sites, zero API keys)."""
    data = _get_json_dict()
    username = str(data.get("username") or "").strip()
    categories = data.get("categories") if isinstance(data.get("categories"), list) else None
    fast_only = bool(data.get("fast_only"))
    high_only = bool(data.get("high_only"))
    if not username:
        return jsonify({"error": "username is required"}), 400
    try:
        report = asyncio.run(
            hunt_username_async(
                username,
                categories=categories,
                fast_only=fast_only,
                high_only=high_only,
            )
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("Username hunt", exc)

    ident = sanitize_identifier(report["username"])
    save_platform_json(ident, "Username Hunter", report)
    try:
        collections["Username Hunter"].update_one(
            {"identifier": ident},
            {
                "$set": {
                    "identifier": ident,
                    "collected_at": datetime.datetime.utcnow(),
                    "data": report,
                }
            },
            upsert=True,
        )
    except Exception as e:
        print(f"MongoDB save error for Username Hunter: {e}")

    return jsonify({"status": "success", "result": report}), 200


@app.route("/api/osint/username-hunt/stream", methods=["POST"])
@require_auth
def osint_username_hunt_stream():
    """Stream live username discovery hits via Server-Sent Events (SSE) as each platform resolves."""
    data = _get_json_dict()
    username = str(data.get("username") or "").strip()
    categories = data.get("categories") if isinstance(data.get("categories"), list) else None
    fast_only = bool(data.get("fast_only"))
    high_only = bool(data.get("high_only"))
    if not username:
        return jsonify({"error": "username is required"}), 400

    def _generate():
        try:
            for event in stream_username_hunt(
                username,
                categories=categories,
                fast_only=fast_only,
                high_only=high_only,
            ):
                if event.get("type") == "done" and isinstance(event.get("result"), dict):
                    report = event["result"]
                    ident = sanitize_identifier(report["username"])
                    save_platform_json(ident, "Username Hunter", report)
                    try:
                        collections["Username Hunter"].update_one(
                            {"identifier": ident},
                            {
                                "$set": {
                                    "identifier": ident,
                                    "collected_at": datetime.datetime.utcnow(),
                                    "data": report,
                                }
                            },
                            upsert=True,
                        )
                    except Exception as e:
                        print(f"MongoDB save error for Username Hunter stream: {e}")
                yield f"data: {json.dumps(event, default=str)}\n\n"
        except ValueError as exc:
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)})}\n\n"
        except Exception as exc:
            logging.exception("Username hunt stream failed: %s", exc)
            yield f"data: {json.dumps({'type': 'error', 'error': 'Username hunt failed. Check backend logs for details.'})}\n\n"

    return Response(
        stream_with_context(_generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.route("/api/osint/email-intel", methods=["POST"])
@require_auth
def osint_email_intel():
    """Run keyless email intelligence (DNS, Gravatar, PGP, XposedOrNot, GitHub, HudsonRock)."""
    data = _get_json_dict()
    email = str(data.get("email") or "").strip()
    if not email:
        return jsonify({"error": "email is required"}), 400
    api_keys = get_saved_keys()
    try:
        report = asyncio.run(
            analyze_email_async(email, github_token=api_keys.get("github", ""))
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("Email intelligence", exc)

    ident = sanitize_identifier(report["email"])
    save_platform_json(ident, "Email Intel", report)
    try:
        collections["Email Intel"].update_one(
            {"identifier": ident},
            {
                "$set": {
                    "identifier": ident,
                    "collected_at": datetime.datetime.utcnow(),
                    "data": report,
                }
            },
            upsert=True,
        )
    except Exception as e:
        print(f"MongoDB save error for Email Intel: {e}")

    return jsonify({"status": "success", "result": report}), 200


@app.route("/api/osint/domain-recon", methods=["POST"])
@require_auth
def osint_domain_recon():
    """Run keyless domain & infrastructure recon (DNS, crt.sh, RDAP, InternetDB, TLS, headers)."""
    data = _get_json_dict()
    target = str(data.get("target") or data.get("domain") or "").strip()
    if not target:
        return jsonify({"error": "target domain or IP is required"}), 400
    try:
        normalize_target(target)
        report = asyncio.run(recon_target_async(target))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("Domain recon", exc)

    ident = sanitize_identifier(report["target"])
    save_platform_json(ident, "Domain Recon", report)
    try:
        collections["Domain Recon"].update_one(
            {"identifier": ident},
            {
                "$set": {
                    "identifier": ident,
                    "collected_at": datetime.datetime.utcnow(),
                    "data": report,
                }
            },
            upsert=True,
        )
    except Exception as e:
        print(f"MongoDB save error for Domain Recon: {e}")

    return jsonify({"status": "success", "result": report}), 200


@app.route("/api/osint/recent", methods=["GET"])
@require_auth
def osint_recent_runs():
    """Return recent saved Recon runs across username, email, and domain collections."""
    limit = parse_int_param(request.args.get("limit"), default=25, min_val=1, max_val=100)
    mapping = [
        ("username", "Username Hunter"),
        ("email", "Email Intel"),
        ("domain", "Domain Recon"),
    ]
    runs = []
    for kind, col_name in mapping:
        col = collections.get(col_name)
        if col is None:
            continue
        try:
            cursor = col.find({}, {"_id": 0}).sort("collected_at", -1).limit(limit)
            for doc in cursor:
                data = doc.get("data") or {}
                ts = doc.get("collected_at")
                iso_ts = ts.isoformat() + "Z" if hasattr(ts, "isoformat") else str(ts or "")
                if kind == "username":
                    target = data.get("username") or doc.get("identifier") or ""
                    summary = f"{data.get('total_found', 0)}/{data.get('total_checked', 0)} accounts"
                elif kind == "email":
                    target = data.get("email") or doc.get("identifier") or ""
                    summary = f"{data.get('risk_level', 'LOW')} ({data.get('risk_score', 0)}/100)"
                else:
                    target = data.get("target") or doc.get("identifier") or ""
                    s = data.get("summary") or {}
                    summary = f"{len(s.get('open_ports') or [])} ports, {len(s.get('cves') or [])} CVEs, {s.get('subdomains_count', 0)} subs"
                runs.append({
                    "kind": kind,
                    "identifier": doc.get("identifier") or target,
                    "target": target,
                    "collected_at": iso_ts,
                    "summary": summary,
                })
        except Exception as e:
            print(f"Error loading recent {col_name}: {e}")

    runs.sort(key=lambda r: r.get("collected_at") or "", reverse=True)
    return jsonify({"runs": runs[:limit]}), 200


@app.route("/api/graph/from-recon/<kind>/<path:identifier>", methods=["GET"])
@require_auth
def graph_from_recon(kind, identifier):
    """Build a ready-to-render Cytoscape investigation graph from a saved Recon run."""
    kind_norm = (kind or "").strip().lower()
    col_map = {
        "username": ("Username Hunter", "username", build_username_pivot_graph),
        "email": ("Email Intel", "email", build_email_pivot_graph),
        "domain": ("Domain Recon", "threat_intel", build_domain_pivot_graph),
    }
    if kind_norm not in col_map:
        return jsonify({"error": "kind must be username, email, or domain"}), 400

    col_name, root_type, builder = col_map[kind_norm]
    col = collections.get(col_name)
    if col is None:
        return jsonify({"error": f"Collection {col_name} unavailable"}), 500

    raw_ident = (identifier or "").strip()
    sanitized = sanitize_identifier(raw_ident)
    doc = (
        col.find_one({"identifier": sanitized}, {"_id": 0})
        or col.find_one({"identifier": raw_ident}, {"_id": 0})
    )
    if not doc or not doc.get("data"):
        return jsonify({"error": f"No saved {kind_norm} recon found for {raw_ident}"}), 404

    report = doc["data"]
    if kind_norm == "username":
        target = report.get("username") or raw_ident
        root_node = {
            "id": f"root-username-{sanitized}",
            "label": f"@{target}",
            "type": "username",
            "fullIoc": target,
            "isRoot": True,
        }
    elif kind_norm == "email":
        target = report.get("email") or raw_ident
        root_node = {
            "id": f"root-email-{sanitized}",
            "label": target,
            "type": "email",
            "fullIoc": target,
            "risk_level": report.get("risk_level"),
            "risk_score": report.get("risk_score"),
            "isRoot": True,
        }
    else:
        target = report.get("target") or raw_ident
        target_ioc_type = report.get("target_type") or detect_ioc_type(target)
        if target_ioc_type not in ("domain", "ip"):
            target_ioc_type = "domain"
        root_node = {
            "id": f"root-{target_ioc_type}-{sanitized}",
            "label": target,
            "type": "threat_intel",
            "ioc_type": target_ioc_type,
            "fullIoc": target,
            "isRoot": True,
        }

    graph = builder(root_node["id"], report)
    return jsonify({
        "status": "success",
        "kind": kind_norm,
        "target": target,
        "root": root_node,
        "nodes": [root_node] + graph["nodes"],
        "edges": graph["edges"],
        "summary": graph["summary"],
    }), 200


@app.route("/api/graph/pivot", methods=["POST"])
@require_auth
def graph_pivot_route():
    """Execute an interactive live graph pivot transform on any node (username/email/domain/IP/CVE)."""
    payload = _get_json_dict()
    transform = str(payload.get("transform") or "").strip()
    value = str(payload.get("value") or "").strip()
    source_node_id = str(payload.get("source_node_id") or "").strip()

    if not transform or not value or not source_node_id:
        return jsonify({"error": "transform, value, and source_node_id are required"}), 400

    api_keys = get_saved_keys()
    try:
        res = run_pivot_transform(transform, value, source_node_id, api_keys=api_keys)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("Graph pivot", exc)

    return jsonify({
        "status": "success",
        "transform": res["transform"],
        "value": res["value"],
        "summary": res["summary"],
        "nodes": res["nodes"],
        "edges": res["edges"],
    }), 200


@app.route("/api/cases", methods=["GET"])
@require_auth
def api_list_cases():
    """List saved investigation cases sorted by most recently updated."""
    status = request.args.get("status")
    query = request.args.get("q")
    limit = parse_int_param(request.args.get("limit"), default=50, min_val=1, max_val=200)
    items = list_cases(data_db["graph_cases"], status=status, query=query, limit=limit)
    return jsonify({"cases": items}), 200


@app.route("/api/cases", methods=["POST"])
@require_auth
def api_create_case():
    """Create and persist a new graph investigation case."""
    payload = _get_json_dict()
    try:
        doc = create_case(data_db["graph_cases"], payload)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "success", "case": doc}), 201


@app.route("/api/cases/<case_id>", methods=["GET"])
@require_auth
def api_get_case(case_id):
    """Load a full saved investigation case (nodes, positions, edges, trail, notes)."""
    doc = get_case(data_db["graph_cases"], case_id)
    if not doc:
        return jsonify({"error": "Case not found"}), 404
    return jsonify({"status": "success", "case": doc}), 200


@app.route("/api/cases/<case_id>", methods=["PATCH"])
@require_auth
def api_update_case(case_id):
    """Update a saved case's metadata, notes, graph nodes/positions, edges, or trail."""
    payload = _get_json_dict()
    try:
        doc = update_case(data_db["graph_cases"], case_id, payload)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not doc:
        return jsonify({"error": "Case not found"}), 404
    return jsonify({"status": "success", "case": doc}), 200


@app.route("/api/cases/<case_id>", methods=["DELETE"])
@require_auth
def api_delete_case(case_id):
    """Delete a saved investigation case."""
    if not delete_case(data_db["graph_cases"], case_id):
        return jsonify({"error": "Case not found"}), 404
    return jsonify({"status": "deleted", "id": case_id}), 200


@app.route("/api/cases/<case_id>/report", methods=["GET"])
@require_auth
def api_case_report(case_id):
    """Generate a print-ready HTML (PDF) or Markdown dossier for a saved case."""
    doc = get_case(data_db["graph_cases"], case_id)
    if not doc:
        return jsonify({"error": "Case not found"}), 404
    fmt = (request.args.get("format") or "html").strip().lower()
    if fmt in ("md", "markdown"):
        md_text = render_case_markdown(doc)
        safe_cid = sanitize_filename_part(case_id) or "case"
        return Response(
            md_text,
            mimetype="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="shadowhorn_{safe_cid}.md"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    html_theme = (request.args.get("theme") or "light").strip().lower()
    tlp = sanitize_tlp(request.args.get("tlp"))
    html_text = render_case_html(doc, theme=html_theme, tlp=tlp)
    return Response(
        html_text,
        mimetype="text/html; charset=utf-8",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src https: data:;",
        },
    )


@app.route("/api/profiler/run", methods=["POST"])
@require_auth
def api_profiler_run():
    """Run an end-to-end Unified Target Profile (keyless + any configured API keys) & correlate."""
    payload = _get_json_dict()
    target = str(payload.get("target") or "").strip()
    secondary_hint = str(payload.get("secondary_hint") or "").strip()
    if not target:
        return jsonify({"error": "target is required"}), 400
    api_keys = get_saved_keys()

    precomputed_username = None
    if payload.get("reuse_recent_username"):
        try:
            norm_u = sanitize_identifier(target.strip().lstrip("@"))
            cached = collections["Username Hunter"].find_one({"identifier": norm_u})
            if cached and isinstance(cached.get("data"), dict):
                cdata = cached["data"]
                collected_at = cached.get("collected_at")
                is_fresh = not isinstance(collected_at, datetime.datetime) or (
                    datetime.datetime.utcnow() - collected_at
                ).total_seconds() <= 600
                # Never reuse partial/filtered hunts (--fast, --high-only, or category subsets) as a full profile hunt
                is_full_hunt = (
                    not cdata.get("fast_only")
                    and not cdata.get("high_only")
                    and not cdata.get("categories_filter")
                    and int(cdata.get("total_checked") or 0) >= 200
                )
                if is_fresh and is_full_hunt:
                    precomputed_username = cdata
        except Exception:
            precomputed_username = None

    try:
        profile = asyncio.run(
            run_unified_profile_async(
                target,
                secondary_hint=secondary_hint,
                api_keys=api_keys,
                precomputed_username=precomputed_username,
            )
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("Unified profile", exc)

    try:
        data_db["unified_profiles"].insert_one(dict(profile))
    except Exception as exc:
        print(f"MongoDB save error for unified_profiles: {exc}")

    return jsonify({"status": "success", "profile": profile}), 200


@app.route("/api/profiler/profiles", methods=["GET"])
@require_auth
def api_profiler_list():
    """Search and list saved Unified Target Profiles."""
    q = (request.args.get("q") or "").strip()
    limit = parse_int_param(request.args.get("limit"), default=40, min_val=1, max_val=100)
    proj = {
        "_id": 0,
        "id": 1,
        "target": 1,
        "target_type": 1,
        "secondary_hint": 1,
        "created_at": 1,
        "updated_at": 1,
        "elapsed_seconds": 1,
        "tags": 1,
        "linked_case_id": 1,
        "manual_artifacts": 1,
        "correlation.risk_score": 1,
        "correlation.risk_level": 1,
        "correlation.entities.accounts_total": 1,
        "correlation.entities.cves_total": 1,
        "correlation.entities.breaches": 1,
        "correlation.sources_mode.mode": 1,
        "correlation.sources_mode.api_keys_active": 1,
        "graph.node_count": 1,
        "graph.edge_count": 1,
    }
    filt = {}
    if q:
        rx = {"$regex": re.escape(q[:120]), "$options": "i"}
        filt["$or"] = [
            {"target": rx},
            {"target_type": rx},
            {"secondary_hint": rx},
            {"tags": rx},
        ]
    docs = list(data_db["unified_profiles"].find(filt, proj).sort("updated_at", -1).limit(limit))
    for d in docs:
        d["artifacts_count"] = len(d.pop("manual_artifacts", None) or [])
    docs.sort(key=lambda d: d.get("updated_at") or d.get("created_at") or "", reverse=True)
    return jsonify({"profiles": docs}), 200


@app.route("/api/profiler/profiles/<profile_id>", methods=["GET"])
@require_auth
def api_profiler_get(profile_id):
    doc = data_db["unified_profiles"].find_one({"id": profile_id}, {"_id": 0})
    if not doc:
        return jsonify({"error": "Profile not found"}), 404
    return jsonify({"status": "success", "profile": doc}), 200


@app.route("/api/profiler/profiles/<profile_id>", methods=["PATCH"])
@require_auth
def api_profiler_update(profile_id):
    """Update analyst notes, tags, or manual artifacts on an existing saved profile."""
    doc = data_db["unified_profiles"].find_one({"id": profile_id}, {"_id": 0})
    if not doc:
        return jsonify({"error": "Profile not found"}), 404
    payload = _get_json_dict()
    api_keys = get_saved_keys()
    try:
        updated = apply_profile_updates(
            doc,
            notes=payload.get("notes") if "notes" in payload else None,
            tags=payload.get("tags") if "tags" in payload else None,
            add_artifact=payload.get("add_artifact"),
            remove_artifact_id=payload.get("remove_artifact_id"),
            api_keys=api_keys,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    data_db["unified_profiles"].replace_one({"id": profile_id}, dict(updated))

    # Sync added/removed artifacts and updated notes/tags into linked Graph Case if it exists
    linked_cid = updated.get("linked_case_id")
    if linked_cid:
        g = updated.get("graph") or {}
        sync_graph_into_case(
            data_db["graph_cases"],
            linked_cid,
            g.get("nodes") or [],
            g.get("edges") or [],
            prune_prefix="artifact-",
            metadata_patch={
                "notes": updated.get("notes"),
                "tags": updated.get("tags"),
            },
        )

    return jsonify({"status": "success", "profile": updated}), 200


@app.route("/api/profiler/profiles/<profile_id>/enrich", methods=["POST"])
@require_auth
def api_profiler_enrich(profile_id):
    """Add a new live clue (username, email, domain, IP, CVE, hash) to an existing saved profile."""
    doc = data_db["unified_profiles"].find_one({"id": profile_id}, {"_id": 0})
    if not doc:
        return jsonify({"error": "Profile not found"}), 404
    payload = _get_json_dict()
    clue = str(payload.get("clue") or payload.get("target") or "").strip()
    if not clue:
        return jsonify({"error": "clue is required"}), 400

    api_keys = get_saved_keys()
    try:
        updated, stage_entry = asyncio.run(
            enrich_existing_profile_async(doc, clue, api_keys=api_keys)
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("Profile enrichment", exc)

    data_db["unified_profiles"].replace_one({"id": profile_id}, dict(updated))

    # Auto-sync newly discovered nodes/edges into linked Graph Case if present
    linked_cid = updated.get("linked_case_id")
    if linked_cid:
        g = updated.get("graph") or {}
        trail_step = {
            "time": (updated.get("updated_at") or "")[11:19],
            "action": stage_entry.get("stage", "enrich"),
            "target": stage_entry.get("target", clue),
            "summary": stage_entry.get("summary", ""),
        }
        sync_graph_into_case(
            data_db["graph_cases"],
            linked_cid,
            g.get("nodes") or [],
            g.get("edges") or [],
            new_trail=[trail_step],
        )

    return jsonify({"status": "success", "profile": updated, "stage": stage_entry}), 200


@app.route("/api/profiler/profiles/<profile_id>", methods=["DELETE"])
@require_auth
def api_profiler_delete(profile_id):
    res = data_db["unified_profiles"].delete_one({"id": profile_id})
    if not res.deleted_count:
        return jsonify({"error": "Profile not found"}), 404
    return jsonify({"status": "deleted", "id": profile_id}), 200


@app.route("/api/profiler/profiles/<profile_id>/report", methods=["GET"])
@require_auth
def api_profiler_report(profile_id):
    doc = data_db["unified_profiles"].find_one({"id": profile_id}, {"_id": 0})
    if not doc:
        return jsonify({"error": "Profile not found"}), 404
    html_theme = (request.args.get("theme") or "light").strip().lower()
    tlp = sanitize_tlp(request.args.get("tlp"))
    return Response(
        render_profile_html(doc, theme=html_theme, tlp=tlp),
        mimetype="text/html; charset=utf-8",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src https: data:;",
        },
    )


@app.route("/api/profiler/profiles/<profile_id>/create-case", methods=["POST"])
@require_auth
def api_profiler_create_case(profile_id):
    """Promote or sync a Unified Target Profile into its persistent Investigation Graph Case."""
    doc = data_db["unified_profiles"].find_one({"id": profile_id}, {"_id": 0})
    if not doc:
        return jsonify({"error": "Profile not found"}), 404

    corr = doc.get("correlation") or {}
    g = doc.get("graph") or {}
    nodes = [{"data": n} for n in (g.get("nodes") or [])]
    edges = [{"data": e} for e in (g.get("edges") or [])]
    trail = [
        {"time": (doc.get("updated_at") or doc.get("created_at") or "")[11:19], "action": s.get("stage", "stage"), "target": s.get("target", ""), "summary": s.get("summary", "")}
        for s in (doc.get("stages") or [])
    ]

    # Reuse existing linked case if it still exists (merge any newly added profile nodes without overwriting positions)
    existing_cid = doc.get("linked_case_id")
    if existing_cid:
        synced = sync_graph_into_case(
            data_db["graph_cases"],
            existing_cid,
            nodes,
            edges,
            new_trail=trail,
        )
        if synced:
            return jsonify({"status": "success", "case": synced, "reused": True}), 200

    sev_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "CLEAN": "info"}
    sev = sev_map.get(str(corr.get("risk_level") or "").upper(), "medium")
    notes_lines = []
    if (doc.get("notes") or "").strip():
        notes_lines.extend(["Analyst Notes:", doc["notes"].strip(), ""])
    if doc.get("ai_assessment"):
        notes_lines.extend(["AI Assessment:", doc["ai_assessment"], ""])
    if corr.get("risk_factors"):
        notes_lines.append("Correlated Risk Factors:")
        for rf in corr["risk_factors"]:
            notes_lines.append(f"- [{rf['severity'].upper()}] {rf['title']}: {rf['detail']}")
        notes_lines.append("")
    if corr.get("recommendations"):
        notes_lines.append("Recommendations:")
        for rec in corr["recommendations"]:
            notes_lines.append(f"- {rec}")

    case_doc = create_case(
        data_db["graph_cases"],
        {
            "title": f"Profile: {doc.get('target')}",
            "description": f"Unified {doc.get('target_type')} profile ({corr.get('risk_level', 'CLEAN')} {corr.get('risk_score', 0)}/100)",
            "severity": sev,
            "status": "open",
            "tags": list(dict.fromkeys((doc.get("tags") or []) + [doc.get("target_type") or "osint", "unified-profile"])),
            "notes": "\n".join(notes_lines),
            "nodes": nodes,
            "edges": edges,
            "trail": trail,
            "source_profile_id": profile_id,
        },
    )
    data_db["unified_profiles"].update_one(
        {"id": profile_id},
        {"$set": {"linked_case_id": case_doc["id"]}},
    )
    return jsonify({"status": "success", "case": case_doc, "reused": False}), 201


@app.route("/api/ai/models", methods=["GET"])
@require_auth
def api_ai_models():
    """Return configured AI providers (OpenRouter, Gemini, Claude, OpenAI) and selectable models."""
    return jsonify(list_available_ai_models(get_saved_keys())), 200


@app.route("/api/ai/test", methods=["POST"])
@require_auth
def api_ai_test():
    """Verify the active AI provider/model with a tiny live completion."""
    payload = _get_json_dict()
    model = str(payload.get("model") or "").strip() or None
    keys = get_saved_keys()
    try:
        res = call_llm(
            system_prompt="Reply with exactly OK.",
            user_prompt="Health check",
            api_keys=keys,
            model=model,
            max_tokens=16,
            temperature=0.0,
        )
        return jsonify({
            "status": "ok",
            "provider": res["provider"],
            "model": res["model"],
            "reply": res["content"][:80],
        }), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("AI provider test", exc, status=502)


@app.route("/api/graph/ai-analyze", methods=["POST"])
@require_auth
def api_graph_ai_analyze():
    """Run AI Graph Analyst (Gemini, Claude, GPT, DeepSeek via OpenRouter or direct key) on the active graph."""
    payload = _get_json_dict()
    nodes = payload.get("nodes") if isinstance(payload.get("nodes"), list) else []
    edges = payload.get("edges") if isinstance(payload.get("edges"), list) else []
    case_title = str(payload.get("case_title") or "")
    notes = str(payload.get("notes") or "")
    model = str(payload.get("model") or "").strip() or None
    keys = get_saved_keys()
    try:
        analysis = analyze_graph_with_ai(
            nodes,
            edges,
            case_title=case_title,
            notes=notes,
            api_keys=keys,
            model=model,
        )
        return jsonify({"status": "success", "analysis": analysis}), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("AI graph analysis", exc, status=502)


@app.route("/api/profiler/profiles/<profile_id>/ai-analyze", methods=["POST"])
@require_auth
def api_profiler_ai_analyze(profile_id):
    """Run or refresh the AI Analyst Assessment on an existing saved profile with any chosen model."""
    doc = data_db["unified_profiles"].find_one({"id": profile_id}, {"_id": 0})
    if not doc:
        return jsonify({"error": "Profile not found"}), 404
    payload = _get_json_dict()
    model = str(payload.get("model") or "").strip() or None
    keys = get_saved_keys()
    try:
        res = analyze_profile_with_ai(
            doc["target"],
            doc["target_type"],
            doc.get("correlation") or {},
            notes=doc.get("notes") or "",
            manual_artifacts=doc.get("manual_artifacts") or [],
            api_keys=keys,
            model=model,
            raise_on_error=True,
        )
        if not res:
            return jsonify({"error": "No AI provider configured. Add an OpenRouter, Gemini, Claude, or OpenAI key in Settings."}), 400
        updated = dict(doc)
        updated["ai_assessment"] = res["summary"]
        updated["ai_model_used"] = f"{res['provider']}:{res['model']}"
        updated["updated_at"] = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        data_db["unified_profiles"].replace_one({"id": profile_id}, dict(updated))
        return jsonify({"status": "success", "profile": updated, "ai": res}), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return _internal_error("AI profile analysis", exc, status=502)


@app.route("/api/health", methods=["GET"])
def health_check():
    try:
        client.admin.command("ping")
        return jsonify({"status": "ok", "database": "connected"}), 200
    except Exception:
        return jsonify({"status": "degraded", "database": "disconnected"}), 503


# -----------------------------
# Initialize default user on startup
# -----------------------------
ensure_default_user()

# -----------------------------
# Run Server
# -----------------------------
if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=5000, debug=debug_mode)
