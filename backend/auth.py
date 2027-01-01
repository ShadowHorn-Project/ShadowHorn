import os
import sys
import base64
import hashlib
import hmac
import json
import logging
import time
import secrets
import threading
from collections import defaultdict
from functools import wraps
from flask import request, jsonify, g
from db import get_mongo_client

logger = logging.getLogger(__name__)

_WEAK_JWT_SECRETS = {
    "",
    "change-me-in-production",
    "shadowhorn-secret-change-in-production",
    "your-random-secret-here",
}
MIN_JWT_SECRET_LEN = 32
_cached_jwt_secret: str | None = None
TOKEN_EXPIRY = 86400  # 24 hours

PBKDF2_ITERATIONS = 600_000
LEGACY_PBKDF2_ITERATIONS = 100_000
_DUMMY_PASSWORD_HASH = (
    f"pbkdf2:{PBKDF2_ITERATIONS}$00000000000000000000000000000000$"
    + "0" * 64
)

DEFAULT_USERNAME = "shadowhorn"
DEFAULT_PASSWORD = "ShadowHorn@2026"

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")

# Endpoints that remain accessible while a user must rotate the default password.
_PASSWORD_CHANGE_EXEMPT_PATHS = {
    "/api/auth/change-password",
    "/api/auth/verify",
    "/api/auth/logout",
}

# Sliding-window login rate limiting (protects against online password guessing).
_LOGIN_WINDOW_SECONDS = 300
_LOGIN_MAX_PER_ACCOUNT = 10
_LOGIN_MAX_PER_IP = 30
_login_lock = threading.Lock()
_failed_by_account: dict[tuple[str, str], list[float]] = defaultdict(list)
_failed_by_ip: dict[str, list[float]] = defaultdict(list)


def _reset_login_rate_limits() -> None:
    """Clear in-memory login rate-limit buckets (used in tests)."""
    with _login_lock:
        _failed_by_account.clear()
        _failed_by_ip.clear()


def _client_ip() -> str:
    fwd = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return fwd or request.remote_addr or "unknown"


def _check_login_rate_limit(ip: str, username: str) -> int:
    """Return Retry-After seconds if rate-limited, or 0 if allowed."""
    now = time.monotonic()
    cutoff = now - _LOGIN_WINDOW_SECONDS
    acct_key = (ip, username.lower())
    with _login_lock:
        acct_hits = [t for t in _failed_by_account[acct_key] if t > cutoff]
        _failed_by_account[acct_key] = acct_hits
        ip_hits = [t for t in _failed_by_ip[ip] if t > cutoff]
        _failed_by_ip[ip] = ip_hits

        if len(acct_hits) >= _LOGIN_MAX_PER_ACCOUNT:
            return max(1, int(_LOGIN_WINDOW_SECONDS - (now - acct_hits[0])))
        if len(ip_hits) >= _LOGIN_MAX_PER_IP:
            return max(1, int(_LOGIN_WINDOW_SECONDS - (now - ip_hits[0])))
    return 0


def _record_login_failure(ip: str, username: str) -> None:
    now = time.monotonic()
    with _login_lock:
        _failed_by_account[(ip, username.lower())].append(now)
        _failed_by_ip[ip].append(now)


def _clear_login_failures(ip: str, username: str) -> None:
    with _login_lock:
        _failed_by_account.pop((ip, username.lower()), None)


def _get_mongo_client():
    return get_mongo_client(MONGO_URI)


def get_jwt_secret() -> str:
    """Return the active JWT signing secret.

    Uses JWT_SECRET when set to a non-placeholder value of >= 32 characters;
    otherwise generates and persists a 256-bit secret in MongoDB so all
    Gunicorn workers agree on the same key across requests and restarts.
    """
    global _cached_jwt_secret
    if _cached_jwt_secret is not None:
        return _cached_jwt_secret

    env_secret = (os.environ.get("JWT_SECRET") or "").strip()
    if env_secret not in _WEAK_JWT_SECRETS and len(env_secret) >= MIN_JWT_SECRET_LEN:
        _cached_jwt_secret = env_secret
        return _cached_jwt_secret
    if env_secret and (env_secret in _WEAK_JWT_SECRETS or len(env_secret) < MIN_JWT_SECRET_LEN):
        logger.warning(
            "Ignoring weak or placeholder JWT_SECRET (<%d chars); using persisted 256-bit secret instead.",
            MIN_JWT_SECRET_LEN,
        )

    try:
        config_coll = _get_mongo_client()["settings_db"]["app_config"]
        doc = config_coll.find_one({"_id": "jwt_secret"})
        if doc and doc.get("value") and len(str(doc["value"])) >= MIN_JWT_SECRET_LEN:
            _cached_jwt_secret = str(doc["value"])
            return _cached_jwt_secret

        generated = secrets.token_hex(32)
        try:
            config_coll.insert_one({"_id": "jwt_secret", "value": generated})
            _cached_jwt_secret = generated
        except Exception:
            # Another worker inserted concurrently; read back the winning value.
            doc = config_coll.find_one({"_id": "jwt_secret"})
            if doc and doc.get("value"):
                _cached_jwt_secret = str(doc["value"])
            else:
                raise
        return _cached_jwt_secret
    except Exception as exc:
        raise RuntimeError(
            "Unable to initialize JWT secret from MongoDB; refusing to use an ephemeral per-worker secret."
        ) from exc


def get_auth_collection():
    client = _get_mongo_client()
    db = client["settings_db"]
    return db["users"]


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2:{iterations}${salt}${h.hex()}"


def _is_legacy_hash(stored: str) -> bool:
    return isinstance(stored, str) and not stored.startswith("pbkdf2:")


def verify_password(password: str, stored: str) -> bool:
    try:
        if not isinstance(password, str) or not isinstance(stored, str):
            return False
        if stored.startswith("pbkdf2:"):
            meta, salt, h = stored.split("$", 2)
            iterations = int(meta.split(":", 1)[1])
            if iterations < 10_000 or iterations > 5_000_000:
                return False
        else:
            salt, h = stored.split("$", 1)
            iterations = LEGACY_PBKDF2_ITERATIONS
        computed = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations
        )
        return hmac.compare_digest(computed.hex(), h)
    except (ValueError, AttributeError):
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _sign(signing_input: str) -> str:
    sig = hmac.new(
        get_jwt_secret().encode(), signing_input.encode(), hashlib.sha256
    ).digest()
    return _b64url_encode(sig)


def create_token(
    username: str, must_change: bool = False, token_version: int = 0
) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": username,
        "iat": int(time.time()),
        "exp": int(time.time()) + TOKEN_EXPIRY,
        "must_change_password": bool(must_change),
        "ver": int(token_version),
    }
    h_enc = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p_enc = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h_enc}.{p_enc}"
    signature = _sign(signing_input)
    return f"{signing_input}.{signature}"


def decode_token(token: str) -> dict | None:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None

        signing_input = f"{parts[0]}.{parts[1]}"
        expected_sig = _sign(signing_input)

        if not hmac.compare_digest(parts[2], expected_sig):
            return None

        payload_raw = _b64url_decode(parts[1])
        payload = json.loads(payload_raw)
        if not isinstance(payload, dict):
            return None

        if payload.get("exp", 0) < time.time():
            return None

        return payload
    except Exception:
        return None


def get_initial_password() -> str:
    """Return the initial admin password for first-time database seeding.

    Honors SHADOWHORN_INIT_PASSWORD when provided (e.g., generated per-install
    by the ShadowHorn CLI) and falls back to DEFAULT_PASSWORD for raw compose
    deployments.
    """
    env_pw = (os.environ.get("SHADOWHORN_INIT_PASSWORD") or "").strip()
    return env_pw if env_pw else DEFAULT_PASSWORD


def _print_initial_credentials_banner(username: str, password: str, from_env: bool) -> None:
    """Print a clean, ASCII-safe one-time initial credentials banner to stdout."""
    source_note = (
        "SHADOWHORN_INIT_PASSWORD (CLI users: run `shadowhorn creds --reveal` anytime)"
        if from_env
        else "default initial password (override via SHADOWHORN_INIT_PASSWORD)"
    )
    lines = [
        "",
        "============================================================",
        "  ShadowHorn First-Time Setup — Initial Admin Credentials",
        "============================================================",
        f"  Username : {username}",
        f"  Password : {password}",
        f"  Source   : {source_note}",
        "  Note     : Password rotation is required on first login.",
        "             This message is printed once on initial setup",
        "             and will not appear on subsequent restarts.",
        "============================================================",
        "",
    ]
    print("\n".join(lines), file=sys.stdout, flush=True)


def ensure_default_user():
    """Create default user if no users exist in the database."""
    coll = get_auth_collection()
    coll.create_index("username", unique=True)
    if coll.count_documents({}) == 0:
        env_pw = (os.environ.get("SHADOWHORN_INIT_PASSWORD") or "").strip()
        initial_pw = env_pw if env_pw else DEFAULT_PASSWORD
        try:
            coll.insert_one({
                "username": DEFAULT_USERNAME,
                "password": hash_password(initial_pw),
                "must_change_password": True,
                "token_version": 0,
                "created_at": int(time.time()),
            })
        except Exception:
            # Another Gunicorn worker already seeded the user concurrently.
            return
        _print_initial_credentials_banner(DEFAULT_USERNAME, initial_pw, from_env=bool(env_pw))


def reset_user_password(username: str, new_password: str, must_change: bool = True) -> bool:
    """Reset or create an admin user's password and revoke all existing tokens."""
    if not username or len(new_password) < 4:
        raise ValueError("Username required and password must be at least 4 characters")
    coll = get_auth_collection()
    coll.create_index("username", unique=True)
    coll.update_one(
        {"username": username},
        {
            "$set": {
                "password": hash_password(new_password),
                "must_change_password": bool(must_change),
            },
            "$inc": {"token_version": 1},
            "$setOnInsert": {
                "username": username,
                "created_at": int(time.time()),
            },
        },
        upsert=True,
    )
    return True


def require_auth(f):
    """Decorator to protect routes with server-verified JWT authentication."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Authentication required"}), 401

        token = auth_header[7:]
        payload = decode_token(token)
        if not payload or not isinstance(payload.get("sub"), str):
            return jsonify({"error": "Invalid or expired token"}), 401

        username = payload["sub"]
        try:
            user = get_auth_collection().find_one(
                {"username": username},
                {"token_version": 1, "must_change_password": 1},
            )
        except Exception:
            logger.exception("Auth lookup failed for user=%s", username)
            return jsonify({"error": "Authentication service unavailable"}), 503

        if not user:
            return jsonify({"error": "Invalid or revoked token"}), 401

        db_ver = int(user.get("token_version") or 0)
        tok_ver = int(payload.get("ver") or 0)
        if tok_ver != db_ver:
            return jsonify({"error": "Session has been revoked; please sign in again"}), 401

        g.current_user = username
        g.token_version = db_ver
        g.must_change_password = bool(
            user.get("must_change_password", False) or payload.get("must_change_password", False)
        )

        if g.must_change_password and request.path not in _PASSWORD_CHANGE_EXEMPT_PATHS:
            return jsonify({
                "error": "Password change required before accessing this endpoint",
                "must_change_password": True,
            }), 403

        return f(*args, **kwargs)
    return decorated


def register_auth_routes(app):
    """Register authentication endpoints on the Flask app."""

    @app.route("/api/auth/login", methods=["POST"])
    def auth_login():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON request body"}), 400
        raw_user = data.get("username")
        raw_pass = data.get("password")
        username = raw_user.strip() if isinstance(raw_user, str) else ""
        password = raw_pass if isinstance(raw_pass, str) else ""

        if not username or not password:
            return jsonify({"error": "Username and password required"}), 400

        ip = _client_ip()
        retry_after = _check_login_rate_limit(ip, username)
        if retry_after > 0:
            logger.warning("Rate-limited login attempt for user=%s ip=%s", username, ip)
            resp = jsonify({
                "error": f"Too many failed login attempts. Try again in {retry_after}s.",
                "retry_after": retry_after,
            })
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        coll = get_auth_collection()
        user = coll.find_one({"username": username})

        if not user:
            # Equalize timing with a real PBKDF2 run to prevent username enumeration.
            verify_password(password, _DUMMY_PASSWORD_HASH)
            _record_login_failure(ip, username)
            logger.warning("Failed login attempt for unknown user=%s ip=%s", username, ip)
            return jsonify({"error": "Invalid credentials"}), 401

        if not verify_password(password, user.get("password", "")):
            _record_login_failure(ip, username)
            logger.warning("Failed login attempt for user=%s ip=%s", username, ip)
            return jsonify({"error": "Invalid credentials"}), 401

        _clear_login_failures(ip, username)

        # Transparently upgrade legacy 100k PBKDF2 hashes to 600k iterations.
        if _is_legacy_hash(user.get("password", "")):
            try:
                coll.update_one(
                    {"username": username},
                    {"$set": {"password": hash_password(password)}},
                )
            except Exception:
                pass

        must_change = bool(user.get("must_change_password", False))
        token_ver = int(user.get("token_version") or 0)
        token = create_token(username, must_change=must_change, token_version=token_ver)

        return jsonify({
            "token": token,
            "username": username,
            "must_change_password": must_change,
        }), 200

    @app.route("/api/auth/change-password", methods=["POST"])
    @require_auth
    def auth_change_password():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON request body"}), 400
        current_password = data.get("current_password") if isinstance(data.get("current_password"), str) else ""
        new_password = data.get("new_password") if isinstance(data.get("new_password"), str) else ""

        if not current_password or not new_password:
            return jsonify({"error": "Current and new password required"}), 400

        if len(new_password) < 4:
            return jsonify({"error": "New password must be at least 4 characters"}), 400

        if new_password == current_password:
            return jsonify({"error": "New password must differ from the current password"}), 400

        if new_password == DEFAULT_PASSWORD:
            return jsonify({"error": "Cannot reuse the default initial password"}), 400

        coll = get_auth_collection()
        user = coll.find_one({"username": g.current_user})

        if not user or not verify_password(current_password, user.get("password", "")):
            return jsonify({"error": "Current password is incorrect"}), 401

        new_ver = int(user.get("token_version") or 0) + 1
        coll.update_one(
            {"username": g.current_user},
            {"$set": {
                "password": hash_password(new_password),
                "must_change_password": False,
                "token_version": new_ver,
            }}
        )

        token = create_token(g.current_user, must_change=False, token_version=new_ver)
        return jsonify({
            "message": "Password changed successfully",
            "token": token,
        }), 200

    @app.route("/api/auth/logout", methods=["POST"])
    @require_auth
    def auth_logout():
        coll = get_auth_collection()
        coll.update_one(
            {"username": g.current_user},
            {"$inc": {"token_version": 1}},
        )
        return jsonify({"message": "Logged out and session revoked"}), 200

    @app.route("/api/auth/verify", methods=["GET"])
    @require_auth
    def auth_verify():
        return jsonify({
            "valid": True,
            "username": g.current_user,
            "must_change_password": g.must_change_password,
        }), 200
