import os
import sys
import hashlib
import unittest
from unittest.mock import MagicMock, patch

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from flask import Flask, jsonify
import auth
import db


class _FakeUsersColl:
    """Minimal in-memory Mongo collection for deterministic auth unit tests."""

    def __init__(self, docs=None):
        self.docs = {d["username"]: dict(d) for d in (docs or [])}

    def create_index(self, *args, **kwargs):
        return "username_1"

    def count_documents(self, flt):
        return len(self.docs)

    def insert_one(self, doc):
        if doc["username"] in self.docs:
            raise RuntimeError("E11000 duplicate key")
        self.docs[doc["username"]] = dict(doc)

    def find_one(self, flt, projection=None):
        u = self.docs.get(flt.get("username"))
        return dict(u) if u is not None else None

    def update_one(self, flt, update, upsert=False):
        uname = flt.get("username")
        doc = self.docs.get(uname)
        if doc is None:
            if not upsert:
                return
            doc = dict(update.get("$setOnInsert") or {})
            doc.setdefault("username", uname)
            self.docs[uname] = doc
        for k, v in (update.get("$set") or {}).items():
            doc[k] = v
        for k, v in (update.get("$inc") or {}).items():
            doc[k] = int(doc.get(k) or 0) + int(v)


class TestMongoPooling(unittest.TestCase):
    def setUp(self):
        db._clients.clear()

    def tearDown(self):
        db._clients.clear()

    @patch("db.MongoClient")
    def test_reuses_client_per_pid_and_uri(self, mock_client_cls):
        mock_client_cls.side_effect = [MagicMock(name="c1"), MagicMock(name="c2")]

        c1a = db.get_mongo_client("mongodb://host-a:27017/")
        c1b = db.get_mongo_client("mongodb://host-a:27017/")
        c2 = db.get_mongo_client("mongodb://host-b:27017/")

        self.assertIs(c1a, c1b)
        self.assertIsNot(c1a, c2)
        self.assertEqual(mock_client_cls.call_count, 2)


class TestAuthHardening(unittest.TestCase):
    def setUp(self):
        auth._cached_jwt_secret = None
        auth._reset_login_rate_limits()
        self.env_patch = patch.dict(os.environ, {"JWT_SECRET": "a" * 64})
        self.env_patch.start()

        self.fake_users = _FakeUsersColl([
            {
                "username": "shadowhorn",
                "password": auth.hash_password("InitialPass!1", iterations=10_000),
                "must_change_password": False,
                "token_version": 0,
            }
        ])
        self.coll_patch = patch("auth.get_auth_collection", return_value=self.fake_users)
        self.coll_patch.start()

        self.app = Flask(__name__)
        auth.register_auth_routes(self.app)

        @self.app.route("/api/protected", methods=["GET"])
        @auth.require_auth
        def protected():
            return jsonify({"ok": True}), 200

        self.client = self.app.test_client()

    def tearDown(self):
        self.coll_patch.stop()
        self.env_patch.stop()
        auth._cached_jwt_secret = None
        auth._reset_login_rate_limits()

    def test_password_hashing_and_legacy_verification(self):
        hashed = auth.hash_password("S3cur3!Passw0rd")
        self.assertTrue(hashed.startswith(f"pbkdf2:{auth.PBKDF2_ITERATIONS}$"))
        self.assertTrue(auth.verify_password("S3cur3!Passw0rd", hashed))
        self.assertFalse(auth.verify_password("wrong", hashed))
        self.assertFalse(auth.verify_password("anything", "malformed-hash"))

        # Legacy 100k format (<salt>$<hex>) remains verifiable
        salt = "0123456789abcdef0123456789abcdef"
        legacy_hex = hashlib.pbkdf2_hmac("sha256", b"LegacyPass!1", salt.encode(), 100_000).hex()
        legacy_stored = f"{salt}${legacy_hex}"
        self.assertTrue(auth._is_legacy_hash(legacy_stored))
        self.assertTrue(auth.verify_password("LegacyPass!1", legacy_stored))

    def test_token_roundtrip_and_tamper_rejection(self):
        token = auth.create_token("alice", must_change=False, token_version=3)
        payload = auth.decode_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["sub"], "alice")
        self.assertEqual(payload["ver"], 3)
        self.assertFalse(payload["must_change_password"])

        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        self.assertIsNone(auth.decode_token(tampered))

    def test_require_auth_blocks_unauthenticated(self):
        resp = self.client.get("/api/protected")
        self.assertEqual(resp.status_code, 401)

    def test_must_change_password_blocks_app_routes_but_allows_verify_and_logout(self):
        self.fake_users.docs["shadowhorn"]["must_change_password"] = True
        pending_token = auth.create_token("shadowhorn", must_change=True, token_version=0)
        headers = {"Authorization": f"Bearer {pending_token}"}

        resp = self.client.get("/api/protected", headers=headers)
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(resp.get_json()["must_change_password"])

        verify_resp = self.client.get("/api/auth/verify", headers=headers)
        self.assertEqual(verify_resp.status_code, 200)
        self.assertTrue(verify_resp.get_json()["must_change_password"])

        # Even if an older token claims must_change_password=False, DB flag enforces 403
        old_token = auth.create_token("shadowhorn", must_change=False, token_version=0)
        resp2 = self.client.get("/api/protected", headers={"Authorization": f"Bearer {old_token}"})
        self.assertEqual(resp2.status_code, 403)

    def test_active_token_accesses_protected_route(self):
        token = auth.create_token("shadowhorn", must_change=False, token_version=0)
        resp = self.client.get("/api/protected", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {"ok": True})

    def test_jwt_revocation_on_logout_change_password_and_reset(self):
        tok1 = auth.create_token("shadowhorn", must_change=False, token_version=0)
        hdr1 = {"Authorization": f"Bearer {tok1}"}
        self.assertEqual(self.client.get("/api/protected", headers=hdr1).status_code, 200)

        # Logout revokes tok1 server-side
        self.assertEqual(self.client.post("/api/auth/logout", headers=hdr1).status_code, 200)
        self.assertEqual(self.client.get("/api/protected", headers=hdr1).status_code, 401)

        # Fresh login succeeds with bumped version
        login_resp = self.client.post("/api/auth/login", json={"username": "shadowhorn", "password": "InitialPass!1"})
        self.assertEqual(login_resp.status_code, 200)
        tok2 = login_resp.get_json()["token"]
        hdr2 = {"Authorization": f"Bearer {tok2}"}
        self.assertEqual(self.client.get("/api/protected", headers=hdr2).status_code, 200)

        # Password change revokes tok2 and returns valid tok3
        chg = self.client.post(
            "/api/auth/change-password",
            headers=hdr2,
            json={"current_password": "InitialPass!1", "new_password": "RotatedPass!2"},
        )
        self.assertEqual(chg.status_code, 200)
        tok3 = chg.get_json()["token"]
        self.assertEqual(self.client.get("/api/protected", headers=hdr2).status_code, 401)
        self.assertEqual(self.client.get("/api/protected", headers={"Authorization": f"Bearer {tok3}"}).status_code, 200)

        # Admin reset revokes tok3
        auth.reset_user_password("shadowhorn", "AdminReset!3", must_change=True)
        self.assertEqual(self.client.get("/api/protected", headers={"Authorization": f"Bearer {tok3}"}).status_code, 401)

    def test_change_password_rejects_same_or_default_password(self):
        tok = auth.create_token("shadowhorn", must_change=False, token_version=0)
        hdr = {"Authorization": f"Bearer {tok}"}

        r_same = self.client.post(
            "/api/auth/change-password",
            headers=hdr,
            json={"current_password": "InitialPass!1", "new_password": "InitialPass!1"},
        )
        self.assertEqual(r_same.status_code, 400)

        r_def = self.client.post(
            "/api/auth/change-password",
            headers=hdr,
            json={"current_password": "InitialPass!1", "new_password": auth.DEFAULT_PASSWORD},
        )
        self.assertEqual(r_def.status_code, 400)

    def test_login_rate_limiting_and_non_dict_body(self):
        self.assertEqual(self.client.post("/api/auth/login", json=["not-a-dict"]).status_code, 400)

        with patch.object(auth, "_LOGIN_MAX_PER_ACCOUNT", 3):
            for _ in range(3):
                r = self.client.post("/api/auth/login", json={"username": "shadowhorn", "password": "wrong"})
                self.assertEqual(r.status_code, 401)
            blocked = self.client.post("/api/auth/login", json={"username": "shadowhorn", "password": "InitialPass!1"})
            self.assertEqual(blocked.status_code, 429)
            self.assertIn("Retry-After", blocked.headers)

    def test_placeholder_and_short_jwt_secrets_are_not_used(self):
        for weak in ("change-me-in-production", "your-random-secret-here", "short-secret-123"):
            auth._cached_jwt_secret = None
            fake_coll = MagicMock()
            fake_coll.find_one.return_value = None
            fake_client = {"settings_db": {"app_config": fake_coll}}

            with patch.dict(os.environ, {"JWT_SECRET": weak}):
                with patch("auth._get_mongo_client", return_value=fake_client):
                    secret = auth.get_jwt_secret()

            self.assertNotEqual(secret, weak)
            self.assertEqual(len(secret), 64)
            fake_coll.insert_one.assert_called_once()

    def test_jwt_secret_fails_closed_when_mongo_unavailable(self):
        auth._cached_jwt_secret = None
        with patch.dict(os.environ, {"JWT_SECRET": ""}):
            with patch("auth._get_mongo_client", side_effect=RuntimeError("mongo down")):
                with self.assertRaises(RuntimeError):
                    auth.get_jwt_secret()
        self.assertIsNone(auth._cached_jwt_secret)

    def test_initial_password_honors_env_and_falls_back(self):
        with patch.dict(os.environ, {"SHADOWHORN_INIT_PASSWORD": "UniquePass#2026!"}):
            self.assertEqual(auth.get_initial_password(), "UniquePass#2026!")

        with patch.dict(os.environ, {"SHADOWHORN_INIT_PASSWORD": "   "}):
            self.assertEqual(auth.get_initial_password(), auth.DEFAULT_PASSWORD)

    def test_ensure_default_user_uses_env_password(self):
        fake_coll = MagicMock()
        fake_coll.count_documents.return_value = 0

        import io
        buf = io.StringIO()
        with patch.dict(os.environ, {"SHADOWHORN_INIT_PASSWORD": "GenPass!987654"}):
            with patch("auth.get_auth_collection", return_value=fake_coll):
                with patch("sys.stdout", buf):
                    auth.ensure_default_user()

        fake_coll.insert_one.assert_called_once()
        inserted = fake_coll.insert_one.call_args[0][0]
        self.assertEqual(inserted["username"], auth.DEFAULT_USERNAME)
        self.assertTrue(inserted["must_change_password"])
        self.assertEqual(inserted["token_version"], 0)
        self.assertTrue(auth.verify_password("GenPass!987654", inserted["password"]))
        out = buf.getvalue()
        self.assertIn("ShadowHorn First-Time Setup", out)
        self.assertIn(auth.DEFAULT_USERNAME, out)
        self.assertIn("GenPass!987654", out)
        self.assertIn("shadowhorn creds --reveal", out)

    def test_ensure_default_user_silent_on_subsequent_restart(self):
        fake_coll = MagicMock()
        fake_coll.count_documents.return_value = 1

        import io
        buf = io.StringIO()
        with patch("auth.get_auth_collection", return_value=fake_coll):
            with patch("sys.stdout", buf):
                auth.ensure_default_user()

        fake_coll.insert_one.assert_not_called()
        self.assertEqual(buf.getvalue(), "")

    def test_ensure_default_user_silent_on_duplicate_worker_race(self):
        fake_coll = MagicMock()
        fake_coll.count_documents.return_value = 0
        fake_coll.insert_one.side_effect = RuntimeError("E11000 duplicate key")

        import io
        buf = io.StringIO()
        with patch("auth.get_auth_collection", return_value=fake_coll):
            with patch("sys.stdout", buf):
                auth.ensure_default_user()

        self.assertEqual(buf.getvalue(), "")

    def test_reset_user_password_upserts_and_validates(self):
        fake_coll = MagicMock()
        with patch("auth.get_auth_collection", return_value=fake_coll):
            self.assertTrue(auth.reset_user_password("shadowhorn", "NewPass!123456", must_change=True))

        fake_coll.update_one.assert_called_once()
        query, update = fake_coll.update_one.call_args[0]
        self.assertEqual(query, {"username": "shadowhorn"})
        self.assertTrue(auth.verify_password("NewPass!123456", update["$set"]["password"]))
        self.assertTrue(update["$set"]["must_change_password"])
        self.assertEqual(update["$inc"]["token_version"], 1)

        with patch("auth.get_auth_collection", return_value=fake_coll):
            self.assertTrue(auth.reset_user_password("kali", "kali", must_change=False))

        with self.assertRaises(ValueError):
            auth.reset_user_password("shadowhorn", "abc")


if __name__ == "__main__":
    unittest.main()
