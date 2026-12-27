#!/usr/bin/env python3
"""Automated End-to-End Smoke Test Suite for a live ShadowHorn Docker stack.

Verifies health, auth, all 12 data collectors, recon endpoints, unified
profiler CRUD + graph case promotion, and AI model discovery while ensuring
zero raw Python tracebacks or permission errors ever leak to the UI.

Usage:
  python backend/scripts/smoke_e2e.py --url http://localhost:8080 --username kali --password kali
  docker compose exec backend python scripts/smoke_e2e.py --url http://127.0.0.1:5000 --username admin --password ...
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


BAD_FRAGMENTS = (
    "Traceback (most recent call last)",
    "Permission denied",
    "[Errno 13]",
    "AttributeError:",
    "KeyError:",
    "TypeError:",
)


def http_json(
    base_url: str,
    path: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    token: Optional[str] = None,
    timeout: int = 90,
) -> Tuple[int, Any, str]:
    url = f"{base_url.rstrip('/')}{path}"
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw), raw
            except json.JSONDecodeError:
                return resp.status, None, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        return exc.code, parsed, raw


def check_clean_body(raw: str) -> Optional[str]:
    for frag in BAD_FRAGMENTS:
        if frag in raw:
            return f"Leaked forbidden error fragment: {frag!r}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="ShadowHorn live Docker E2E smoke test suite")
    parser.add_argument("--url", default="http://localhost:8080", help="Base URL of ShadowHorn UI or API")
    parser.add_argument("--username", default="kali", help="Login username")
    parser.add_argument("--password", default="kali", help="Login password")
    parser.add_argument("--skip-slow", action="store_true", help="Skip 454-site full Username Hunter sweep")
    args = parser.parse_args()

    results: List[Tuple[str, bool, str, float]] = []

    def record(name: str, ok: bool, detail: str, elapsed: float) -> None:
        results.append((name, ok, detail, elapsed))
        badge = "PASS" if ok else "FAIL"
        print(f"[{badge}] {name:<34} ({elapsed:5.2f}s) {detail}")

    # 1. Health check
    t0 = time.monotonic()
    code, body, raw = http_json(args.url, "/api/health")
    ok = code == 200 and isinstance(body, dict) and body.get("status") == "ok" and body.get("database") == "connected"
    record("GET /api/health", ok, f"http={code} db={body.get('database') if isinstance(body, dict) else '?'}", time.monotonic() - t0)
    if not ok:
        print("Aborting: backend health check failed.")
        return 1

    # 2. Auth login
    t0 = time.monotonic()
    code, body, raw = http_json(
        args.url,
        "/api/auth/login",
        method="POST",
        payload={"username": args.username, "password": args.password},
    )
    token = body.get("token") if isinstance(body, dict) else None
    ok = code == 200 and bool(token)
    record("POST /api/auth/login", ok, f"http={code}", time.monotonic() - t0)
    if not ok:
        print(f"Aborting: login failed ({raw[:200]}).")
        return 1

    # 3. Individual collector smoke tests via /api/collect-profile
    collector_cases = [
        ("Search Engines", {"fullname": "Linus Torvalds", "platforms": ["Search Engines"]}),
        ("GitHub", {"username": "torvalds", "platforms": ["GitHub"]}),
        ("Reddit", {"username": "spez", "platforms": ["Reddit"]}),
        ("StackOverflow", {"username": "jonskeet", "platforms": ["StackOverflow"]}),
        ("Email Intel", {"email": "security@github.com", "platforms": ["Email Intel"]}),
        ("Domain Recon", {"domain": "scanme.nmap.org", "platforms": ["Domain Recon"]}),
        ("Compromise Check", {"username": "torvalds", "platforms": ["Compromise Check"]}),
        ("Medium", {"username": "ev", "platforms": ["Medium"]}),
        ("Snapchat", {"username": "snapchat", "platforms": ["Snapchat"]}),
        ("Twitter (optional key)", {"username": "jack", "platforms": ["Twitter"]}),
        ("BreachDirectory (optional key)", {"email": "test@example.com", "platforms": ["BreachDirectory"]}),
    ]
    if not args.skip_slow:
        collector_cases.insert(0, ("Username Hunter (454 sites)", {"username": "torvalds", "platforms": ["Username Hunter"]}))

    for label, payload in collector_cases:
        plat_key = payload["platforms"][0]
        t0 = time.monotonic()
        code, body, raw = http_json(args.url, "/api/collect-profile", method="POST", payload=payload, token=token, timeout=120)
        leak = check_clean_body(raw)
        pdata = (body.get("results") or {}).get(plat_key) if isinstance(body, dict) else None
        ok = code == 200 and isinstance(pdata, dict) and leak is None
        detail = leak or f"http={code} status={pdata.get('status', 'ok') if isinstance(pdata, dict) else 'missing'}"
        if plat_key == "Username Hunter" and isinstance(pdata, dict):
            found = pdata.get("total_found", 0)
            checked = pdata.get("total_checked", 0)
            ok = ok and checked >= 400 and found >= 10
            detail += f" found={found}/{checked}"
        elif plat_key == "Search Engines" and isinstance(pdata, dict):
            detail += f" hits={pdata.get('total_results', 0)} sources={','.join(pdata.get('sources_used') or [])}"
        elif plat_key == "Domain Recon" and isinstance(pdata, dict):
            detail += f" ips={len((pdata.get('summary') or {}).get('resolved_ips') or [])}"
        record(f"Collector: {label}", ok, detail, time.monotonic() - t0)

    # 4. List identifiers & AI models
    for ep in ("/api/list-identifiers", "/api/ai/models", "/api/osint/username-sites"):
        t0 = time.monotonic()
        code, body, raw = http_json(args.url, ep, token=token)
        leak = check_clean_body(raw)
        ok = code == 200 and isinstance(body, (dict, list)) and leak is None
        record(f"GET {ep}", ok, leak or f"http={code}", time.monotonic() - t0)

    # 5. Unified Profiler -> PATCH -> Promote Case -> Cleanup
    created_profile_id = None
    created_case_id = None
    try:
        t0 = time.monotonic()
        code, body, raw = http_json(
            args.url,
            "/api/profiler/run",
            method="POST",
            payload={"target": "scanme.nmap.org", "target_type": "domain"},
            token=token,
            timeout=120,
        )
        leak = check_clean_body(raw)
        prof = body.get("profile") if isinstance(body, dict) else None
        created_profile_id = prof.get("id") if isinstance(prof, dict) else None
        ok = code in (200, 201) and bool(created_profile_id) and leak is None
        record("POST /api/profiler/run (domain)", ok, leak or f"http={code} id={created_profile_id}", time.monotonic() - t0)

        if created_profile_id:
            t0 = time.monotonic()
            code, body, raw = http_json(
                args.url,
                f"/api/profiler/profiles/{created_profile_id}",
                method="PATCH",
                payload={"notes": "Automated smoke test note", "tags": ["smoke-test"]},
                token=token,
            )
            ok = code == 200 and check_clean_body(raw) is None
            record("PATCH /api/profiler/profiles/:id", ok, f"http={code}", time.monotonic() - t0)

            t0 = time.monotonic()
            code, body, raw = http_json(
                args.url,
                f"/api/profiler/profiles/{created_profile_id}/create-case",
                method="POST",
                payload={},
                token=token,
            )
            case_obj = body.get("case") if isinstance(body, dict) else None
            created_case_id = case_obj.get("id") if isinstance(case_obj, dict) else None
            ok = code in (200, 201) and bool(created_case_id) and check_clean_body(raw) is None
            record("POST profiler -> create-case", ok, f"http={code} case={created_case_id}", time.monotonic() - t0)
    finally:
        if created_case_id:
            http_json(args.url, f"/api/cases/{created_case_id}", method="DELETE", token=token)
        if created_profile_id:
            http_json(args.url, f"/api/profiler/profiles/{created_profile_id}", method="DELETE", token=token)

    passed = sum(1 for _, ok, _, _ in results if ok)
    total = len(results)
    print(f"\nSummary: {passed}/{total} smoke checks passed.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
