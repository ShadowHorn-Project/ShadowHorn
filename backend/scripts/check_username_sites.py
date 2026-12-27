#!/usr/bin/env python3
"""
ShadowHorn Username Catalog Health & False-Positive Auditor

Validates backend/data/username_sites.json schema integrity, probes every site
against a guaranteed-nonexistent random username to detect false positives,
and verifies known-existing core accounts (e.g. torvalds, github).

Designed for both local verification and weekly GitHub Actions CI runs.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from username_hunter import hunt_username_async, load_sites  # noqa: E402

CORE_EXPECTED_FOR_TORVALDS = {"GitHub", "HackerNews", "Reddit", "Wikipedia"}


def validate_schema() -> list[str]:
    sites = load_sites()
    errors: list[str] = []
    seen_names: set[str] = set()
    seen_urls: set[str] = set()

    if len(sites) < 350:
        errors.append(f"Catalog has only {len(sites)} sites (expected >= 350)")

    for idx, s in enumerate(sites):
        name = (s.get("name") or "").strip()
        url = (s.get("url") or "").strip()
        mode = s.get("mode", "html")
        cat = (s.get("category") or "").strip()
        if not name:
            errors.append(f"Entry #{idx} missing name")
        elif name.lower() in seen_names:
            errors.append(f"Duplicate site name: {name}")
        else:
            seen_names.add(name.lower())

        if "{u}" not in url:
            errors.append(f"Site {name} url missing '{{u}}' placeholder: {url}")
        elif url.lower() in seen_urls:
            errors.append(f"Duplicate site url: {url}")
        else:
            seen_urls.add(url.lower())

        if mode not in ("html", "json_api"):
            errors.append(f"Site {name} invalid mode: {mode}")
        if mode == "json_api" and "{u}" not in (s.get("probe_url") or ""):
            errors.append(f"API site {name} missing '{{u}}' in probe_url")
        if not cat:
            errors.append(f"Site {name} missing category")

    return errors


async def run_live_audit(fake_user: str, real_user: str, concurrency: int) -> dict:
    fake_report = await hunt_username_async(fake_user, concurrency=concurrency)
    real_report = await hunt_username_async(real_user, concurrency=concurrency)

    false_positives = [
        {
            "site": p["site"],
            "category": p["category"],
            "url": p["url"],
            "confidence": p.get("confidence"),
            "verification": p.get("verification"),
            "status_code": p.get("status_code"),
        }
        for p in fake_report.get("found_profiles", [])
    ]

    real_found_names = {p["site"] for p in real_report.get("found_profiles", [])}
    missing_core = sorted(CORE_EXPECTED_FOR_TORVALDS - real_found_names) if real_user == "torvalds" else []

    return {
        "total_sites": fake_report.get("total_checked", 0),
        "fake_handle": fake_user,
        "fake_elapsed_seconds": fake_report.get("elapsed_seconds"),
        "false_positives_count": len(false_positives),
        "false_positives": false_positives,
        "real_handle": real_user,
        "real_elapsed_seconds": real_report.get("elapsed_seconds"),
        "real_found_count": real_report.get("total_found", 0),
        "real_found_sample": sorted(real_found_names)[:25],
        "missing_core_sites": missing_core,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit ShadowHorn username site signatures")
    parser.add_argument("--schema-only", action="store_true", help="Only validate JSON schema without network calls")
    parser.add_argument("--real-user", default="torvalds", help="Known-existing handle to verify core detection")
    parser.add_argument("--fake-user", default=f"sh_nonexistent_{secrets.token_hex(5)}", help="Guaranteed-nonexistent handle for false-positive testing")
    parser.add_argument("--concurrency", type=int, default=60, help="Concurrent HTTP probes")
    parser.add_argument("--max-fp", type=int, default=5, help="Maximum tolerated false positives before failing CI")
    parser.add_argument("--json-report", default="", help="Optional path to write full JSON audit report")
    args = parser.parse_args()

    schema_errors = validate_schema()
    if schema_errors:
        print("SCHEMA VALIDATION FAILED:")
        for e in schema_errors:
            print(f"  - {e}")
        return 1

    sites = load_sites()
    api_count = sum(1 for s in sites if s.get("mode") == "json_api")
    print(f"Schema OK: {len(sites)} sites ({api_count} JSON API-backed)")

    if args.schema_only:
        return 0

    report = asyncio.run(run_live_audit(args.fake_user, args.real_user, args.concurrency))
    print(f"Nonexistent probe ({report['fake_handle']}): {report['false_positives_count']} false positive(s) in {report['fake_elapsed_seconds']}s")
    for fp in report["false_positives"]:
        print(f"  [FP] {fp['site']} ({fp['verification']}/{fp['confidence']}): {fp['url']}")

    print(f"Real handle probe ({report['real_handle']}): {report['real_found_count']} accounts found in {report['real_elapsed_seconds']}s")
    if report["missing_core_sites"]:
        print(f"  [WARN] Missing core sites for {args.real_user}: {', '.join(report['missing_core_sites'])}")

    if args.json_report:
        out_path = Path(args.json_report)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote audit report to {out_path}")

    if report["false_positives_count"] > args.max_fp:
        print(f"FAIL: {report['false_positives_count']} false positives exceeded threshold ({args.max_fp})")
        return 1
    if len(report["missing_core_sites"]) >= 3:
        print(f"FAIL: too many core sites failed to detect {args.real_user}: {report['missing_core_sites']}")
        return 1

    print("HEALTH CHECK PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
