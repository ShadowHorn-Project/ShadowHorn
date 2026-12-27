"""Resilient storage helpers for OSINT collector JSON caches.

Never raises on read-only bind mounts or non-root Docker volume ownership
mismatches — automatically falls back to /tmp/shadowhorn_osint_results.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

DEFAULT_RESULTS_DIR = "osint_results"
FALLBACK_RESULTS_DIR = os.path.join(tempfile.gettempdir(), "shadowhorn_osint_results")


def sanitize_filename_part(value: str, fallback: str = "query", max_len: int = 120) -> str:
    """Convert arbitrary target input into a safe single-segment filename token."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip())
    cleaned = cleaned.replace("..", "_").strip("._-")
    if not cleaned:
        return fallback
    return cleaned[:max_len]


def get_writable_results_dir(primary_dir: Optional[str] = None) -> Optional[Path]:
    """Return the first writable directory from [primary_dir, FALLBACK_RESULTS_DIR]."""
    candidates = [primary_dir or DEFAULT_RESULTS_DIR, FALLBACK_RESULTS_DIR]
    for raw_dir in candidates:
        if not raw_dir:
            continue
        path = Path(raw_dir)
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".write_probe"
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("ok")
            probe.unlink(missing_ok=True)
            return path
        except OSError as exc:
            logger.debug("Results dir %s is not writable: %s", path, exc)
    return None


def safe_write_json(
    filename: str,
    payload: Any,
    primary_dir: Optional[str] = None,
    cleanup_glob: Optional[str] = None,
    indent: int = 2,
) -> Optional[str]:
    """Write JSON payload safely to primary_dir or fallback temp dir.

    Returns the written path as a string, or None if no directory is writable.
    Never raises OSError/PermissionError.
    """
    candidates = [primary_dir or DEFAULT_RESULTS_DIR, FALLBACK_RESULTS_DIR]
    for raw_dir in candidates:
        if not raw_dir:
            continue
        out_dir = Path(raw_dir)
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            if cleanup_glob:
                for old_file in out_dir.glob(cleanup_glob):
                    try:
                        old_file.unlink()
                    except OSError:
                        pass
            target = out_dir / filename
            with open(target, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=indent, ensure_ascii=False, default=str)
            return str(target)
        except OSError as exc:
            logger.warning("Could not write OSINT cache to %s: %s", out_dir, exc)
    return None
