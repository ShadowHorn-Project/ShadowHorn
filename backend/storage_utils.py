"""Resilient storage helpers for OSINT collector JSON caches.

Never raises on read-only bind mounts or non-root Docker volume ownership
mismatches — automatically falls back to /tmp/shadowhorn_osint_results.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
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


def iter_results_dirs(primary_dir: Optional[str | Path] = None) -> list[Path]:
    """Return deduplicated results directories covering primary and fallback temp paths."""
    raw_dirs = [primary_dir or DEFAULT_RESULTS_DIR, FALLBACK_RESULTS_DIR]
    out: list[Path] = []
    seen: set[str] = set()
    for raw in raw_dirs:
        if not raw:
            continue
        p = Path(raw)
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def get_writable_results_dir(primary_dir: Optional[str] = None) -> Optional[Path]:
    """Return the first writable directory from [primary_dir, FALLBACK_RESULTS_DIR]."""
    candidates = [primary_dir or DEFAULT_RESULTS_DIR, FALLBACK_RESULTS_DIR]
    for raw_dir in candidates:
        if not raw_dir:
            continue
        path = Path(raw_dir)
        try:
            path.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=path,
                prefix=".write_probe_",
                delete=True,
            ) as fh:
                fh.write("ok")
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
    """Atomically write JSON payload safely to primary_dir or fallback temp dir.

    Serializes before touching disk, writes to a unique temp file and renames via
    os.replace(), and removes stale files matching cleanup_glob only AFTER the
    new file is safely in place. Never raises OSError/PermissionError.
    """
    serialized = json.dumps(payload, indent=indent, ensure_ascii=False, default=str)
    candidates = [primary_dir or DEFAULT_RESULTS_DIR, FALLBACK_RESULTS_DIR]
    for raw_dir in candidates:
        if not raw_dir:
            continue
        out_dir = Path(raw_dir)
        tmp_path: Optional[Path] = None
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            target = out_dir / filename
            tmp_path = out_dir / f".{filename}.{secrets.token_hex(6)}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(serialized)
            os.replace(str(tmp_path), str(target))
            tmp_path = None

            if cleanup_glob:
                try:
                    target_resolved = target.resolve()
                except OSError:
                    target_resolved = target
                for old_file in out_dir.glob(cleanup_glob):
                    try:
                        if old_file.resolve() == target_resolved:
                            continue
                        old_file.unlink()
                    except OSError:
                        pass
            return str(target)
        except OSError as exc:
            logger.warning("Could not write OSINT cache to %s: %s", out_dir, exc)
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
    return None
