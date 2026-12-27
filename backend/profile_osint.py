#!/usr/bin/env python3
"""
Profile OSINT Collector (Flask + React Ready Version)
Delegates to DuckDuckGoOSINT resilient search (with public JSON API fallbacks)
and stores results safely without ever failing on read-only volumes.
"""

import asyncio
import logging
from datetime import datetime

from duckduckgo_collector import DuckDuckGoOSINT
from storage_utils import safe_write_json, sanitize_filename_part

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


class ProfileOSINT:
    def __init__(self, max_results=20):
        self.engine = DuckDuckGoOSINT(max_results=max_results)

    async def collect_osint_data(self, full_name, keywords=""):
        query = f"{full_name} {keywords}".strip()
        logger.info("Collecting Profile OSINT for: %s", query)
        search_data = await self.engine.search_web(query)
        payload = {
            "params": {"full_name": full_name, "keywords": keywords},
            "timestamp": datetime.now().isoformat(),
            **search_data,
        }
        raw_name = "_".join([full_name, keywords]) if keywords else full_name
        safe_name = sanitize_filename_part(raw_name, fallback="profile")
        filename = f'{safe_name}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
        filepath = safe_write_json(filename, payload)
        if filepath:
            payload["filepath"] = filepath
        return payload

    async def collect_osint(self, full_name, keywords=""):
        """Backward-compatible helper returning the saved filepath (or None)."""
        payload = await self.collect_osint_data(full_name, keywords)
        return payload.get("filepath")


def main():
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 profile_osint.py <full_name> [keywords]")
        sys.exit(1)

    full_name = sys.argv[1]
    keywords = sys.argv[2] if len(sys.argv) > 2 else ""

    tool = ProfileOSINT()
    payload = asyncio.run(tool.collect_osint_data(full_name, keywords))
    print(f"Saved ({payload['status']}, {payload['total_results']} results): {payload.get('filepath')}")


if __name__ == "__main__":
    main()
