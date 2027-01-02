#!/usr/bin/env python3
"""
Search Engine OSINT Collector (Flask + React Ready Version)
Uses DuckDuckGo HTML with automatic polite fallback to public JSON search APIs
(DuckDuckGo Instant Answer, Wikipedia Search, Hacker News Algolia, GitHub Search)
when DuckDuckGo throttles datacenter/headless IPs.

Usage: collect_osint_sync(query, keywords='')
"""

import asyncio
import logging
import os
import random
import re
import socket
from datetime import datetime
from urllib.parse import parse_qs, quote, urlparse

import aiohttp
from bs4 import BeautifulSoup

from storage_utils import safe_write_json, sanitize_filename_part

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)


class DuckDuckGoOSINT:
    def __init__(self, max_results=15):
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
        ]
        self.api_headers = {
            "User-Agent": "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-Project/ShadowHorn)",
            "Accept": "application/json",
        }
        self.max_results = max_results
        self.platforms = {
            "linkedin.com": "LinkedIn",
            "github.com": "GitHub",
            "medium.com": "Medium",
            "stackoverflow.com": "StackOverflow",
            "twitter.com": "Twitter",
            "x.com": "Twitter",
            "reddit.com": "Reddit",
            "wikipedia.org": "Wikipedia",
            "news.ycombinator.com": "HackerNews",
        }

    def get_headers(self):
        return {
            "User-Agent": random.choice(self.user_agents),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.8",
        }

    def _classify_platform(self, url: str) -> str:
        domain = urlparse(url).netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]
        for key, name in self.platforms.items():
            if domain == key or domain.endswith("." + key):
                return name
        return "Web"

    def extract_entities(self, text):
        entities = []
        entities += [
            {"text": e, "type": "EMAIL", "confidence": 0.95}
            for e in re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}", text)
        ]
        entities += [
            {"text": h, "type": "HANDLE", "confidence": 0.9}
            for h in re.findall(r"@\w{3,30}", text)
        ]
        entities += [
            {"text": u, "type": "URL", "confidence": 0.9}
            for u in re.findall(r"https?://[^\s]+", text)
        ]
        words = text.split()
        current = []
        stop_words = {
            "The", "And", "For", "With", "This", "That", "From", "Was", "Were",
            "How", "Use", "Otherwise", "Once", "After", "Not", "Learn", "Includes", "Guest",
        }
        for word in words:
            clean_word = re.sub(r"[^\w\s-]", "", word)
            if clean_word and len(clean_word) > 2 and clean_word[0].isupper() and clean_word not in stop_words:
                current.append(clean_word)
            else:
                if len(current) >= 2:
                    entities.append({"text": " ".join(current), "type": "NAME", "confidence": 0.85})
                current = []
        if len(current) >= 2:
            entities.append({"text": " ".join(current), "type": "NAME", "confidence": 0.85})
        return entities

    def _build_entry(self, title: str, url: str, snippet: str, query: str, source: str):
        clean_title = re.sub(r"\s+", " ", (title or "").strip())
        clean_snippet = re.sub(r"<[^>]+>", "", snippet or "")
        clean_snippet = re.sub(r"\s+", " ", clean_snippet).strip()
        platform = self._classify_platform(url)
        relevance = "high" if query.lower() in f"{clean_title} {clean_snippet}".lower() else "medium"
        return {
            "title": clean_title or url,
            "url": url,
            "platform": platform,
            "source": source,
            "snippet": clean_snippet[:400],
            "entities": self.extract_entities(f"{clean_title} {clean_snippet}"),
            "relevance": relevance,
        }

    async def fetch_duckduckgo_html(self, session: aiohttp.ClientSession, query: str):
        """Query DuckDuckGo HTML endpoint. Respects 202/429 challenges without retrying aggressively."""
        url = f"https://html.duckduckgo.com/html/?q={quote(query)}"
        results = []
        try:
            async with session.get(url, headers=self.get_headers()) as resp:
                if resp.status in (202, 403, 429):
                    logger.warning("DuckDuckGo HTML throttled request (HTTP %s)", resp.status)
                    return [], "rate_limited"
                if resp.status != 200:
                    logger.warning("DuckDuckGo HTML returned HTTP %s", resp.status)
                    return [], f"http_{resp.status}"
                html = await resp.text()
                lower_html = html.lower()
                if "anomaly-modal" in lower_html or "bots use duckduckgo" in lower_html:
                    logger.warning("DuckDuckGo HTML presented an anti-bot challenge; switching to public JSON APIs")
                    return [], "rate_limited"

                soup = BeautifulSoup(html, "html.parser")
                divs = soup.select("div.result")
                for div in divs[: self.max_results]:
                    link_tag = div.select_one("a.result__a")
                    snippet_tag = div.select_one("a.result__snippet")
                    if not link_tag:
                        continue
                    link = link_tag.get("href") or ""
                    if "duckduckgo.com/l/?uddg=" in link:
                        parsed = parse_qs(urlparse(link).query)
                        link = parsed.get("uddg", [link])[0]
                    if not link.startswith("http"):
                        continue
                    title = link_tag.get_text()
                    snippet = snippet_tag.get_text() if snippet_tag else ""
                    results.append(self._build_entry(title, link, snippet, query, "DuckDuckGo"))
                return results, "ok"
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            logger.warning("DuckDuckGo HTML network error: %s", exc)
            return [], "network_error"
        except Exception as exc:
            logger.error("DuckDuckGo HTML parse error: %s", exc)
            return [], "error"

    async def fetch_ddg_instant_answer(self, session: aiohttp.ClientSession, query: str):
        """Public DuckDuckGo Instant Answer JSON API (never HTML-scraped)."""
        url = f"https://api.duckduckgo.com/?q={quote(query)}&format=json&no_html=1&skip_disambig=1"
        results = []
        try:
            async with session.get(url, headers=self.api_headers) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                if data.get("AbstractURL") and data.get("AbstractText"):
                    results.append(
                        self._build_entry(
                            data.get("Heading") or query,
                            data["AbstractURL"],
                            data["AbstractText"],
                            query,
                            "DuckDuckGo Instant Answer",
                        )
                    )
                for topic in (data.get("RelatedTopics") or [])[:5]:
                    if isinstance(topic, dict) and topic.get("FirstURL") and topic.get("Text"):
                        results.append(
                            self._build_entry(
                                topic["Text"].split(" - ", 1)[0][:120],
                                topic["FirstURL"],
                                topic["Text"],
                                query,
                                "DuckDuckGo Instant Answer",
                            )
                        )
        except Exception as exc:
            logger.debug("DuckDuckGo Instant Answer error: %s", exc)
        return results

    async def fetch_wikipedia_search(self, session: aiohttp.ClientSession, query: str):
        """Public Wikipedia Search API for open-web biographical / org mentions."""
        url = (
            "https://en.wikipedia.org/w/api.php"
            f"?action=query&list=search&srsearch={quote(query)}&format=json&srlimit=4&utf8=1"
        )
        results = []
        try:
            async with session.get(url, headers=self.api_headers) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                for item in (data.get("query") or {}).get("search") or []:
                    title = item.get("title") or ""
                    if not title:
                        continue
                    wiki_url = f"https://en.wikipedia.org/wiki/{quote(title.replace(' ', '_'))}"
                    results.append(
                        self._build_entry(title, wiki_url, item.get("snippet") or "", query, "Wikipedia")
                    )
        except Exception as exc:
            logger.debug("Wikipedia search error: %s", exc)
        return results

    async def fetch_hackernews_mentions(self, session: aiohttp.ClientSession, query: str):
        """Public Hacker News Algolia Search API for tech/security mentions."""
        url = f"https://hn.algolia.com/api/v1/search?query={quote(query)}&hitsPerPage=6"
        results = []
        try:
            async with session.get(url, headers=self.api_headers) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                for hit in (data.get("hits") or [])[:6]:
                    title = hit.get("title") or hit.get("story_title") or ""
                    link = hit.get("url") or (
                        f"https://news.ycombinator.com/item?id={hit['objectID']}" if hit.get("objectID") else ""
                    )
                    if not link:
                        continue
                    snippet = hit.get("comment_text") or f"HN discussion by {hit.get('author', 'unknown')}"
                    results.append(self._build_entry(title or link, link, snippet, query, "Hacker News"))
        except Exception as exc:
            logger.debug("HN Algolia search error: %s", exc)
        return results

    async def fetch_duckduckgo(self, query: str):
        """Backward-compatible helper returning only the deduplicated list of search hits."""
        res = await self.search_web(query)
        return res["results"]

    async def search_web(self, query: str):
        """Run DuckDuckGo HTML search and supplement with keyless public JSON APIs when throttled."""
        sources_used = []
        notice = None
        results = []

        family = 0 if (os.environ.get("SHADOWHORN_IPV6") or "").strip().lower() in ("1", "true", "yes") else socket.AF_INET
        connector = aiohttp.TCPConnector(limit=15, family=family)
        timeout = aiohttp.ClientTimeout(total=12, sock_connect=5)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            ddg_hits, ddg_status = await self.fetch_duckduckgo_html(session, query)
            if ddg_hits:
                sources_used.append("DuckDuckGo")
                results.extend(ddg_hits)

            # Supplement via public JSON search APIs if DuckDuckGo HTML was throttled or returned few hits
            if ddg_status != "ok" or len(results) < 5:
                ia_hits, wiki_hits, hn_hits = await asyncio.gather(
                    self.fetch_ddg_instant_answer(session, query),
                    self.fetch_wikipedia_search(session, query),
                    self.fetch_hackernews_mentions(session, query),
                )
                if ia_hits:
                    sources_used.append("DuckDuckGo Instant Answer")
                    results.extend(ia_hits)
                if wiki_hits:
                    sources_used.append("Wikipedia")
                    results.extend(wiki_hits)
                if hn_hits:
                    sources_used.append("Hacker News")
                    results.extend(hn_hits)

                if ddg_status == "rate_limited":
                    if results:
                        notice = (
                            "DuckDuckGo HTML temporarily throttled this server IP; "
                            f"results were collected via public search APIs ({', '.join(sources_used)})."
                        )
                    else:
                        notice = (
                            "DuckDuckGo HTML temporarily throttled this server IP and no fallback "
                            "public search mentions were found for this query."
                        )
                elif ddg_status != "ok" and not results:
                    notice = "Search engine endpoints could not be reached right now. Please retry shortly."

        # Deduplicate by URL while preserving order
        seen_urls = set()
        deduped = []
        for item in results:
            u = item.get("url")
            if not u or u in seen_urls:
                continue
            seen_urls.add(u)
            deduped.append(item)
            if len(deduped) >= self.max_results:
                break

        if deduped and notice:
            status = "partial"
        elif deduped:
            status = "ok"
        elif ddg_status == "rate_limited":
            status = "rate_limited"
        elif ddg_status != "ok":
            status = "unavailable"
        else:
            status = "no_results"

        return {
            "status": status,
            "query": query,
            "sources_used": sources_used,
            "notice": notice,
            "total_results": len(deduped),
            "results": deduped,
        }

    async def collect_osint(self, full_name, keywords=""):
        query = f"{full_name} {keywords}".strip()
        if not query:
            return None, {
                "status": "skipped",
                "query": "",
                "sources_used": [],
                "notice": "Provide a name, username, or keyword to search.",
                "total_results": 0,
                "results": [],
            }

        search_data = await self.search_web(query)
        raw_name = "_".join([full_name, keywords]) if keywords else full_name
        safe_name = sanitize_filename_part(raw_name, fallback="query")
        filename = f'{safe_name}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
        payload = {
            "params": {"full_name": full_name, "keywords": keywords},
            "timestamp": datetime.now().isoformat(),
            **search_data,
        }
        filepath = safe_write_json(filename, payload)
        if filepath:
            logger.info("Search Engine OSINT saved -> %s", filepath)
        return filepath, search_data


def collect_osint_sync(full_name, keywords=""):
    """Sync wrapper for Flask or external use."""
    tool = DuckDuckGoOSINT()
    loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        filepath, search_data = loop.run_until_complete(tool.collect_osint(full_name, keywords))
    finally:
        asyncio.set_event_loop(None)
        loop.close()
    return {"filepath": filepath, **search_data}


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 duckduckgo_collector.py <full_name> [keywords]")
        sys.exit(1)
    full_name = sys.argv[1]
    keywords = sys.argv[2] if len(sys.argv) > 2 else ""
    data = collect_osint_sync(full_name, keywords)
    print(f"Results ({data['status']}, {data['total_results']} hits) -> {data['filepath']}")
