"""AI-powered intelligence report generation for ShadowHorn Reports page.

This module is intentionally separate from the correlation engine so that the
responsibility is clear:

- openai_correlation.py  -> builds structured correlation JSON (local rule-based + LLM)
- intel_report.py        -> takes an existing correlation document and produces
                            narrative intelligence briefs for different teams.

The intelligence reports prefer the local FLAN model first for privacy and
offline use, and only fall back to the remote OpenRouter/DeepSeek model when
needed.
"""

import json
from typing import Optional, Dict, Any

from openai import APIError, OpenAI

from openai_correlation import (
    detect_backends,
    get_openrouter_key_from_db,
    _call_local_flan,
    MODEL,
    OPENAI_BASE_URL,
)


def _dept_instruction(department: str) -> str:
    """Return high-level instructions for the requested intelligence focus.

    "combined" (or aliases) means a single holistic brief that covers all four
    report perspectives: OSINT exposure, Threat Intel, Offensive Recon and
    Malware/RE. This is used by the Intelligence Reports page when generating
    the AI Intelligence Brief for an identifier.
    """

    key = (department or "osint").strip().lower()

    # Combined / holistic brief over all four report tracks
    if key in {"combined", "all", "summary", "intel", "intelligence"}:
        return (
            "Write a single holistic cyber-intelligence brief for this profile. "
            "Cover four perspectives in one flowing narrative: "
            "(1) OSINT exposure and public footprint, "
            "(2) Threat intelligence relevance and key indicators, "
            "(3) offensive security / recon value for attackers, and "
            "(4) any malware or stealer ecosystem relevance. "
            "Tie these together into a coherent story and finish with 3-5 clear next actions."
        )
    if key in {"osint", "overview"}:
        return (
            "Write an OSINT-focused intelligence brief for this profile. "
            "Explain overall exposure, key public identifiers, notable repositories and social posts, "
            "and whether any breach/compromise evidence materially increases risk."
        )
    if key in {"threat-intel", "threat intel", "ti"}:
        return (
            "Write a threat-intelligence brief for a SOC audience. "
            "Highlight indicators of compromise (emails, usernames, URLs, repositories), likely TTPs, "
            "and how this identity could intersect with ongoing or future campaigns."
        )
    if key in {"pentesting", "offensive", "recon"}:
        return (
            "Write an offensive security / red-team recon brief. "
            "Describe what an attacker can learn from this profile, including attack surface, "
            "potential phishing angles, and technical footprint."
        )
    if key in {"malware-rev", "malware", "reverse", "re"}:
        return (
            "Write a malware and reverse-engineering oriented brief. "
            "Discuss any relevance to stealers, loaders or tooling, and how this identity's assets "
            "could be abused in malware ecosystems."
        )
    return (
        "Write a concise cyber-intelligence brief suitable for senior stakeholders. "
        "Summarize exposure, risk and recommended next actions."
    )


def generate_intel_report(
    identifier: str,
    department: str = "osint",
    backend: Optional[str] = None,
    mongo_uri: str = "mongodb://localhost:27017/",
) -> Dict[str, Any]:
    """Generate a narrative intelligence report for a correlated profile.

    This does NOT perform correlation again. It expects an existing correlation document in
    the `data_correlation.correlations` collection and uses that structured JSON as input.

    Backend strategy for intelligence reporting prefers the local FLAN backend first,
    then OpenRouter/DeepSeek as a fallback.
    """
    identifier = (identifier or "").strip()
    if not identifier:
        return {"error": "Missing identifier for intelligence report generation"}

    try:
        from db import get_mongo_client

        client = get_mongo_client(mongo_uri)
        corr_db = client.get_database("data_correlation")
        corr_coll = corr_db.get_collection("correlations")
        doc = corr_coll.find_one({"identifier": identifier})
    except Exception as e:
        return {"error": f"Failed to load correlation document: {e}"}

    if not doc or not isinstance(doc.get("result"), dict):
        return {"error": "No existing correlation result found for this identifier"}

    profile = doc["result"]

    # Build department-specific instructions
    dept_instr = _dept_instruction(department)
    prompt = (
        "You are the ShadowHorn reporting assistant. "
        "Given the following correlated OSINT profile JSON, write a single cohesive prose briefing. "
        "Use 8-14 sentences, avoid bullet points and markdown, and answer in English only. "
        + dept_instr
        + "\n\nCorrelation JSON profile:\n" + json.dumps(profile, indent=2)
    )

    status = detect_backends(mongo_uri=mongo_uri)
    local_flan_ready = status.get("local_flan", {}).get("mode") == "flan_t5"

    # Load saved keys (supports OpenRouter, Gemini, Claude, and OpenAI via ai_engine)
    api_keys: Dict[str, Any] = {}
    try:
        from db import get_mongo_client
        from secret_store import decrypt_secret
        from auth import get_jwt_secret

        kdoc = get_mongo_client(mongo_uri)["settings_db"]["api_keys"].find_one() or {}
        try:
            master = get_jwt_secret()
        except Exception:
            master = ""
        for k, v in kdoc.items():
            if k == "_id":
                continue
            if isinstance(v, str) and v.startswith("enc:v1:") and master:
                api_keys[k] = decrypt_secret(v, master)
            elif isinstance(v, str):
                api_keys[k] = v
    except Exception:
        api_keys = {}

    if not api_keys.get("openRouter"):
        fallback_or = get_openrouter_key_from_db(mongo_uri=mongo_uri)
        if fallback_or:
            api_keys["openRouter"] = fallback_or

    has_remote_ai = any(
        (api_keys.get(k) or "").strip()
        for k in ("openRouter", "gemini", "anthropic", "openai")
    )

    backend_pref = (backend or "auto").strip().lower()
    try_local_first = backend_pref == "local_flan" or (backend_pref == "auto" and local_flan_ready)

    # Local FLAN path (with clean fallback to remote AI in auto mode)
    if try_local_first:
        try:
            text = _call_local_flan(prompt, max_new_tokens=768)
            if (text or "").strip():
                return {
                    "narrative": text.strip(),
                    "backend_used": "local_flan",
                }
        except Exception as e:
            if backend_pref == "local_flan" or not has_remote_ai:
                return {
                    "error": f"Local FLAN error while generating intelligence report: {e}",
                    "backend_used": "local_flan",
                }

    # Unified multi-provider AI path (honors configured aiModel + OpenRouter/Gemini/Claude/OpenAI with bounded timeout)
    if has_remote_ai:
        try:
            from ai_engine import call_llm

            ai_res = call_llm(
                system_prompt=(
                    "You are the ShadowHorn intelligence reporting assistant. "
                    "Write a single cohesive 8-14 sentence prose briefing in English with no bullet points or markdown."
                ),
                user_prompt=prompt,
                api_keys=api_keys,
                max_tokens=900,
                temperature=0.2,
                timeout=60,
            )
            return {
                "narrative": (ai_res.get("content") or "").strip(),
                "backend_used": f"{ai_res.get('provider', 'ai')}:{ai_res.get('model', '')}",
            }
        except Exception:
            pass

    # Legacy OpenRouter direct fallback with bounded 60s timeout
    api_key = (api_keys.get("openRouter") or "").strip()
    if not api_key:
        return {
            "error": "No intelligence-report backend is configured. Add an OpenRouter, Gemini, Claude, or OpenAI key in Settings.",
            "backend_used": "none",
        }

    client = OpenAI(base_url=OPENAI_BASE_URL, api_key=api_key, timeout=60.0)
    try:
        resp = client.chat.completions.create(
            model=MODEL,
            messages=[{"role": "user", "content": prompt}],
        )
        try:
            raw_content = resp.choices[0].message.content
        except Exception:
            raw_content = str(resp)

        narrative_text = (raw_content or "").strip()
        return {"narrative": narrative_text, "backend_used": "openrouter"}
    except APIError as e:
        return {
            "error": f"OpenRouter API error while generating intelligence report: {e}",
            "backend_used": "openrouter",
        }
    except Exception as e:
        return {
            "error": f"Provider error while generating intelligence report: {e}",
            "backend_used": "openrouter",
        }
