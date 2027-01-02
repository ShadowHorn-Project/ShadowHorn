"""
ShadowHorn Multi-Provider AI Intelligence Engine
Unified LLM layer supporting:
  - OpenRouter (single key unlocks Google Gemini, Anthropic Claude, OpenAI GPT, DeepSeek, Free)
  - Google Gemini (direct API key via generativelanguage.googleapis.com)
  - Anthropic Claude (direct API key via api.anthropic.com)
  - OpenAI (direct API key via api.openai.com)

Powers:
  1. AI Graph Analyst (entity relationship inference, attack-path detection, next-pivot suggestions)
  2. Unified Target Profiler executive assessment
  3. Correlation engine model catalog & fallback
"""

from __future__ import annotations

import json
import re
from typing import Any

import requests

try:
    from json_repair import repair_json
except ImportError:  # pragma: no cover
    def repair_json(s: str) -> str:  # type: ignore[misc]
        return s

# Curated, live-verified model catalog (OpenRouter + direct provider IDs)
AI_MODEL_CATALOG: list[dict[str, str]] = [
    {
        "id": "google/gemini-2.5-flash-lite",
        "label": "Gemini 2.5 Flash",
        "family": "gemini",
        "direct_provider": "gemini",
        "direct_model": "gemini-2.5-flash",
        "tier": "fast",
    },
    {
        "id": "google/gemini-3-flash-preview",
        "label": "Gemini 3 Flash",
        "family": "gemini",
        "direct_provider": "gemini",
        "direct_model": "gemini-3-flash-preview",
        "tier": "balanced",
    },
    {
        "id": "anthropic/claude-haiku-5.5",
        "label": "Claude Haiku 5.5",
        "family": "claude",
        "direct_provider": "anthropic",
        "direct_model": "claude-3-5-haiku-latest",
        "tier": "fast",
    },
    {
        "id": "anthropic/claude-sonnet-5.6",
        "label": "Claude Sonnet 5.6",
        "family": "claude",
        "direct_provider": "anthropic",
        "direct_model": "claude-sonnet-4-20250514",
        "tier": "deep",
    },
    {
        "id": "openai/gpt-4o-mini",
        "label": "GPT-4o Mini",
        "family": "openai",
        "direct_provider": "openai",
        "direct_model": "gpt-4o-mini",
        "tier": "fast",
    },
    {
        "id": "deepseek/deepseek-v4.1-flash",
        "label": "DeepSeek V4.1 Flash",
        "family": "deepseek",
        "direct_provider": "openrouter",
        "direct_model": "deepseek/deepseek-v4.1-flash",
        "tier": "fast",
    },
    {
        "id": "openrouter/free",
        "label": "OpenRouter Free Auto",
        "family": "free",
        "direct_provider": "openrouter",
        "direct_model": "openrouter/free",
        "tier": "free",
    },
]

DEFAULT_FALLBACK_ORDER = [
    "google/gemini-2.5-flash-lite",
    "anthropic/claude-haiku-5.5",
    "openai/gpt-4o-mini",
    "deepseek/deepseek-v4.1-flash",
    "openrouter/free",
]

VALID_PIVOT_TRANSFORMS = {"username_hunt", "email_intel", "domain_recon", "cti_lookup", "deep_enrich"}


def _clean_key(api_keys: dict[str, Any] | None, name: str) -> str:
    return str((api_keys or {}).get(name) or "").strip()


def list_available_ai_models(api_keys: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return configured AI providers and the selectable model list with availability flags."""
    has_or = bool(_clean_key(api_keys, "openRouter"))
    has_gemini = bool(_clean_key(api_keys, "gemini"))
    has_anthropic = bool(_clean_key(api_keys, "anthropic"))
    has_openai = bool(_clean_key(api_keys, "openai"))

    providers = {
        "openRouter": has_or,
        "gemini": has_gemini,
        "anthropic": has_anthropic,
        "openai": has_openai,
    }

    models = []
    for entry in AI_MODEL_CATALOG:
        dp = entry["direct_provider"]
        via_direct = (
            (dp == "gemini" and has_gemini)
            or (dp == "anthropic" and has_anthropic)
            or (dp == "openai" and has_openai)
        )
        available = via_direct or has_or
        route = dp if via_direct else ("openrouter" if has_or else "none")
        models.append({
            "id": entry["id"],
            "label": entry["label"],
            "family": entry["family"],
            "tier": entry["tier"],
            "available": available,
            "route": route,
        })

    preferred = _clean_key(api_keys, "aiModel") or "auto"
    any_configured = any(providers.values())
    return {
        "configured": any_configured,
        "providers": providers,
        "default_model": preferred,
        "models": models,
    }


def _call_openrouter(
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
    temperature: float,
) -> tuple[str, str]:
    resp = requests.post(
        "https://openrouter.ai/api/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://shadowhorn-project.github.io",
            "X-Title": "ShadowHorn Intelligence Platform",
        },
        json={
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
        },
        timeout=35,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"OpenRouter ({model}) HTTP {resp.status_code}: {resp.text[:220]}")
    data = resp.json()
    msg = ((data.get("choices") or [{}])[0].get("message") or {})
    text = (msg.get("content") or "").strip()
    if not text:
        raise RuntimeError(f"OpenRouter ({model}) returned empty content")
    return text, data.get("model") or model


def _call_gemini_direct(
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
    temperature: float,
) -> tuple[str, str]:
    clean_model = model.split("/", 1)[-1]
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{clean_model}:generateContent"
    resp = requests.post(
        url,
        params={"key": api_key},
        headers={"Content-Type": "application/json"},
        json={
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"maxOutputTokens": max_tokens, "temperature": temperature},
        },
        timeout=35,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Gemini ({clean_model}) HTTP {resp.status_code}: {resp.text[:220]}")
    data = resp.json()
    parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
    text = "\n".join(str(p.get("text") or "") for p in parts).strip()
    if not text:
        raise RuntimeError(f"Gemini ({clean_model}) returned empty content")
    return text, clean_model


def _call_anthropic_direct(
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
    temperature: float,
) -> tuple[str, str]:
    clean_model = model.split("/", 1)[-1]
    resp = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
        json={
            "model": clean_model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        },
        timeout=35,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Anthropic ({clean_model}) HTTP {resp.status_code}: {resp.text[:220]}")
    data = resp.json()
    blocks = data.get("content") or []
    text = "\n".join(str(b.get("text") or "") for b in blocks if b.get("type") == "text").strip()
    if not text:
        raise RuntimeError(f"Anthropic ({clean_model}) returned empty content")
    return text, data.get("model") or clean_model


def _call_openai_direct(
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
    temperature: float,
) -> tuple[str, str]:
    clean_model = model.split("/", 1)[-1]
    resp = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": clean_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
        },
        timeout=35,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"OpenAI ({clean_model}) HTTP {resp.status_code}: {resp.text[:220]}")
    data = resp.json()
    text = (((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
    if not text:
        raise RuntimeError(f"OpenAI ({clean_model}) returned empty content")
    return text, data.get("model") or clean_model


def _catalog_entry(model_id: str) -> dict[str, str] | None:
    for item in AI_MODEL_CATALOG:
        if item["id"] == model_id:
            return item
    return None


def call_llm(
    system_prompt: str,
    user_prompt: str,
    api_keys: dict[str, Any] | None = None,
    model: str | None = None,
    max_tokens: int = 1200,
    temperature: float = 0.2,
) -> dict[str, str]:
    """Execute a chat completion across configured AI providers with clean fallback."""
    or_key = _clean_key(api_keys, "openRouter")
    gem_key = _clean_key(api_keys, "gemini")
    ant_key = _clean_key(api_keys, "anthropic")
    oai_key = _clean_key(api_keys, "openai")

    if not any((or_key, gem_key, ant_key, oai_key)):
        raise ValueError("No AI provider key configured. Add an OpenRouter, Gemini, Claude, or OpenAI key in Settings.")

    chosen = (model or _clean_key(api_keys, "aiModel") or "auto").strip()
    attempts: list[tuple[str, str]] = []  # (provider, model_id)

    def enqueue(mid: str) -> None:
        entry = _catalog_entry(mid)
        dp = entry["direct_provider"] if entry else ("gemini" if mid.startswith("google/") else ("anthropic" if mid.startswith("anthropic/") else ("openai" if mid.startswith("openai/") else "openrouter")))
        dm = entry["direct_model"] if entry else mid
        # Prefer direct provider key if user specifically configured it for this family
        if dp == "gemini" and gem_key:
            attempts.append(("gemini", dm))
        elif dp == "anthropic" and ant_key:
            attempts.append(("anthropic", dm))
        elif dp == "openai" and oai_key:
            attempts.append(("openai", dm))
        if or_key:
            attempts.append(("openrouter", mid))

    if chosen and chosen.lower() != "auto":
        enqueue(chosen)

    for fallback_id in DEFAULT_FALLBACK_ORDER:
        if fallback_id != chosen:
            enqueue(fallback_id)

    # Deduplicate attempts while preserving priority order
    seen: set[tuple[str, str]] = set()
    ordered: list[tuple[str, str]] = []
    for pair in attempts:
        if pair not in seen:
            seen.add(pair)
            ordered.append(pair)

    last_err = "No matching AI provider available"
    for provider, mid in ordered:
        try:
            if provider == "gemini":
                text, actual = _call_gemini_direct(gem_key, mid, system_prompt, user_prompt, max_tokens, temperature)
            elif provider == "anthropic":
                text, actual = _call_anthropic_direct(ant_key, mid, system_prompt, user_prompt, max_tokens, temperature)
            elif provider == "openai":
                text, actual = _call_openai_direct(oai_key, mid, system_prompt, user_prompt, max_tokens, temperature)
            else:
                text, actual = _call_openrouter(or_key, mid, system_prompt, user_prompt, max_tokens, temperature)
            return {"content": text, "model": actual, "provider": provider}
        except Exception as exc:
            last_err = str(exc)
            continue

    raise RuntimeError(f"All AI providers failed. Last error: {last_err}")


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Extract and repair a JSON object from an LLM response (handles fenced code blocks)."""
    cleaned = (raw_text or "").strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence:
        cleaned = fence.group(1).strip()
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    try:
        parsed = json.loads(cleaned)
    except Exception:
        parsed = json.loads(repair_json(cleaned))
    if not isinstance(parsed, dict):
        raise ValueError("Model did not return a JSON object")
    return parsed


def analyze_graph_with_ai(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    case_title: str = "",
    notes: str = "",
    api_keys: dict[str, Any] | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Analyze an investigation graph with Gemini/Claude/GPT/OpenRouter and return validated insights."""
    norm_nodes: list[dict[str, Any]] = []
    valid_node_ids: set[str] = set()
    for raw in (nodes or [])[:120]:
        nd = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
        if not isinstance(nd, dict) or not nd.get("id"):
            continue
        nid = str(nd["id"])
        valid_node_ids.add(nid)
        norm_nodes.append({
            "id": nid,
            "label": str(nd.get("label") or "")[:60],
            "type": nd.get("effType") or nd.get("ioc_type") or nd.get("type") or "entity",
            "value": str(nd.get("fullIoc") or nd.get("label") or "")[:80],
            "severity": nd.get("severity"),
            "details": str(nd.get("description") or nd.get("bio") or "")[:120],
        })

    if not norm_nodes:
        raise ValueError("Graph has no nodes to analyze")

    norm_edges: list[dict[str, str]] = []
    existing_pairs: set[tuple[str, str]] = set()
    for raw in (edges or [])[:160]:
        ed = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
        if not isinstance(ed, dict):
            continue
        s, t = str(ed.get("source") or ""), str(ed.get("target") or "")
        if s in valid_node_ids and t in valid_node_ids:
            existing_pairs.add((s, t))
            existing_pairs.add((t, s))
            norm_edges.append({"source": s, "target": t, "rel": str(ed.get("relationship") or "")[:40]})

    system_prompt = (
        "You are a senior cyber threat intelligence & OSINT graph analyst. "
        "Analyze the provided entity graph strictly from verified telemetry — never fabricate IPs, CVEs, or accounts. "
        "Return ONLY valid JSON matching this exact schema:\n"
        "{\n"
        '  "threat_level": "CRITICAL|HIGH|MEDIUM|LOW|CLEAN",\n'
        '  "executive_brief": "3-4 sentence concise assessment of the investigation graph",\n'
        '  "key_findings": ["concise factual finding 1", "..."],\n'
        '  "inferred_connections": [\n'
        '    {"source_id": "exact existing node id", "target_id": "exact existing node id", "relationship": "short 2-4 word label", "confidence": "high|medium|low", "rationale": "1 sentence why"}\n'
        "  ],\n"
        '  "attack_paths": [\n'
        '    {"title": "short path title", "severity": "critical|high|medium|low", "node_ids": ["existing node id", ...], "summary": "1-2 sentences"}\n'
        "  ],\n"
        '  "recommended_pivots": [\n'
        '    {"node_id": "exact existing node id", "transform": "username_hunt|email_intel|domain_recon|cti_lookup|deep_enrich", "value": "target string", "reason": "short 1 sentence reason"}\n'
        "  ]\n"
        "}\n"
        "Only reference node IDs that exist in the input nodes list. Keep lists focused (max 5 items each)."
    )

    user_prompt = json.dumps(
        {
            "case_title": case_title or "Untitled Investigation",
            "analyst_notes": (notes or "")[:800],
            "nodes": norm_nodes,
            "edges": norm_edges,
        },
        ensure_ascii=False,
    )

    res = call_llm(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        api_keys=api_keys,
        model=model,
        max_tokens=1300,
        temperature=0.2,
    )

    parsed = _extract_json_object(res["content"])

    # Strictly validate emitted node IDs and transforms so the UI never gets hallucinated links
    threat_level = str(parsed.get("threat_level") or "LOW").upper()
    if threat_level not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"}:
        threat_level = "LOW"

    inferred_clean = []
    seen_inf: set[tuple[str, str]] = set()
    for conn in (parsed.get("inferred_connections") or [])[:8]:
        if not isinstance(conn, dict):
            continue
        s = str(conn.get("source_id") or "")
        t = str(conn.get("target_id") or "")
        if s in valid_node_ids and t in valid_node_ids and s != t and (s, t) not in existing_pairs and (s, t) not in seen_inf:
            seen_inf.add((s, t))
            seen_inf.add((t, s))
            inferred_clean.append({
                "source_id": s,
                "target_id": t,
                "relationship": str(conn.get("relationship") or "AI correlated")[:40],
                "confidence": str(conn.get("confidence") or "medium").lower(),
                "rationale": str(conn.get("rationale") or "")[:240],
            })

    paths_clean = []
    for ap in (parsed.get("attack_paths") or [])[:5]:
        if not isinstance(ap, dict):
            continue
        nids = [str(x) for x in (ap.get("node_ids") or []) if str(x) in valid_node_ids]
        if nids:
            paths_clean.append({
                "title": str(ap.get("title") or "Exposure Path")[:80],
                "severity": str(ap.get("severity") or "medium").lower(),
                "node_ids": nids[:10],
                "summary": str(ap.get("summary") or "")[:280],
            })

    pivots_clean = []
    for pv in (parsed.get("recommended_pivots") or [])[:5]:
        if not isinstance(pv, dict):
            continue
        nid = str(pv.get("node_id") or "")
        tf = str(pv.get("transform") or "").strip().lower()
        val = str(pv.get("value") or "").strip()
        if nid in valid_node_ids and tf in VALID_PIVOT_TRANSFORMS and val:
            pivots_clean.append({
                "node_id": nid,
                "transform": tf,
                "value": val[:160],
                "reason": str(pv.get("reason") or "")[:200],
            })

    return {
        "threat_level": threat_level,
        "executive_brief": str(parsed.get("executive_brief") or "").strip(),
        "key_findings": [str(f)[:240] for f in (parsed.get("key_findings") or [])[:8] if str(f).strip()],
        "inferred_connections": inferred_clean,
        "attack_paths": paths_clean,
        "recommended_pivots": pivots_clean,
        "model_used": res["model"],
        "provider_used": res["provider"],
    }


def analyze_profile_with_ai(
    target: str,
    target_type: str,
    correlation: dict[str, Any],
    *,
    notes: str = "",
    manual_artifacts: list[dict[str, Any]] | None = None,
    api_keys: dict[str, Any] | None = None,
    model: str | None = None,
    raise_on_error: bool = False,
) -> dict[str, str] | None:
    """Generate an executive analyst brief for a Unified Target Profile using any configured AI provider."""
    info = list_available_ai_models(api_keys)
    if not info["configured"]:
        return None

    ent = correlation.get("entities") or {}
    art_summary = [f"{a.get('type')}: {a.get('value')}" for a in (manual_artifacts or [])[:8]]
    facts = (
        f"Target: {target} ({target_type})\n"
        f"Risk: {correlation.get('risk_level')} ({correlation.get('risk_score')}/100)\n"
        f"Handles: {ent.get('handles', [])[:8]}\n"
        f"Emails: {ent.get('emails', [])[:8]}\n"
        f"Domains: {ent.get('domains', [])[:8]}\n"
        f"IPs: {ent.get('ips', [])[:8]}\n"
        f"Open Ports: {ent.get('open_ports', [])[:15]}\n"
        f"Technologies: {ent.get('technologies', [])[:12]}\n"
        f"Breaches: {ent.get('breaches', [])[:8]}, Stealers: {ent.get('stealer_infections', 0)}\n"
        f"CVEs: {ent.get('cves_total', 0)} (KEV: {ent.get('kev_cves', [])})\n"
        f"Key Risk Factors: {[f.get('title') for f in correlation.get('risk_factors', [])]}\n"
        f"Analyst Notes: {(notes or '')[:400]}\n"
        f"Manual Artifacts: {art_summary}"
    )

    try:
        res = call_llm(
            system_prompt=(
                "You are a senior cyber threat intelligence analyst. Write a concise 4-5 sentence executive assessment "
                "covering identity/infrastructure footprint, primary exposure risks, and top 2 concrete next investigation steps. "
                "Base every claim strictly on the provided telemetry — never invent facts."
            ),
            user_prompt=facts,
            api_keys=api_keys,
            model=model,
            max_tokens=360,
            temperature=0.2,
        )
        return {
            "summary": res["content"],
            "model": res["model"],
            "provider": res["provider"],
        }
    except Exception:
        if raise_on_error:
            raise
        return None
