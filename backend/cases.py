"""
ShadowHorn Persistent Investigation Cases Engine
Stores interactive graph investigations (nodes with positions, edges,
pivot trail, analyst notes, status, severity, tags) in MongoDB and
renders clean standalone HTML (print-to-PDF ready) and Markdown reports.
"""

from __future__ import annotations

import datetime
import html
import uuid
from typing import Any

VALID_STATUSES = {"open", "in_progress", "closed"}
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _new_case_id() -> str:
    return f"case_{uuid.uuid4().hex[:10]}"


def sanitize_case_payload(payload: dict[str, Any], partial: bool = False) -> dict[str, Any]:
    """Validate and normalize create/update fields for a Case document."""
    out: dict[str, Any] = {}

    if not partial or "title" in payload:
        title = str(payload.get("title") or "").strip()
        if not title:
            raise ValueError("Case title is required")
        out["title"] = title[:160]

    if "description" in payload or not partial:
        out["description"] = str(payload.get("description") or "").strip()[:1000]

    if "notes" in payload or not partial:
        out["notes"] = str(payload.get("notes") or "")[:50000]

    if "status" in payload or not partial:
        st = str(payload.get("status") or "open").strip().lower()
        if st not in VALID_STATUSES:
            raise ValueError(f"Invalid status {st!r} (valid: {', '.join(sorted(VALID_STATUSES))})")
        out["status"] = st

    if "severity" in payload or not partial:
        sev = str(payload.get("severity") or "medium").strip().lower()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity {sev!r} (valid: {', '.join(sorted(VALID_SEVERITIES))})")
        out["severity"] = sev

    if "tags" in payload or not partial:
        raw_tags = payload.get("tags") or []
        if isinstance(raw_tags, str):
            raw_tags = [t.strip() for t in raw_tags.split(",")]
        tags = []
        seen = set()
        for t in raw_tags:
            clean = str(t).strip().lower()[:40]
            if clean and clean not in seen:
                seen.add(clean)
                tags.append(clean)
        out["tags"] = tags[:20]

    if "nodes" in payload or not partial:
        nodes = payload.get("nodes")
        if nodes is None:
            nodes = []
        if not isinstance(nodes, list):
            raise ValueError("nodes must be a list")
        out["nodes"] = nodes[:1500]
        out["node_count"] = len(out["nodes"])

    if "edges" in payload or not partial:
        edges = payload.get("edges")
        if edges is None:
            edges = []
        if not isinstance(edges, list):
            raise ValueError("edges must be a list")
        out["edges"] = edges[:3000]
        out["edge_count"] = len(out["edges"])

    if "trail" in payload or not partial:
        trail = payload.get("trail")
        if trail is None:
            trail = []
        if not isinstance(trail, list):
            raise ValueError("trail must be a list")
        clean_trail = []
        for step in trail[:200]:
            if not isinstance(step, dict):
                continue
            clean_trail.append({
                "time": str(step.get("time") or "")[:64],
                "action": str(step.get("action") or "")[:80],
                "target": str(step.get("target") or "")[:200],
                "summary": str(step.get("summary") or "")[:400],
            })
        out["trail"] = clean_trail

    if "source_profile_id" in payload:
        spid = str(payload.get("source_profile_id") or "").strip()[:64]
        out["source_profile_id"] = spid or None

    return out


def create_case(collection: Any, payload: dict[str, Any], created_by: str = "analyst") -> dict[str, Any]:
    doc = sanitize_case_payload(payload, partial=False)
    now = _now_iso()
    doc["id"] = _new_case_id()
    doc["created_by"] = created_by
    doc["created_at"] = now
    doc["updated_at"] = now
    collection.insert_one(dict(doc))
    return doc


def list_cases(
    collection: Any,
    status: str | None = None,
    query: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    filt: dict[str, Any] = {}
    if status and status.strip().lower() in VALID_STATUSES:
        filt["status"] = status.strip().lower()

    projection = {
        "_id": 0,
        "id": 1,
        "title": 1,
        "description": 1,
        "status": 1,
        "severity": 1,
        "tags": 1,
        "node_count": 1,
        "edge_count": 1,
        "source_profile_id": 1,
        "created_at": 1,
        "updated_at": 1,
    }
    cursor = collection.find(filt, projection).sort("updated_at", -1).limit(min(max(limit, 1), 200))
    items = list(cursor)

    if query and query.strip():
        needle = query.strip().lower()
        items = [
            c
            for c in items
            if needle in (c.get("title") or "").lower()
            or needle in (c.get("description") or "").lower()
            or any(needle in t for t in (c.get("tags") or []))
        ]
    return items


def get_case(collection: Any, case_id: str) -> dict[str, Any] | None:
    return collection.find_one({"id": case_id}, {"_id": 0})


def update_case(collection: Any, case_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    existing = get_case(collection, case_id)
    if not existing:
        return None
    patch = sanitize_case_payload(payload, partial=True)
    patch["updated_at"] = _now_iso()
    collection.update_one({"id": case_id}, {"$set": patch})
    updated = dict(existing)
    updated.update(patch)
    return updated


def delete_case(collection: Any, case_id: str) -> bool:
    res = collection.delete_one({"id": case_id})
    return bool(getattr(res, "deleted_count", 0))


def sync_graph_into_case(
    collection: Any,
    case_id: str,
    new_nodes: list[dict[str, Any]],
    new_edges: list[dict[str, Any]],
    new_trail: list[dict[str, Any]] | None = None,
    *,
    prune_prefix: str | None = None,
    metadata_patch: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Merge profile nodes/edges into an existing case without losing saved x/y positions.

    When ``prune_prefix`` is set (e.g. ``"artifact-"``), nodes in the case with that
    ID prefix that are no longer present in ``new_nodes`` (and their incident edges)
    are removed so deleted manual artifacts do not linger in linked Graph Cases.
    """
    existing = get_case(collection, case_id)
    if not existing:
        return None

    cur_nodes = list(existing.get("nodes") or [])
    cur_edges = list(existing.get("edges") or [])
    cur_trail = list(existing.get("trail") or [])

    removed_count = 0
    if prune_prefix:
        incoming_ids = {
            (raw.get("data") if isinstance(raw, dict) and "data" in raw else raw).get("id")
            for raw in (new_nodes or [])
            if isinstance(raw, dict)
        }
        pruned_node_ids = set()
        kept_nodes = []
        for n in cur_nodes:
            nid = (n.get("data") or n).get("id") if isinstance(n, dict) else None
            if isinstance(nid, str) and nid.startswith(prune_prefix) and nid not in incoming_ids:
                pruned_node_ids.add(nid)
                removed_count += 1
            else:
                kept_nodes.append(n)
        if pruned_node_ids:
            cur_nodes = kept_nodes
            cur_edges = [
                e
                for e in cur_edges
                if isinstance(e, dict)
                and (e.get("data") or e).get("source") not in pruned_node_ids
                and (e.get("data") or e).get("target") not in pruned_node_ids
            ]

    existing_node_ids = {
        (n.get("data") or n).get("id")
        for n in cur_nodes
        if isinstance(n, dict) and (n.get("data") or n).get("id")
    }
    existing_edge_ids = {
        (e.get("data") or e).get("id")
        for e in cur_edges
        if isinstance(e, dict) and (e.get("data") or e).get("id")
    }

    added_nodes = 0
    for raw in new_nodes or []:
        nd = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
        if not isinstance(nd, dict) or not nd.get("id"):
            continue
        if nd["id"] not in existing_node_ids:
            existing_node_ids.add(nd["id"])
            cur_nodes.append({"data": nd})
            added_nodes += 1

    added_edges = 0
    for raw in new_edges or []:
        ed = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
        if not isinstance(ed, dict) or not ed.get("id"):
            continue
        if ed["id"] not in existing_edge_ids:
            existing_edge_ids.add(ed["id"])
            cur_edges.append({"data": ed})
            added_edges += 1

    if new_trail:
        cur_trail = [t for t in cur_trail if isinstance(t, dict)]
        seen_trail = {(t.get("action"), t.get("target"), t.get("summary")) for t in cur_trail}
        for step in new_trail:
            if not isinstance(step, dict):
                continue
            sig = (step.get("action"), step.get("target"), step.get("summary"))
            if sig not in seen_trail:
                seen_trail.add(sig)
                cur_trail.insert(0, step)

    patch: dict[str, Any] = {}
    if added_nodes > 0 or added_edges > 0 or removed_count > 0 or new_trail:
        patch["nodes"] = cur_nodes
        patch["edges"] = cur_edges
        patch["trail"] = cur_trail[:200]
    if isinstance(metadata_patch, dict):
        for k in ("notes", "tags", "severity", "description"):
            if k in metadata_patch and metadata_patch[k] is not None:
                patch[k] = metadata_patch[k]

    if not patch:
        return existing

    return update_case(collection, case_id, patch)


def _group_entities(nodes: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    labels = {
        "root": "Seed Targets",
        "entity": "Seed Targets",
        "username": "Usernames & Handles",
        "source": "Discovered Accounts",
        "email": "Email Addresses",
        "domain": "Domains & Subdomains",
        "ip": "IP Addresses",
        "cve": "Vulnerabilities (CVEs)",
        "hash": "File Hashes (MD5/SHA1/SHA256)",
        "url": "URLs & Web References",
        "threat_intel": "Threat Intelligence Artifacts",
        "activity": "Exposed Ports & Services",
        "location": "Locations",
        "connection": "Organizations & Registrars",
    }
    grouped: dict[str, list[dict[str, Any]]] = {}
    for raw in nodes or []:
        data = raw.get("data") if isinstance(raw, dict) and "data" in raw else raw
        if not isinstance(data, dict):
            continue
        eff = data.get("effType") or data.get("ioc_type") or data.get("type") or "activity"
        if data.get("isRoot"):
            eff = "root"
        bucket = labels.get(eff, "Other Entities")
        grouped.setdefault(bucket, []).append(data)
    return grouped


def _md_cell(val: Any, max_len: int = 200) -> str:
    s = str(val or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return s.strip()[:max_len]


def render_case_markdown(case_doc: dict[str, Any]) -> str:
    """Render a clean, shareable Markdown intelligence case report."""
    title = _md_cell(case_doc.get("title") or "Untitled Investigation", 160)
    lines = [
        f"# ShadowHorn Case Report: {title}",
        "",
        f"- **Case ID:** `{_md_cell(case_doc.get('id', ''), 64)}`",
        f"- **Status:** `{_md_cell(case_doc.get('status', 'open'), 32)}`",
        f"- **Severity:** `{_md_cell(case_doc.get('severity', 'medium'), 32)}`",
        f"- **Entities:** {case_doc.get('node_count', len(case_doc.get('nodes') or []))} nodes, {case_doc.get('edge_count', len(case_doc.get('edges') or []))} relationships",
        f"- **Created:** {_md_cell(case_doc.get('created_at', ''), 40)}",
        f"- **Last Updated:** {_md_cell(case_doc.get('updated_at', ''), 40)}",
    ]
    tags = case_doc.get("tags") or []
    if tags:
        lines.append(f"- **Tags:** {', '.join(f'`{_md_cell(t, 40)}`' for t in tags)}")
    lines.append("")

    if case_doc.get("description"):
        lines.extend(["## Executive Summary", "", str(case_doc["description"]), ""])

    if case_doc.get("notes"):
        lines.extend(["## Analyst Notes", "", str(case_doc["notes"]), ""])

    trail = [s for s in (case_doc.get("trail") or []) if isinstance(s, dict)]
    if trail:
        lines.extend(["## Investigation Pivot Trail", ""])
        for step in reversed(trail):
            lines.append(
                f"- `{_md_cell(step.get('time', ''), 40)}` — **{_md_cell(step.get('action', ''), 80)}** on `{_md_cell(step.get('target', ''), 120)}`: {_md_cell(step.get('summary', ''), 240)}"
            )
        lines.append("")

    grouped = _group_entities(case_doc.get("nodes") or [])
    if grouped:
        lines.extend(["## Discovered Entities", ""])
        for group_name, items in grouped.items():
            lines.append(f"### {group_name} ({len(items)})")
            lines.append("")
            lines.append("| Entity | Details | URL |")
            lines.append("| :--- | :--- | :--- |")
            for n in items:
                val = _md_cell(n.get("fullIoc") or n.get("label") or "", 160)
                det_parts = [
                    n.get("platform"),
                    n.get("severity") and f"severity: {n.get('severity')}",
                    n.get("description"),
                    n.get("bio"),
                    n.get("location"),
                ]
                det = _md_cell(" · ".join(str(p) for p in det_parts if p), 180)
                raw_url = str(n.get("url") or "").strip()
                url = _md_cell(raw_url, 240) if raw_url.lower().startswith(("http://", "https://")) else ""
                lines.append(f"| `{val}` | {det or '—'} | {url or '—'} |")
            lines.append("")

    return "\n".join(lines)


def render_case_html(case_doc: dict[str, Any], theme: str = "light", tlp: str = "TLP:AMBER") -> str:
    """Render an XSS-safe, print-to-PDF-ready standalone HTML intelligence report."""
    from pdf_theme import sanitize_tlp
    esc = lambda v: html.escape(str(v or ""), quote=True)
    initial_dark = str(theme or "light").strip().lower() == "dark"
    tlp_label = esc(sanitize_tlp(tlp or case_doc.get("tlp"), default="TLP:AMBER"))

    title = esc(case_doc.get("title") or "Untitled Investigation")
    case_id = esc(case_doc.get("id") or "")
    status = esc(case_doc.get("status") or "open").upper()
    severity = esc(case_doc.get("severity") or "medium").upper()
    created = esc(case_doc.get("created_at") or "")
    updated = esc(case_doc.get("updated_at") or "")
    node_count = int(case_doc.get("node_count", len(case_doc.get("nodes") or [])))
    edge_count = int(case_doc.get("edge_count", len(case_doc.get("edges") or [])))
    tags = case_doc.get("tags") or []

    sev_colors = {
        "CRITICAL": ("#fee2e2", "#b91c1c"),
        "HIGH": ("#ffedd5", "#c2410c"),
        "MEDIUM": ("#fef3c7", "#b45309"),
        "LOW": ("#dbeafe", "#1d4ed8"),
        "INFO": ("#f4f4f5", "#3f3f46"),
    }
    s_bg, s_fg = sev_colors.get(severity, ("#f4f4f5", "#3f3f46"))

    tags_html = "".join(f'<span class="tag">{esc(t)}</span>' for t in tags)

    desc_html = ""
    if case_doc.get("description"):
        desc_html = f'<section><h2>Summary</h2><p class="prose">{esc(case_doc["description"])}</p></section>'

    notes_html = ""
    if case_doc.get("notes"):
        notes_html = f'<section><h2>Analyst Notes</h2><pre class="notes">{esc(case_doc["notes"])}</pre></section>'

    trail = [s for s in (case_doc.get("trail") or []) if isinstance(s, dict)]
    trail_html = ""
    if trail:
        rows = "".join(
            f"<tr><td class='mono muted'>{esc(step.get('time'))}</td>"
            f"<td><strong>{esc(step.get('action'))}</strong></td>"
            f"<td class='mono'>{esc(step.get('target'))}</td>"
            f"<td>{esc(step.get('summary'))}</td></tr>"
            for step in reversed(trail)
        )
        trail_html = (
            "<section><h2>Investigation Pivot Trail</h2>"
            "<table><thead><tr><th>Time</th><th>Transform</th><th>Target</th><th>Result</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></section>"
        )

    grouped = _group_entities(case_doc.get("nodes") or [])
    entities_sections = []
    for group_name, items in grouped.items():
        rows = []
        for n in items:
            val = esc(n.get("fullIoc") or n.get("label") or "")
            det_parts = [
                n.get("platform"),
                n.get("severity") and f"severity: {n.get('severity')}",
                n.get("description"),
                n.get("bio"),
                n.get("location"),
            ]
            det = esc(" · ".join(str(p) for p in det_parts if p)[:220]) or "—"
            raw_url = str(n.get("url") or "")
            if raw_url.startswith(("http://", "https://")):
                url_cell = f'<a href="{esc(raw_url)}" target="_blank" rel="noopener noreferrer">{esc(raw_url[:64])}</a>'
            else:
                url_cell = "—"
            rows.append(f"<tr><td class='mono'>{val}</td><td>{det}</td><td class='mono'>{url_cell}</td></tr>")
        entities_sections.append(
            f"<h3>{esc(group_name)} <span class='muted'>({len(items)})</span></h3>"
            "<table><thead><tr><th>Entity</th><th>Details</th><th>Reference</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )

    entities_html = (
        f"<section><h2>Discovered Entities</h2>{''.join(entities_sections)}</section>"
        if entities_sections
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src https: data:;" />
<title>ShadowHorn Case Report — {title}</title>
<style>
  :root {{ --bg: #ffffff; --border: #e4e4e7; --text: #18181b; --prose: #27272a; --muted: #71717a; --bg-subtle: #fafafa; --accent: #0f4c81; }}
  body.dark {{ --bg: #0b0d12; --border: #242938; --text: #f1f5f9; --prose: #cbd5e1; --muted: #94a3b8; --bg-subtle: #131720; --accent: #00b4c8; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif; color: var(--text); background: var(--bg); margin: 0; padding: 36px 24px; line-height: 1.5; }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  .toolbar {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 24px; padding-bottom: 14px; border-bottom: 2px solid var(--accent); }}
  .brand {{ font-size: 12px; font-weight: 700; color: var(--accent); letter-spacing: 0.05em; }}
  .actions {{ display: flex; gap: 8px; align-items: center; }}
  .print-btn {{ background: var(--text); color: var(--bg); border: 0; border-radius: 6px; padding: 7px 14px; font-size: 12.5px; font-weight: 500; cursor: pointer; }}
  .theme-btn {{ background: var(--bg-subtle); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; font-size: 12px; cursor: pointer; }}
  h1 {{ font-size: 24px; font-weight: 700; margin: 0 0 8px; letter-spacing: -0.02em; }}
  h2 {{ font-size: 14px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--accent); margin: 28px 0 10px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }}
  h3 {{ font-size: 13px; font-weight: 600; margin: 18px 0 8px; }}
  .cover {{ background: var(--bg-subtle); border: 1px solid var(--border); border-left: 4px solid var(--accent); border-radius: 8px; padding: 18px 20px; margin-bottom: 20px; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-size: 12px; color: var(--muted); margin-top: 8px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; font-family: ui-monospace, monospace; }}
  .sev {{ background: {s_bg}; color: {s_fg}; }}
  .status {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); }}
  .tlp {{ background: var(--bg); color: var(--accent); border: 1px solid var(--accent); }}
  .tag {{ display: inline-block; padding: 1px 7px; border-radius: 4px; background: var(--bg-subtle); border: 1px solid var(--border); font-size: 11px; font-family: ui-monospace, monospace; margin-right: 4px; }}
  .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); border: 1px solid var(--border); border-top: 2px solid var(--accent); border-radius: 8px; overflow: hidden; margin-bottom: 22px; background: var(--bg-subtle); }}
  .stat {{ padding: 12px 14px; border-right: 1px solid var(--border); }}
  .stat:last-child {{ border-right: 0; }}
  .stat-label {{ font-size: 11px; color: var(--muted); }}
  .stat-val {{ font-size: 18px; font-weight: 600; margin-top: 2px; font-variant-numeric: tabular-nums; }}
  .prose {{ font-size: 14px; color: var(--prose); margin: 0; }}
  .notes {{ background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 6px; padding: 14px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-word; margin: 0; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 14px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-size: 11px; font-weight: 600; color: var(--muted); background: var(--bg-subtle); }}
  tbody tr:nth-child(even) {{ background: var(--bg-subtle); }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; word-break: break-all; }}
  .muted {{ color: var(--muted); font-weight: 400; }}
  a {{ color: #2563eb; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  footer {{ margin-top: 36px; padding-top: 14px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; }}
  @media print {{
    body, body.dark {{ --bg: #ffffff; --border: #e4e4e7; --text: #18181b; --prose: #27272a; --muted: #52525b; --bg-subtle: #fafafa; padding: 0; }}
    .actions {{ display: none; }}
    section, .cover, .stats {{ page-break-inside: avoid; }}
  }}
</style>
</head>
<body class="{'dark' if initial_dark else ''}">
  <div class="container">
    <div class="toolbar">
      <div class="brand">SHADOWHORN INTELLIGENCE REPORT</div>
      <div class="actions">
        <button class="theme-btn" onclick="document.body.classList.toggle('dark')">Toggle Dark / Light</button>
        <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
      </div>
    </div>
    <div class="cover">
      <h1>{title}</h1>
      <div class="meta">
        <span class="badge tlp">{tlp_label}</span>
        <span class="badge sev">{severity}</span>
        <span class="badge status">{status}</span>
        <span class="mono">{case_id}</span>
        <span>Updated {updated}</span>
      </div>
      {f'<div style="margin-top:10px">{tags_html}</div>' if tags_html else ''}
    </div>
    <div class="stats">
      <div class="stat"><div class="stat-label">Entities</div><div class="stat-val">{node_count}</div></div>
      <div class="stat"><div class="stat-label">Relationships</div><div class="stat-val">{edge_count}</div></div>
      <div class="stat"><div class="stat-label">Pivot Steps</div><div class="stat-val">{len(trail)}</div></div>
      <div class="stat"><div class="stat-label">Created</div><div class="stat-val" style="font-size:13px;font-family:ui-monospace,monospace;padding-top:4px">{esc(str(case_doc.get("created_at") or "")[:10])}</div></div>
    </div>
    {desc_html}
    {notes_html}
    {trail_html}
    {entities_html}
    <footer>
      <span>Generated by ShadowHorn  •  {tlp_label}</span>
      <span class="mono">{case_id}</span>
    </footer>
  </div>
</body>
</html>"""
