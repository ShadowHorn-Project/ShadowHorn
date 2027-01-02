"""Executive PDF Report Generator for ShadowHorn OSINT Intelligence Reports.

Generates publication-quality Dark or Print-Friendly Light PDFs from the
structured report object produced by comprehensive_report.py, using the shared
executive design system in pdf_theme.py.
"""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO

from reportlab.lib.units import inch
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageBreak,
    Paragraph,
    Spacer,
)

from pdf_theme import (
    CONTENT_W,
    MARGIN,
    PAGE_H,
    PAGE_W,
    AccentBar,
    ExecutivePageTemplate,
    SeverityBarChart,
    build_cover_banner,
    build_data_table,
    build_kv_table,
    build_metric_strip,
    build_styles,
    color_hex,
    esc_xml,
    generate_report_id,
    get_palette,
    safe_para,
    sanitize_tlp,
    section_block,
    severity_color,
)


def _derive_osint_severity_dist(report: dict) -> dict[str, int]:
    """Build a visual severity distribution from recommendations & risk findings."""
    dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}
    for rec in report.get("recommendations") or []:
        if not isinstance(rec, dict):
            continue
        p = str(rec.get("priority") or "").lower()
        if "critical" in p:
            dist["critical"] += 1
        elif "high" in p:
            dist["high"] += 1
        elif "medium" in p or "moderate" in p:
            dist["medium"] += 1
        elif "low" in p or "ongoing" in p:
            dist["low"] += 1
        else:
            dist["clean"] += 1
    if sum(dist.values()) == 0:
        rl = str((report.get("executive_summary") or {}).get("risk_level") or "clean").lower()
        if rl in dist:
            dist[rl] = 1
        else:
            dist["clean"] = 1
    return dist


def build_pdf_bytes(report: dict, theme: str = "dark", tlp: str = "TLP:CLEAR") -> bytes:
    """Build an executive OSINT PDF in 'dark' or print-friendly 'light' theme."""
    meta = report.get("meta", {}) or {}
    identifier = meta.get("identifier") or meta.get("name") or "Report"
    name = meta.get("name") or identifier
    exec_summary = report.get("executive_summary", {}) or {}
    risk_level = exec_summary.get("risk_level") or "Low"
    tlp_label = sanitize_tlp(tlp or meta.get("tlp"), default="TLP:CLEAR")

    palette = get_palette(theme=theme, accent="#00B4C8" if theme != "light" else "#0F4C81")
    S = build_styles(palette)
    now = datetime.now(timezone.utc)
    report_id = generate_report_id(f"osint:{identifier}", prefix="SH-OSINT")

    buf = BytesIO()
    doc = BaseDocTemplate(
        buf,
        pagesize=(PAGE_W, PAGE_H),
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN + 0.15 * inch,
        bottomMargin=MARGIN + 0.1 * inch,
    )
    frame = Frame(
        MARGIN,
        MARGIN + 0.05 * inch,
        CONTENT_W,
        PAGE_H - 2 * MARGIN - 0.25 * inch,
        id="main",
    )
    tmpl = ExecutivePageTemplate(
        palette=palette,
        header_title=f"OSINT Dossier — {name}",
        footer_left=f"ShadowHorn Intelligence Platform  •  {tlp_label}  •  {report_id}",
        tlp=tlp_label,
        report_id=report_id,
        id="bg",
        frames=[frame],
    )
    doc.addPageTemplates([tmpl])

    els = []

    # ── COVER / EXECUTIVE BRIEF (Page 1) ──────────────────────────────────
    profile_type = (meta.get("profile_type") or "OSINT Subject").title()
    els.append(Spacer(1, 0.15 * inch))
    els.append(
        build_cover_banner(
            title=name,
            subtitle=f"{profile_type}  •  Comprehensive Open-Source Intelligence Assessment",
            report_type="OSINT Intelligence Report",
            report_id=report_id,
            tlp=tlp_label,
            risk_label=risk_level,
            risk_score=None,
            palette=palette,
            styles=S,
        )
    )
    els.append(Spacer(1, 0.2 * inch))

    cover_rows = [
        ("Report ID", report_id),
        ("Generated", now.strftime("%B %d, %Y  %H:%M UTC")),
        ("Classification", tlp_label),
        ("Target Identifier", identifier),
        ("Location", meta.get("location")),
        ("Collection Mode", (meta.get("collection_mode") or "standard").title()),
        ("Compromise Status", "COMPROMISED" if meta.get("compromised") else "Not Compromised"),
    ]
    kv = build_kv_table(cover_rows, S, palette, mono_keys={"Report ID", "Target Identifier"})
    if kv:
        els.append(kv)
        els.append(Spacer(1, 0.18 * inch))

    # Executive Summary right on Page 1
    summary_text = exec_summary.get("summary") or "No summary available."
    lead_exec = [safe_para(summary_text, S["Body"])]
    risk_factors = exec_summary.get("risk_factors")
    if risk_factors and risk_factors != "Minimal risk indicators":
        rc_hex = color_hex(severity_color(risk_level, palette))
        lead_exec.append(
            Paragraph(
                f'<b>Key Risk Factors:</b> <font color="{rc_hex}">{esc_xml(risk_factors)}</font>',
                S["BodySmall"],
            )
        )
    els.append(section_block("1. EXECUTIVE SUMMARY", palette, S, lead_exec))
    els.append(Spacer(1, 0.14 * inch))

    # Key Metrics strip + Severity distribution
    counts = report.get("counts", {}) or {}
    kpi_items = [
        (str(counts.get("identifiers", 0)), "Identifiers"),
        (str(counts.get("platforms", 0)), "Platforms"),
        (str(counts.get("repositories", 0)), "Repositories"),
        (str(counts.get("total_stars", 0)), "Repo Stars"),
        (str(counts.get("connections", 0)), "Connections"),
    ]
    els.append(
        section_block(
            "2. ENTITY MATRIX & RISK BREAKDOWN",
            palette,
            S,
            [
                build_metric_strip(kpi_items, S, palette),
                Spacer(1, 10),
                SeverityBarChart(_derive_osint_severity_dist(report), palette),
            ],
        )
    )
    els.append(PageBreak())

    # ── 3. DIGITAL FOOTPRINT ──────────────────────────────────────────────
    df = report.get("digital_footprint", {}) or {}
    df_lead = [safe_para(df.get("analysis", "No data available."), S["Body"])]
    df_kv = build_kv_table(
        [
            ("Platforms Found", str(df.get("platforms_found", 0))),
            ("Accounts Identified", str(df.get("accounts_identified", 0))),
        ],
        S,
        palette,
    )
    if df_kv:
        df_lead.append(Spacer(1, 4))
        df_lead.append(df_kv)
    els.append(section_block("3. DIGITAL FOOTPRINT ANALYSIS", palette, S, df_lead))
    els.append(Spacer(1, 0.14 * inch))

    # ── 4. PLATFORM PRESENCE ──────────────────────────────────────────────
    platforms = report.get("platform_presence", []) or []
    if platforms:
        rows = [
            [
                p.get("platform", "—"),
                p.get("username", "—"),
                p.get("url", "—"),
                (p.get("bio") or "—")[:180],
            ]
            for p in platforms
        ]
        t = build_data_table(
            ["Platform", "Username", "Profile URL", "Bio / Details"],
            rows,
            [1.05 * inch, 1.15 * inch, 2.55 * inch, CONTENT_W - 4.75 * inch],
            S,
            palette,
            mono_cols={1, 2},
        )
        els.append(section_block(f"4. PLATFORM PRESENCE ({len(platforms)})", palette, S))
        els.append(t)
        els.append(Spacer(1, 0.15 * inch))

    # ── 5. REPOSITORIES ──────────────────────────────────────────────────
    repos = report.get("repositories", []) or []
    if repos:
        rows = [
            [
                r.get("name", "—"),
                r.get("language") or "—",
                str(r.get("stars", 0)),
                str(r.get("forks", 0)),
                (r.get("description") or "—")[:140],
            ]
            for r in repos
        ]
        t = build_data_table(
            ["Repository", "Language", "Stars", "Forks", "Description"],
            rows,
            [1.5 * inch, 0.85 * inch, 0.55 * inch, 0.55 * inch, CONTENT_W - 3.45 * inch],
            S,
            palette,
            mono_cols={0},
        )
        els.append(section_block(f"5. REPOSITORY ANALYSIS ({len(repos)})", palette, S))
        els.append(t)
        els.append(Spacer(1, 0.15 * inch))

    # ── 6. CONTENT & POSTS ────────────────────────────────────────────────
    _render_section_items(els, S, palette, report, "Content & Posts", "6")

    # ── 7. BEHAVIOR & INTERESTS ───────────────────────────────────────────
    beh_items = []
    _collect_section_items(beh_items, S, report, "Behavior")
    for label_key, heading in [
        (("activity_patterns", "Activity Pattern"), "Activity Patterns"),
        (("behavior", "Identified Interests"), "Interests"),
        (("behavior", "Behavioral Anomalies"), "Behavioral Anomalies"),
    ]:
        val = _find_section_value(report, label_key[0], label_key[1])
        if val:
            beh_items.append(Paragraph(heading, S["SubSection"]))
            beh_items.append(safe_para(val, S["Body"]))
    if beh_items:
        els.append(section_block("7. BEHAVIOR & INTERESTS", palette, S, beh_items[:3]))
        els.extend(beh_items[3:])
        els.append(Spacer(1, 0.12 * inch))

    # ── 8. RELATIONSHIP NETWORK ───────────────────────────────────────────
    rel = report.get("relationship_analysis", {}) or {}
    rel_lead = [safe_para(rel.get("summary", "No relationship data available."), S["Body"])]
    conn_count = rel.get("connection_count", 0)
    if conn_count:
        rel_lead.append(safe_para(f"Total mapped connections: {conn_count}", S["Muted"]))
    rel_section = _find_generic_section(report, "Relationship")
    if rel_section:
        for item in rel_section.get("items", []):
            lbl, val = item.get("label", ""), item.get("value", "")
            if lbl and val and lbl != "Total Connections":
                rel_lead.append(Paragraph(f"<b>{esc_xml(lbl)}:</b>  {esc_xml(val)}", S["BodySmall"]))
    els.append(section_block("8. RELATIONSHIP NETWORK", palette, S, rel_lead[:4]))
    els.extend(rel_lead[4:])
    els.append(Spacer(1, 0.12 * inch))

    # ── 9. ACTIVITY TIMELINE ──────────────────────────────────────────────
    timeline_sec = _find_generic_section(report, "Evidence") or _find_generic_section(report, "Timeline")
    if timeline_sec and timeline_sec.get("items"):
        t_items = []
        for item in timeline_sec["items"]:
            val, lbl = item.get("value", ""), item.get("label", "")
            if val:
                if lbl and lbl not in val:
                    t_items.append(Paragraph(f"<b>{esc_xml(lbl)}:</b>  {esc_xml(val)}", S["BodySmall"]))
                else:
                    t_items.append(safe_para(val, S["BodySmall"]))
        if t_items:
            els.append(section_block("9. ACTIVITY TIMELINE", palette, S, t_items[:4]))
            els.extend(t_items[4:])
            els.append(Spacer(1, 0.12 * inch))

    # ── 10. ATTACK SURFACE ────────────────────────────────────────────────
    atk_items = [safe_para((report.get("attack_surface") or {}).get("analysis", "No data."), S["Body"])]
    attack_sec = _find_generic_section(report, "Attack Surface")
    if attack_sec:
        for item in attack_sec.get("items", []):
            lbl, val = item.get("label", ""), item.get("value", "")
            if lbl and val:
                atk_items.append(Paragraph(f"<b>{esc_xml(lbl)}:</b>  {esc_xml(val)}", S["BodySmall"]))
    els.append(section_block("10. ATTACK SURFACE ASSESSMENT", palette, S, atk_items[:4]))
    els.extend(atk_items[4:])
    els.append(Spacer(1, 0.12 * inch))

    # ── 11. THREAT ANALYSIS ───────────────────────────────────────────────
    thr_items = [safe_para((report.get("threat_analysis") or {}).get("analysis", "No data."), S["Body"])]
    threat_sec = _find_generic_section(report, "Threat Assessment")
    if threat_sec:
        for item in threat_sec.get("items", []):
            lbl, val = item.get("label", ""), item.get("value", "")
            if lbl and val:
                thr_items.append(Paragraph(f"<b>{esc_xml(lbl)}:</b>  {esc_xml(val)}", S["BodySmall"]))
    els.append(section_block("11. THREAT ANALYSIS", palette, S, thr_items[:4]))
    els.extend(thr_items[4:])
    els.append(Spacer(1, 0.12 * inch))

    # ── 12. INDICATORS OF COMPROMISE ──────────────────────────────────────
    iocs = report.get("indicators_of_compromise", {}) or {}
    ioc_groups = [
        ("Email Addresses", iocs.get("emails", [])),
        ("Usernames / Accounts", iocs.get("accounts", [])),
        ("Platform URLs", iocs.get("platform_urls", [])),
        ("Repository URLs", iocs.get("repository_urls", [])),
    ]
    if any(items for _, items in ioc_groups):
        els.append(section_block("12. INDICATORS OF COMPROMISE", palette, S))
        for group_name, items in ioc_groups:
            if not items:
                continue
            rows = [[str(i), str(item)] for i, item in enumerate(items, 1)]
            t = build_data_table(
                ["#", group_name],
                rows,
                [0.45 * inch, CONTENT_W - 0.45 * inch],
                S,
                palette,
                mono_cols={1},
            )
            els.append(KeepTogether([Paragraph(group_name, S["SubSection"]), t]))
            els.append(Spacer(1, 0.1 * inch))

    # ── 13. RECOMMENDATIONS ───────────────────────────────────────────────
    recs = report.get("recommendations", []) or []
    if recs:
        rec_rows = []
        for rec in recs:
            if not isinstance(rec, dict):
                continue
            priority = str(rec.get("priority", "MEDIUM"))
            action = str(rec.get("action", ""))
            pc_hex = color_hex(severity_color(priority, palette))
            rec_rows.append([
                Paragraph(f'<font color="{pc_hex}"><b>{esc_xml(priority.upper())}</b></font>', S["BodySmall"]),
                safe_para(action, S["BodySmall"]),
            ])
        if rec_rows:
            rt = build_data_table(
                ["Priority", "Recommended Action"],
                rec_rows,
                [1.15 * inch, CONTENT_W - 1.15 * inch],
                S,
                palette,
            )
            els.append(section_block("13. RECOMMENDATIONS", palette, S))
            els.append(rt)
            els.append(Spacer(1, 0.14 * inch))

    # ── 14. INVESTIGATION PIVOTS ──────────────────────────────────────────
    pivots = report.get("investigation_pivots", []) or []
    if pivots:
        p_blocks = []
        for p in pivots:
            if not isinstance(p, dict):
                continue
            p_blocks.append(
                KeepTogether([
                    Paragraph(f"<b>{esc_xml(p.get('name', ''))}</b>", S["SubSection"]),
                    safe_para(p.get("description", ""), S["Body"]),
                ])
            )
        if p_blocks:
            els.append(section_block("14. INVESTIGATION PIVOTS", palette, S, [p_blocks[0]]))
            els.extend(p_blocks[1:])
            els.append(Spacer(1, 0.12 * inch))

    # ── 15. AI NARRATIVE ──────────────────────────────────────────────────
    ai = report.get("ai_narrative", "")
    if ai:
        els.append(section_block("15. AI INTELLIGENCE NARRATIVE", palette, S, [safe_para(ai, S["Body"])]))
        els.append(Spacer(1, 0.14 * inch))

    # ── REMAINING GENERIC SECTIONS (catch-all) ────────────────────────────
    rendered_titles = {
        "executive summary", "subject profile", "correlation summary",
        "digital identifiers", "platform presence", "top repositories",
        "relationship intelligence", "behavior", "content & posts",
        "evidence & source", "intelligence indicators", "attack surface",
        "threat assessment", "ai analysis", "prioritized recommendations",
        "investigation",
    }
    for sec in (report.get("sections", []) or [])[:40]:
        if not isinstance(sec, dict):
            continue
        title_text = str(sec.get("title") or "Additional Intelligence")
        title_lower = title_text.lower()
        if any(rt in title_lower for rt in rendered_titles):
            continue
        items = (sec.get("items") or [])[:100]
        if not items:
            continue
        s_els = [
            Paragraph(f"<b>{esc_xml(item.get('label', ''))}:</b>  {esc_xml(item.get('value', ''))}", S["BodySmall"])
            for item in items
            if isinstance(item, dict) and item.get("label") and item.get("value")
        ]
        if s_els:
            els.append(section_block(title_text, palette, S, s_els[:4]))
            els.extend(s_els[4:])
            els.append(Spacer(1, 0.1 * inch))

    # ── CLOSING SIGNATURE BLOCK ───────────────────────────────────────────
    els.append(Spacer(1, 0.25 * inch))
    els.append(
        KeepTogether([
            AccentBar(CONTENT_W, 1.5, palette["accent"]),
            Spacer(1, 8),
            Paragraph("END OF INTELLIGENCE REPORT", S["CoverCenterSub"]),
            Paragraph(
                f"ShadowHorn Intelligence Platform  •  {esc_xml(report_id)}  •  {esc_xml(tlp_label)}  •  {now.strftime('%Y-%m-%d %H:%M UTC')}",
                S["MetricLbl"],
            ),
        ])
    )

    doc.build(els)
    buf.seek(0)
    return buf.getvalue()


def _find_generic_section(report, keyword):
    kw = keyword.lower()
    for sec in report.get("sections", []) or []:
        if kw in (sec.get("title") or "").lower():
            return sec
    return None


def _find_section_value(report, keyword, label_keyword):
    sec = _find_generic_section(report, keyword)
    if not sec:
        return None
    lk = label_keyword.lower()
    for item in sec.get("items", []) or []:
        if lk in (item.get("label") or "").lower():
            return item.get("value")
    return None


def _collect_section_items(target_list, S, report, keyword):
    sec = _find_generic_section(report, keyword)
    if not sec or not sec.get("items"):
        return
    for item in sec["items"]:
        lbl, val = item.get("label", ""), item.get("value", "")
        if lbl and val:
            target_list.append(Paragraph(f"<b>{esc_xml(lbl)}:</b>  {esc_xml(val)}", S["BodySmall"]))


def _render_section_items(els, S, palette, report, keyword, number):
    sec = _find_generic_section(report, keyword)
    if not sec or not sec.get("items"):
        return
    items = []
    for item in sec["items"]:
        lbl, val = item.get("label", ""), item.get("value", "")
        if lbl and val:
            items.append(Paragraph(f"<b>{esc_xml(lbl)}:</b>  {esc_xml(val)}", S["BodySmall"]))
    if items:
        title = f"{number}. {(sec.get('title') or keyword).upper()}"
        els.append(section_block(title, palette, S, items[:4]))
        els.extend(items[4:])
        els.append(Spacer(1, 0.12 * inch))
