"""Executive CTI PDF Report Builder for ShadowHorn.

Renders publication-quality Dark or Print-Friendly Light PDFs for:
  1. Investigation reports (multi-IOC case reports)
  2. IOC deep-dive reports (single indicator analysis)

Shares the executive layout, typography, severity bar charts, and zero-overflow
monospace wrapping helpers in pdf_theme.py.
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


def _overall_severity_from_score(score: int | float) -> str:
    s = float(score or 0)
    if s >= 80:
        return "critical"
    if s >= 60:
        return "high"
    if s >= 35:
        return "medium"
    if s > 0:
        return "low"
    return "clean"


def build_investigation_report_pdf(
    report: dict, theme: str = "dark", tlp: str = "TLP:AMBER"
) -> bytes:
    """Build a multi-IOC CTI Investigation PDF in 'dark' or 'light' theme."""
    meta = report.get("meta", {}) or {}
    stats = report.get("stats", {}) or {}
    inv_name = meta.get("investigation_name") or "Investigation Report"
    tlp_label = sanitize_tlp(tlp or meta.get("tlp"), default="TLP:AMBER")
    max_score = stats.get("max_score", 0) or 0
    avg_score = stats.get("avg_score", 0) or 0
    overall_sev = _overall_severity_from_score(max_score)

    accent_hex = "#7C3AED" if theme != "light" else "#4C1D95"
    palette = get_palette(theme=theme, accent=accent_hex)
    S = build_styles(palette)
    report_id = generate_report_id(f"cti-inv:{inv_name}", prefix="SH-CTI")
    gen_at = str(meta.get("generated_at") or datetime.now(timezone.utc).isoformat())[:19].replace("T", " ")

    buf = BytesIO()
    frame = Frame(
        MARGIN,
        MARGIN + 0.05 * inch,
        CONTENT_W,
        PAGE_H - 2 * MARGIN - 0.25 * inch,
        id="main",
    )
    tmpl = ExecutivePageTemplate(
        palette=palette,
        header_title=f"CTI Investigation — {inv_name}",
        footer_left=f"ShadowHorn CTI  •  {tlp_label}  •  {report_id}",
        tlp=tlp_label,
        report_id=report_id,
        id="cti_inv",
        frames=[frame],
    )
    doc = BaseDocTemplate(
        buf,
        pagesize=(PAGE_W, PAGE_H),
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN + 0.15 * inch,
        bottomMargin=MARGIN + 0.1 * inch,
    )
    doc.addPageTemplates([tmpl])

    story = []

    # ── Cover Banner & Executive Summary (Page 1) ─────────────────────────
    story.append(Spacer(1, 0.15 * inch))
    story.append(
        build_cover_banner(
            title=inv_name,
            subtitle=meta.get("description") or "Multi-IOC Threat Intelligence Investigation Brief",
            report_type="CTI Investigation Report",
            report_id=report_id,
            tlp=tlp_label,
            risk_label=overall_sev,
            risk_score=f"{max_score}/100 Peak",
            palette=palette,
            styles=S,
        )
    )
    story.append(Spacer(1, 0.18 * inch))

    meta_rows = [
        ("Report ID", report_id),
        ("Generated (UTC)", gen_at),
        ("Classification", tlp_label),
        ("Investigation Status", str(meta.get("status", "active")).upper()),
        ("Intelligence Sources", ", ".join(stats.get("sources_used", [])) or "N/A"),
        ("Tags", ", ".join(meta.get("tags", [])) if meta.get("tags") else None),
    ]
    kv = build_kv_table(meta_rows, S, palette, mono_keys={"Report ID"})
    if kv:
        story.append(kv)
        story.append(Spacer(1, 0.16 * inch))

    story.append(
        section_block(
            "1. EXECUTIVE SUMMARY",
            palette,
            S,
            [safe_para(report.get("executive_summary", "N/A"), S["Body"])],
        )
    )
    story.append(Spacer(1, 0.14 * inch))

    # ── KPI Strip & Visual Severity Bar ───────────────────────────────────
    sev_dist = stats.get("severity_distribution", {}) or {}
    type_dist = stats.get("type_distribution", {}) or {}
    kpi_items = [
        (str(stats.get("total_iocs", 0)), "Total IOCs"),
        (f"{max_score}/100", "Peak Threat"),
        (f"{avg_score}/100", "Avg Score"),
        (str(sev_dist.get("critical", 0) + sev_dist.get("high", 0)), "Crit / High"),
        (str(len(stats.get("sources_used", []))), "Intel Feeds"),
    ]
    lead_metrics = [
        build_metric_strip(kpi_items, S, palette),
        Spacer(1, 10),
        SeverityBarChart(sev_dist, palette),
    ]
    story.append(section_block("2. SEVERITY & EXPOSURE OVERVIEW", palette, S, lead_metrics))

    if type_dist:
        type_rows = [
            [ttype.upper(), str(tcount)]
            for ttype, tcount in sorted(type_dist.items(), key=lambda x: -x[1])
        ]
        story.append(Spacer(1, 8))
        story.append(
            KeepTogether([
                Paragraph("Entity / IOC Type Matrix", S["SubSection"]),
                build_data_table(
                    ["Indicator Type", "Count"],
                    type_rows,
                    [CONTENT_W * 0.65, CONTENT_W * 0.35],
                    S,
                    palette,
                    mono_cols={0},
                ),
            ])
        )

    # ── Top Threats Table (zero-overflow wrapped IOCs) ────────────────────
    top_threats = report.get("top_threats", []) or []
    if top_threats:
        story.append(PageBreak())
        rows = []
        for tt in top_threats[:20]:
            sev = str(tt.get("severity", "unknown"))
            sc_hex = color_hex(severity_color(sev, palette))
            rows.append([
                str(tt.get("ioc", "?")),
                str(tt.get("ioc_type", "?")).upper(),
                f"{tt.get('score', 0)}/100",
                Paragraph(f'<font color="{sc_hex}"><b>{esc_xml(sev.upper())}</b></font>', S["BodySmall"]),
            ])
        t = build_data_table(
            ["Indicator (IOC)", "Type", "Score", "Severity"],
            rows,
            [CONTENT_W - 2.6 * inch, 0.85 * inch, 0.8 * inch, 0.95 * inch],
            S,
            palette,
            mono_cols={0, 1},
        )
        story.append(section_block("3. TOP EXPOSED ASSETS & THREATS", palette, S, accent=palette["critical"]))
        story.append(t)
        story.append(Spacer(1, 0.14 * inch))

    # ── Detailed Findings (KeepTogether per IOC) ──────────────────────────
    detailed = report.get("detailed_findings", []) or []
    if detailed:
        story.append(section_block("4. DETAILED IOC FINDINGS", palette, S))
        for idx, finding in enumerate(detailed[:25], 1):
            sev = str(finding.get("severity", "unknown"))
            sc_hex = color_hex(severity_color(sev, palette))
            ioc_str = str(finding.get("ioc", "?"))
            ioc_t = str(finding.get("ioc_type", "?")).upper()
            try:
                safe_score = max(0, min(100, int(float(finding.get("score") or 0))))
            except (ValueError, TypeError):
                safe_score = 0
            block = [
                Paragraph(
                    f'{idx}. <font name="Courier">{esc_xml(ioc_str)}</font> '
                    f'({esc_xml(ioc_t)}) — Score: <b>{esc_xml(safe_score)}/100</b> '
                    f'<font color="{sc_hex}"><b>[{esc_xml(sev.upper())}]</b></font>',
                    S["SubSection"],
                )
            ]
            for sf in finding.get("source_findings", []) or []:
                src = sf.get("source", "Unknown")
                details = ", ".join(
                    f"{k}: {v}"
                    for k, v in sf.items()
                    if k != "source" and v and v != "N/A" and v != [] and v != 0
                )
                if details:
                    block.append(
                        Paragraph(
                            f"&bull; <b>{esc_xml(src)}</b>: {esc_xml(details[:380])}",
                            S["Bullet"],
                        )
                    )
            block.append(Spacer(1, 6))
            story.append(KeepTogether(block))

    # ── Recommendations ───────────────────────────────────────────────────
    recs = report.get("recommendations", []) or []
    if recs:
        rec_items = [Paragraph(f"&bull; {esc_xml(r)}", S["Bullet"]) for r in recs]
        story.append(
            section_block(
                "5. RECOMMENDED REMEDIATION",
                palette,
                S,
                rec_items[:5],
                accent=palette["clean"],
            )
        )
        story.extend(rec_items[5:])

    story.append(Spacer(1, 0.2 * inch))
    story.append(
        KeepTogether([
            AccentBar(CONTENT_W, 1.5, palette["accent"]),
            Spacer(1, 6),
            Paragraph(
                f"End of CTI Investigation Report  •  {esc_xml(report_id)}  •  {esc_xml(tlp_label)}",
                S["MetricLbl"],
            ),
        ])
    )

    doc.build(story)
    return buf.getvalue()


def build_ioc_report_pdf(
    report: dict, theme: str = "dark", tlp: str = "TLP:AMBER"
) -> bytes:
    """Build a single-IOC Deep-Dive PDF in 'dark' or 'light' theme."""
    meta = report.get("meta", {}) or {}
    ioc_value = str(meta.get("ioc") or "Unknown IOC")
    ioc_type = str(meta.get("ioc_type") or "unknown")
    score = report.get("threat_score", 0) or 0
    severity = str(report.get("severity") or _overall_severity_from_score(score))
    tlp_label = sanitize_tlp(tlp or meta.get("tlp"), default="TLP:AMBER")

    accent_hex = "#00B4C8" if theme != "light" else "#0F4C81"
    palette = get_palette(theme=theme, accent=accent_hex)
    S = build_styles(palette)
    report_id = generate_report_id(f"cti-ioc:{ioc_value}", prefix="SH-IOC")
    gen_at = str(meta.get("generated_at") or datetime.now(timezone.utc).isoformat())[:19].replace("T", " ")

    buf = BytesIO()
    frame = Frame(
        MARGIN,
        MARGIN + 0.05 * inch,
        CONTENT_W,
        PAGE_H - 2 * MARGIN - 0.25 * inch,
        id="main",
    )
    tmpl = ExecutivePageTemplate(
        palette=palette,
        header_title=f"IOC Analysis — {ioc_value[:48]}",
        footer_left=f"ShadowHorn CTI  •  {tlp_label}  •  {report_id}",
        tlp=tlp_label,
        report_id=report_id,
        id="cti_ioc",
        frames=[frame],
    )
    doc = BaseDocTemplate(
        buf,
        pagesize=(PAGE_W, PAGE_H),
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN + 0.15 * inch,
        bottomMargin=MARGIN + 0.1 * inch,
    )
    doc.addPageTemplates([tmpl])

    story = []

    # ── Cover Banner & Assessment (Page 1) ────────────────────────────────
    story.append(Spacer(1, 0.15 * inch))
    display_title = ioc_value if len(ioc_value) <= 38 else f"{ioc_value[:35]}..."
    story.append(
        build_cover_banner(
            title=display_title,
            subtitle=f"Single-Indicator Deep-Dive Analysis  •  Type: {ioc_type.upper()}",
            report_type="IOC Deep-Dive Report",
            report_id=report_id,
            tlp=tlp_label,
            risk_label=severity,
            risk_score=f"{score}/100",
            palette=palette,
            styles=S,
        )
    )
    story.append(Spacer(1, 0.18 * inch))

    kv = build_kv_table(
        [
            ("Report ID", report_id),
            ("Full Indicator", ioc_value),
            ("Indicator Type", ioc_type.upper()),
            ("Threat Score", f"{score}/100 ({severity.upper()})"),
            ("Generated (UTC)", gen_at),
            ("Classification", tlp_label),
        ],
        S,
        palette,
        mono_keys={"Report ID", "Full Indicator"},
    )
    if kv:
        story.append(kv)
        story.append(Spacer(1, 0.16 * inch))

    story.append(
        section_block(
            "1. EXECUTIVE SUMMARY",
            palette,
            S,
            [safe_para(report.get("executive_summary", "N/A"), S["Body"])],
        )
    )
    story.append(Spacer(1, 0.12 * inch))

    # ── Score Breakdown ───────────────────────────────────────────────────
    breakdown = report.get("score_breakdown", {}) or {}
    if breakdown:
        rows = [
            [src, str(val)]
            for src, val in sorted(
                breakdown.items(),
                key=lambda x: -(x[1] if isinstance(x[1], (int, float)) else 0),
            )
        ]
        bt = build_data_table(
            ["Intelligence Source", "Contribution / Score"],
            rows,
            [CONTENT_W * 0.65, CONTENT_W * 0.35],
            S,
            palette,
            mono_cols={1},
        )
        story.append(section_block("2. SCORE BREAKDOWN BY SOURCE", palette, S))
        story.append(bt)
        story.append(Spacer(1, 0.14 * inch))

    # ── Key Findings ──────────────────────────────────────────────────────
    key_findings = report.get("key_findings", []) or []
    if key_findings:
        kf_items = [Paragraph(f"&bull; {esc_xml(kf)}", S["Bullet"]) for kf in key_findings]
        story.append(
            section_block(
                "3. KEY FINDINGS",
                palette,
                S,
                kf_items[:5],
                accent=severity_color(severity, palette),
            )
        )
        story.extend(kf_items[5:])
        story.append(Spacer(1, 0.14 * inch))

    # ── Source-by-Source Analysis ─────────────────────────────────────────
    source_findings = report.get("source_findings", []) or []
    if source_findings:
        story.append(section_block("4. SOURCE-BY-SOURCE TELEMETRY", palette, S))
        for sf in source_findings:
            src = str(sf.get("source", "Unknown"))
            pairs = [
                (k, str(v))
                for k, v in sf.items()
                if k != "source" and v and v != "N/A" and v != [] and v != 0
            ]
            if pairs:
                tbl = build_kv_table(pairs, S, palette)
                if tbl is not None:
                    story.append(KeepTogether([Paragraph(esc_xml(src), S["SubSection"]), tbl, Spacer(1, 8)]))
                else:
                    story.append(
                        KeepTogether([
                            Paragraph(esc_xml(src), S["SubSection"]),
                            safe_para("No significant findings reported by this source.", S["Muted"]),
                            Spacer(1, 6),
                        ])
                    )
            else:
                story.append(
                    KeepTogether([
                        Paragraph(esc_xml(src), S["SubSection"]),
                        safe_para("No significant findings reported by this source.", S["Muted"]),
                        Spacer(1, 6),
                    ])
                )

    # ── Recommendations ───────────────────────────────────────────────────
    recs = report.get("recommendations", []) or []
    if recs:
        rec_items = [Paragraph(f"&bull; {esc_xml(r)}", S["Bullet"]) for r in recs]
        story.append(
            section_block(
                "5. RECOMMENDED ACTIONS",
                palette,
                S,
                rec_items[:5],
                accent=palette["clean"],
            )
        )
        story.extend(rec_items[5:])

    story.append(Spacer(1, 0.2 * inch))
    story.append(
        KeepTogether([
            AccentBar(CONTENT_W, 1.5, palette["accent"]),
            Spacer(1, 6),
            Paragraph(
                f"End of IOC Deep-Dive Report  •  {esc_xml(report_id)}  •  {esc_xml(tlp_label)}",
                S["MetricLbl"],
            ),
        ])
    )

    doc.build(story)
    return buf.getvalue()
