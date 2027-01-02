"""Shared executive PDF theme, typography, and visual flowables for ShadowHorn.

Provides a unified design language across OSINT, CTI Investigation, and single-IOC
PDF reports with both Dark (screen/briefing) and Light (print/email-friendly) themes,
zero-overflow monospace wrapping for SHA-256 hashes/URLs, severity distribution bars,
and consistent running headers/footers.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

PAGE_W, PAGE_H = letter
MARGIN = 0.6 * inch
CONTENT_W = PAGE_W - 2 * MARGIN

_ALLOWED_TLP = {
    "TLP:CLEAR",
    "TLP:WHITE",
    "TLP:GREEN",
    "TLP:AMBER",
    "TLP:AMBER+STRICT",
    "TLP:RED",
}


def sanitize_tlp(tlp: Any, default: str = "TLP:AMBER") -> str:
    """Validate TLP classification against the FIRST TLP 2.0 allowlist."""
    val = str(tlp or "").strip().upper()
    return val if val in _ALLOWED_TLP else default


def get_palette(theme: str = "dark", accent: str | None = None) -> dict[str, Any]:
    """Return a theme color palette ('dark' or 'light')."""
    is_light = str(theme or "dark").strip().lower() == "light"
    if is_light:
        acc = colors.HexColor(accent or "#0F4C81")
        return {
            "theme": "light",
            "page_bg": colors.HexColor("#FFFFFF"),
            "surface": colors.HexColor("#F8FAFC"),
            "surface_alt": colors.HexColor("#F1F5F9"),
            "header_bg": colors.HexColor("#0F172A"),
            "header_fg": colors.HexColor("#F8FAFC"),
            "text": colors.HexColor("#0F172A"),
            "text_secondary": colors.HexColor("#334155"),
            "muted": colors.HexColor("#64748B"),
            "border": colors.HexColor("#CBD5E1"),
            "accent": acc,
            "accent_soft": colors.HexColor("#1E40AF"),
            "critical": colors.HexColor("#DC2626"),
            "high": colors.HexColor("#EA580C"),
            "medium": colors.HexColor("#D97706"),
            "low": colors.HexColor("#2563EB"),
            "clean": colors.HexColor("#16A34A"),
            "purple": colors.HexColor("#6D28D9"),
            "sidebar_stripe": colors.HexColor("#E2E8F0"),
        }

    acc = colors.HexColor(accent or "#00B4C8")
    return {
        "theme": "dark",
        "page_bg": colors.HexColor("#0B0D12"),
        "surface": colors.HexColor("#131720"),
        "surface_alt": colors.HexColor("#191F2C"),
        "header_bg": colors.HexColor("#1E2738"),
        "header_fg": colors.HexColor("#F1F5F9"),
        "text": colors.HexColor("#F1F5F9"),
        "text_secondary": colors.HexColor("#CBD5E1"),
        "muted": colors.HexColor("#94A3B8"),
        "border": colors.HexColor("#2A3446"),
        "accent": acc,
        "accent_soft": colors.HexColor("#64C8FF"),
        "critical": colors.HexColor("#EF4444"),
        "high": colors.HexColor("#F97316"),
        "medium": colors.HexColor("#F59E0B"),
        "low": colors.HexColor("#3B82F6"),
        "clean": colors.HexColor("#22C55E"),
        "purple": colors.HexColor("#A78BFA"),
        "sidebar_stripe": colors.HexColor("#131720"),
    }


def color_hex(c: colors.Color) -> str:
    """Convert a ReportLab Color into a standard '#RRGGBB' string for <font> markup."""
    hv = c.hexval() if hasattr(c, "hexval") else str(c)
    if hv.startswith("0x"):
        return "#" + hv[2:]
    if hv.startswith("#x"):
        return "#" + hv[2:]
    return hv


def severity_color(level: str, palette: dict[str, Any]) -> colors.Color:
    lv = (level or "").strip().lower()
    if "critical" in lv:
        return palette["critical"]
    if "high" in lv:
        return palette["high"]
    if "medium" in lv or "moderate" in lv:
        return palette["medium"]
    if "low" in lv or "ongoing" in lv:
        return palette["low"]
    if "clean" in lv or "minimal" in lv or "info" in lv:
        return palette["clean"]
    return palette["muted"]


def generate_report_id(seed_text: str, prefix: str = "SH") -> str:
    """Deterministic short executive Report ID (e.g. SH-20270101-A4F9C2)."""
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    digest = hashlib.sha256(f"{seed_text}:{day}".encode("utf-8", errors="ignore")).hexdigest()[:6].upper()
    return f"{prefix}-{day}-{digest}"


def esc_xml(text: Any) -> str:
    if text is None:
        return ""
    s = str(text)
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_styles(palette: dict[str, Any]) -> dict[str, ParagraphStyle]:
    """Create a complete, consistent ParagraphStyle dictionary for the chosen palette."""
    return {
        "CoverBrand": ParagraphStyle(
            "CoverBrand",
            fontName="Helvetica-Bold",
            fontSize=10,
            textColor=palette["accent"],
            leading=13,
            alignment=TA_LEFT,
        ),
        "CoverTitle": ParagraphStyle(
            "CoverTitle",
            fontName="Helvetica-Bold",
            fontSize=26,
            textColor=palette["text"],
            leading=31,
            alignment=TA_LEFT,
            spaceAfter=4,
        ),
        "CoverSub": ParagraphStyle(
            "CoverSub",
            fontName="Helvetica",
            fontSize=12,
            textColor=palette["muted"],
            leading=16,
            alignment=TA_LEFT,
            spaceAfter=4,
        ),
        "CoverCenter": ParagraphStyle(
            "CoverCenter",
            fontName="Helvetica-Bold",
            fontSize=24,
            textColor=palette["accent"],
            leading=30,
            alignment=TA_CENTER,
            spaceAfter=6,
        ),
        "CoverCenterSub": ParagraphStyle(
            "CoverCenterSub",
            fontName="Helvetica",
            fontSize=11,
            textColor=palette["muted"],
            leading=15,
            alignment=TA_CENTER,
            spaceAfter=4,
        ),
        "Section": ParagraphStyle(
            "Section",
            fontName="Helvetica-Bold",
            fontSize=14,
            textColor=palette["accent"],
            leading=18,
            spaceBefore=12,
            spaceAfter=4,
            keepWithNext=True,
        ),
        "SubSection": ParagraphStyle(
            "SubSection",
            fontName="Helvetica-Bold",
            fontSize=11,
            textColor=palette["text"],
            leading=14,
            spaceBefore=8,
            spaceAfter=3,
            keepWithNext=True,
        ),
        "Body": ParagraphStyle(
            "Body",
            fontName="Helvetica",
            fontSize=9.5,
            textColor=palette["text"],
            leading=13.5,
            alignment=TA_JUSTIFY,
            spaceAfter=5,
        ),
        "BodyLeft": ParagraphStyle(
            "BodyLeft",
            fontName="Helvetica",
            fontSize=9,
            textColor=palette["text"],
            leading=12.5,
            alignment=TA_LEFT,
            spaceAfter=3,
            wordWrap="CJK",
        ),
        "BodySmall": ParagraphStyle(
            "BodySmall",
            fontName="Helvetica",
            fontSize=8.5,
            textColor=palette["text_secondary"],
            leading=11.5,
            alignment=TA_LEFT,
            spaceAfter=2,
            wordWrap="CJK",
        ),
        "Mono": ParagraphStyle(
            "Mono",
            fontName="Courier",
            fontSize=8,
            textColor=palette["text"],
            leading=10.5,
            alignment=TA_LEFT,
            wordWrap="CJK",
        ),
        "Muted": ParagraphStyle(
            "Muted",
            fontName="Helvetica",
            fontSize=8.5,
            textColor=palette["muted"],
            leading=11.5,
            spaceAfter=3,
        ),
        "Label": ParagraphStyle(
            "Label",
            fontName="Helvetica-Bold",
            fontSize=8.5,
            textColor=palette["accent_soft"] if palette["theme"] == "dark" else palette["accent"],
            leading=11,
            alignment=TA_LEFT,
        ),
        "TableHeader": ParagraphStyle(
            "TableHeader",
            fontName="Helvetica-Bold",
            fontSize=8.5,
            textColor=palette["header_fg"],
            leading=11,
            alignment=TA_LEFT,
        ),
        "Bullet": ParagraphStyle(
            "Bullet",
            fontName="Helvetica",
            fontSize=9,
            textColor=palette["text"],
            leading=13,
            leftIndent=12,
            spaceAfter=3,
            wordWrap="CJK",
        ),
        "MetricVal": ParagraphStyle(
            "MetricVal",
            fontName="Helvetica-Bold",
            fontSize=15,
            textColor=palette["accent"],
            alignment=TA_CENTER,
            leading=18,
        ),
        "MetricLbl": ParagraphStyle(
            "MetricLbl",
            fontName="Helvetica",
            fontSize=7.5,
            textColor=palette["muted"],
            alignment=TA_CENTER,
            leading=10,
        ),
        "BadgeRight": ParagraphStyle(
            "BadgeRight",
            fontName="Helvetica-Bold",
            fontSize=9,
            textColor=palette["text"],
            alignment=TA_RIGHT,
            leading=12,
        ),
    }


def safe_para(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(esc_xml(text), style)


def mono_para(text: Any, styles: dict[str, ParagraphStyle]) -> Paragraph:
    """Render long IOCs, SHA-256 hashes, URLs, and domains with guaranteed line wrapping."""
    return Paragraph(esc_xml(text), styles["Mono"])


class AccentBar(Flowable):
    """Crisp horizontal rule."""

    def __init__(self, width: float, height: float = 2.0, color: colors.Color = colors.cyan):
        super().__init__()
        self.width = width
        self.height = height
        self.color = color

    def draw(self):
        self.canv.setFillColor(self.color)
        self.canv.rect(0, 0, self.width, self.height, fill=1, stroke=0)


class SeverityBarChart(Flowable):
    """Vector horizontal stacked severity bar with legend (Critical/High/Medium/Low/Clean)."""

    def __init__(self, distribution: dict[str, int], palette: dict[str, Any], width: float = CONTENT_W):
        super().__init__()
        self.distribution = distribution or {}
        self.palette = palette
        self.width = width
        self.height = 46

    def draw(self):
        canv = self.canv
        canv.saveState()
        ordered = [
            ("critical", "Critical", self.palette["critical"]),
            ("high", "High", self.palette["high"]),
            ("medium", "Medium", self.palette["medium"]),
            ("low", "Low", self.palette["low"]),
            ("clean", "Clean", self.palette["clean"]),
        ]
        counts = [(k, lbl, col, int(self.distribution.get(k, 0) or 0)) for k, lbl, col in ordered]
        total = sum(c for _, _, _, c in counts)

        bar_y = 24
        bar_h = 14
        # Background track
        canv.setFillColor(self.palette["surface_alt"])
        canv.setStrokeColor(self.palette["border"])
        canv.setLineWidth(0.5)
        canv.roundRect(0, bar_y, self.width, bar_h, 3, fill=1, stroke=1)

        if total > 0:
            x = 0.0
            for _, _, col, cnt in counts:
                if cnt <= 0:
                    continue
                seg_w = (cnt / total) * self.width
                canv.setFillColor(col)
                canv.rect(x, bar_y, seg_w, bar_h, fill=1, stroke=0)
                x += seg_w

        # Legend row beneath bar
        lx = 0.0
        legend_y = 6
        canv.setFont("Helvetica", 8)
        for _, lbl, col, cnt in counts:
            canv.setFillColor(col)
            canv.rect(lx, legend_y + 1, 7, 7, fill=1, stroke=0)
            pct = f" ({round(cnt * 100 / total)}%)" if total > 0 and cnt > 0 else ""
            text = f"{lbl}: {cnt}{pct}"
            canv.setFillColor(self.palette["text_secondary"])
            canv.drawString(lx + 10, legend_y + 1, text)
            lx += max(82, len(text) * 4.9 + 18)

        canv.restoreState()


class ExecutivePageTemplate(PageTemplate):
    """Consistent themed page background, running header (page 2+), and numbered footer."""

    def __init__(
        self,
        palette: dict[str, Any],
        header_title: str,
        footer_left: str,
        tlp: str = "TLP:CLEAR",
        report_id: str = "",
        *args,
        **kwargs,
    ):
        self._palette = palette
        self._header_title = header_title
        self._footer_left = footer_left
        self._tlp = tlp
        self._report_id = report_id
        super().__init__(*args, **kwargs)

    def beforeDrawPage(self, canv, doc):
        p = self._palette
        canv.saveState()

        # Page background
        canv.setFillColor(p["page_bg"])
        canv.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)

        # Top accent stripe
        canv.setFillColor(p["accent"])
        canv.rect(0, PAGE_H - 5, PAGE_W, 5, fill=1, stroke=0)

        # Running header on pages 2+
        if doc.page > 1:
            canv.setFont("Helvetica-Bold", 7.5)
            canv.setFillColor(p["muted"])
            canv.drawString(MARGIN, PAGE_H - 24, f"SHADOWHORN  |  {self._header_title[:68]}")
            canv.drawRightString(PAGE_W - MARGIN, PAGE_H - 24, f"{self._tlp}  •  {self._report_id}")
            canv.setStrokeColor(p["border"])
            canv.setLineWidth(0.5)
            canv.line(MARGIN, PAGE_H - 29, PAGE_W - MARGIN, PAGE_H - 29)

        # Footer rule + text
        canv.setStrokeColor(p["border"])
        canv.setLineWidth(0.5)
        canv.line(MARGIN, 28, PAGE_W - MARGIN, 28)
        canv.setFont("Helvetica", 7.5)
        canv.setFillColor(p["muted"])
        canv.drawString(MARGIN, 16, self._footer_left)
        canv.drawRightString(PAGE_W - MARGIN, 16, f"Page {doc.page}")

        canv.restoreState()


def build_cover_banner(
    title: str,
    subtitle: str,
    report_type: str,
    report_id: str,
    tlp: str,
    risk_label: str,
    risk_score: str | None,
    palette: dict[str, Any],
    styles: dict[str, ParagraphStyle],
) -> Table:
    """Structured executive cover header card with TLP classification & risk score callout."""
    rc = severity_color(risk_label, palette)
    rc_hex = color_hex(rc)
    acc_hex = color_hex(palette["accent"])
    muted_hex = color_hex(palette["muted"])

    left_html = (
        f'<font color="{acc_hex}" size="9"><b>SHADOWHORN INTELLIGENCE  •  {esc_xml(report_type.upper())}</b></font><br/>'
        f'<font size="20"><b>{esc_xml(title)}</b></font><br/>'
        f'<font color="{muted_hex}" size="10">{esc_xml(subtitle)}</font>'
    )
    score_line = f"<br/><font size='16' color='{rc_hex}'><b>{esc_xml(risk_score)}</b></font>" if risk_score else ""
    right_html = (
        f'<font color="{muted_hex}" size="8">CLASSIFICATION</font><br/>'
        f'<font size="10"><b>{esc_xml(tlp)}</b></font><br/><br/>'
        f'<font color="{muted_hex}" size="8">RISK ASSESSMENT</font><br/>'
        f'<font color="{rc_hex}" size="12"><b>{esc_xml(risk_label.upper())}</b></font>'
        f"{score_line}<br/><br/>"
        f'<font color="{muted_hex}" size="7.5">ID: {esc_xml(report_id)}</font>'
    )

    left_p = Paragraph(left_html, ParagraphStyle("_cl", parent=styles["BodyLeft"], leading=23))
    right_p = Paragraph(right_html, ParagraphStyle("_cr", parent=styles["BadgeRight"], leading=13))

    t = Table([[left_p, right_p]], colWidths=[CONTENT_W * 0.68, CONTENT_W * 0.32])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), palette["surface"]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 16),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
        ("LEFTPADDING", (0, 0), (-1, -1), 14),
        ("RIGHTPADDING", (0, 0), (-1, -1), 14),
        ("BOX", (0, 0), (-1, -1), 0.75, palette["border"]),
        ("LINEBEFORE", (0, 0), (0, -1), 4, palette["accent"]),
        ("LINEBEFORE", (1, 0), (1, -1), 0.5, palette["border"]),
    ]))
    return t


def build_kv_table(
    rows: list[tuple[str, Any]],
    styles: dict[str, ParagraphStyle],
    palette: dict[str, Any],
    col1: float = 1.9 * inch,
    mono_keys: set[str] | None = None,
) -> Table | None:
    """Two-column key-value table with guaranteed wrapping on long values."""
    mono_keys = {k.lower() for k in (mono_keys or set())}
    col2 = CONTENT_W - col1
    data = []
    for k, v in rows:
        if v is None or str(v).strip() == "" or str(v).strip().lower() in ("none", "unknown", "—", "n/a"):
            continue
        use_mono = k.lower() in mono_keys or len(str(v)) >= 44
        val_p = mono_para(v, styles) if use_mono else safe_para(v, styles["BodyLeft"])
        data.append([safe_para(k, styles["Label"]), val_p])
    if not data:
        return None
    t = Table(data, colWidths=[col1, col2])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), palette["surface_alt"]),
        ("BACKGROUND", (1, 0), (1, -1), palette["surface"]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, palette["border"]),
    ]))
    return t


def build_data_table(
    headers: list[str],
    rows: list[list[Any]],
    col_widths: list[float],
    styles: dict[str, ParagraphStyle],
    palette: dict[str, Any],
    mono_cols: set[int] | None = None,
) -> Table:
    """Zebra-striped executive data table with repeating headers and zero-overflow cells."""
    mono_cols = mono_cols or set()
    hdr_row = [Paragraph(esc_xml(h), styles["TableHeader"]) for h in headers]
    body_rows = []
    for row in rows:
        formatted = []
        for idx, cell in enumerate(row):
            if isinstance(cell, Flowable):
                formatted.append(cell)
            elif idx in mono_cols:
                formatted.append(mono_para(cell, styles))
            else:
                formatted.append(safe_para(cell, styles["BodySmall"]))
        body_rows.append(formatted)

    t = Table([hdr_row, *body_rows], colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), palette["header_bg"]),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [palette["surface"], palette["surface_alt"]]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
        ("TOPPADDING", (0, 1), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.4, palette["border"]),
        ("LINEBELOW", (0, 0), (-1, 0), 1.4, palette["accent"]),
    ]))
    return t


def build_metric_strip(
    items: list[tuple[str, str]],
    styles: dict[str, ParagraphStyle],
    palette: dict[str, Any],
) -> Table:
    """Horizontal KPI card strip."""
    vals = [Paragraph(f"<b>{esc_xml(v)}</b>", styles["MetricVal"]) for v, _ in items]
    lbls = [Paragraph(esc_xml(l), styles["MetricLbl"]) for _, l in items]
    cw = CONTENT_W / max(len(items), 1)
    t = Table([vals, lbls], colWidths=[cw] * len(items))
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), palette["surface"]),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, 0), 11),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
        ("TOPPADDING", (0, 1), (-1, 1), 0),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 9),
        ("BOX", (0, 0), (-1, -1), 0.5, palette["border"]),
        ("LINEAFTER", (0, 0), (-2, -1), 0.5, palette["border"]),
        ("LINEABOVE", (0, 0), (-1, 0), 2, palette["accent"]),
    ]))
    return t


def section_block(
    title: str,
    palette: dict[str, Any],
    styles: dict[str, ParagraphStyle],
    lead_flowables: list[Flowable] | None = None,
    accent: colors.Color | None = None,
) -> KeepTogether:
    """Keep section heading, accent bar, and leading content together across page breaks."""
    items: list[Flowable] = [
        Paragraph(esc_xml(title), styles["Section"]),
        AccentBar(CONTENT_W, 1.5, accent or palette["accent"]),
        Spacer(1, 6),
    ]
    if lead_flowables:
        items.extend(lead_flowables)
    return KeepTogether(items)
