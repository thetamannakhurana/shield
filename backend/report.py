"""
SHIELD — PDF Incident Report Generator
Generates a formatted PDF summary report using ReportLab.
"""

import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                  TableStyle, HRFlowable)
from reportlab.lib.enums import TA_CENTER, TA_LEFT

NAVY   = colors.HexColor("#0D1B2A")
CYAN   = colors.HexColor("#00B4D8")
WHITE  = colors.white
LGREY  = colors.HexColor("#F0F4F8")
RED    = colors.HexColor("#EF4444")
ORANGE = colors.HexColor("#F97316")
YELLOW = colors.HexColor("#EAB308")


def _severity_color(sev: str):
    return {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": YELLOW}.get(sev, colors.grey)


def generate_report(alerts: list, stats: dict, output_path: str) -> str:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("title", fontSize=22, textColor=WHITE,
                                  backColor=NAVY, alignment=TA_CENTER,
                                  spaceAfter=6, spaceBefore=6, leading=28,
                                  fontName="Helvetica-Bold")
    sub_style   = ParagraphStyle("sub", fontSize=11, textColor=CYAN,
                                  alignment=TA_CENTER, spaceAfter=4,
                                  fontName="Helvetica")
    h2_style    = ParagraphStyle("h2", fontSize=13, textColor=NAVY,
                                  spaceBefore=14, spaceAfter=6,
                                  fontName="Helvetica-Bold")
    body_style  = ParagraphStyle("body", fontSize=9, textColor=colors.black,
                                  leading=13, fontName="Helvetica")

    story = []

    # ── Header ────────────────────────────────────────────────────────────────
    story.append(Paragraph("SHIELD", title_style))
    story.append(Paragraph("Supervised HTTP Inspection and Exploit-Layer Detection", sub_style))
    story.append(Paragraph(
        f"Incident Report — Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
        ParagraphStyle("date", fontSize=9, alignment=TA_CENTER,
                        textColor=colors.grey, spaceAfter=12)))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN))
    story.append(Spacer(1, 12))

    # ── Summary stats ─────────────────────────────────────────────────────────
    story.append(Paragraph("Executive Summary", h2_style))
    stat_data = [
        ["Metric", "Value"],
        ["Total Alerts",          str(stats.get("total", 0))],
        ["Critical Severity",     str(stats.get("critical", 0))],
        ["High Severity",         str(stats.get("high", 0))],
        ["Pending Review",        str(stats.get("pending", 0))],
        ["Avg ML Confidence",     f"{stats.get('avg_confidence', 0):.1f}%"],
    ]
    stat_table = Table(stat_data, colWidths=[9*cm, 7*cm])
    stat_table.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [LGREY, WHITE]),
        ("GRID",         (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("ALIGN",        (1, 0), (1, -1), "CENTER"),
    ]))
    story.append(stat_table)
    story.append(Spacer(1, 12))

    # ── Attack breakdown ──────────────────────────────────────────────────────
    if stats.get("by_type"):
        story.append(Paragraph("Attack Type Breakdown", h2_style))
        type_data = [["Attack Type", "Count"]]
        for item in stats["by_type"]:
            type_data.append([item["type"].upper().replace("_", " "), str(item["count"])])
        type_table = Table(type_data, colWidths=[12*cm, 4*cm])
        type_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [LGREY, WHITE]),
            ("GRID",         (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ]))
        story.append(type_table)
        story.append(Spacer(1, 12))

    # ── Recent alerts ─────────────────────────────────────────────────────────
    story.append(Paragraph("Recent Alerts (Last 20)", h2_style))
    alert_data = [["Time", "IP", "Attack Type", "Severity", "Confidence", "Status"]]
    for a in alerts[:20]:
        ts = a.get("timestamp", "")[:16].replace("T", " ")
        alert_data.append([
            ts,
            a.get("src_ip", "—"),
            a.get("attack_type", "—").upper().replace("_", " "),
            a.get("severity", "—"),
            f"{a.get('confidence', 0):.1f}%",
            a.get("status", "—"),
        ])

    col_w = [3.5*cm, 3*cm, 4*cm, 2.5*cm, 2.5*cm, 2.5*cm]
    alert_table = Table(alert_data, colWidths=col_w, repeatRows=1)
    ts = TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 7.5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [LGREY, WHITE]),
        ("GRID",         (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ("WORDWRAP",     (0, 0), (-1, -1), True),
    ])
    # Color severity cells
    for i, a in enumerate(alerts[:20], start=1):
        sev = a.get("severity", "")
        ts.add("TEXTCOLOR", (3, i), (3, i), _severity_color(sev))
        ts.add("FONTNAME",  (3, i), (3, i), "Helvetica-Bold")
    alert_table.setStyle(ts)
    story.append(alert_table)
    story.append(Spacer(1, 16))

    # ── Footer ────────────────────────────────────────────────────────────────
    story.append(HRFlowable(width="100%", thickness=1, color=CYAN))
    story.append(Paragraph(
        "SHIELD — Confidential Security Report | Defence Electronics Applications Laboratory (DEAL), DRDO",
        ParagraphStyle("footer", fontSize=7, textColor=colors.grey,
                        alignment=TA_CENTER, spaceBefore=6)))

    doc.build(story)
    return output_path
