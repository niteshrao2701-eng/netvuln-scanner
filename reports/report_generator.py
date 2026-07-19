"""
PDF Report Generator
Builds a professional vulnerability scan report as a downloadable PDF.
"""

import io
from datetime import datetime
from xml.sax.saxutils import escape as xml_escape
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)


def _safe(text) -> str:
    """
    Escape text for safe use inside a reportlab Paragraph (which parses a
    small XML/HTML-like markup). Without this, banners or CVE summaries
    containing '<', '>', or '&' (common in real-world scan data) will break
    PDF generation.
    """
    if text is None:
        return ""
    return xml_escape(str(text))

SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#7f1d1d"),
    "HIGH": colors.HexColor("#dc2626"),
    "MEDIUM": colors.HexColor("#d97706"),
    "LOW": colors.HexColor("#2563eb"),
    "N/A": colors.HexColor("#6b7280"),
}


def _styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="TitleCenter", parent=styles["Title"], alignment=1))
    styles.add(ParagraphStyle(name="SmallGrey", parent=styles["Normal"],
                               textColor=colors.grey, fontSize=9))
    styles.add(ParagraphStyle(name="PortHeader", parent=styles["Heading2"],
                               textColor=colors.HexColor("#111827")))
    return styles


def generate_report(scan_data: dict) -> bytes:
    """
    Build a PDF report from scan_data (output of scan_target + enrich_scan_results)
    and return the raw PDF bytes.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=letter,
        topMargin=0.7 * inch, bottomMargin=0.7 * inch,
        leftMargin=0.7 * inch, rightMargin=0.7 * inch
    )
    styles = _styles()
    story = []

    # --- Title Page Header ---
    story.append(Paragraph("Network Vulnerability Scan Report", styles["TitleCenter"]))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
        styles["SmallGrey"]
    ))
    story.append(Spacer(1, 20))

    # --- Summary Table ---
    open_ports = scan_data.get("open_ports", [])
    summary_data = [
        ["Target", _safe(scan_data.get("target", "-"))],
        ["Resolved IP", _safe(scan_data.get("resolved_ip", "-"))],
        ["Ports Scanned", str(scan_data.get("scanned_ports", "-"))],
        ["Open Ports Found", str(len(open_ports))],
        ["Scan Duration", f"{scan_data.get('duration_seconds', '-')} sec"],
    ]
    summary_table = Table(summary_data, colWidths=[2 * inch, 4 * inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f4f6")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#111827")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 24))

    if not open_ports:
        story.append(Paragraph("No open ports were detected on the scanned range.", styles["Normal"]))
    else:
        story.append(Paragraph("Findings by Open Port", styles["Heading1"]))
        story.append(Spacer(1, 10))

        for entry in open_ports:
            port = entry.get("port")
            service = _safe(entry.get("service", "unknown"))
            banner = _safe(entry.get("banner", "") or "No banner retrieved")
            vuln = entry.get("vulnerabilities", {})
            offline_hint = vuln.get("offline_hint")
            cves = vuln.get("cves", [])

            story.append(Paragraph(f"Port {port}/tcp &mdash; {service}", styles["PortHeader"]))
            story.append(Paragraph(f"<b>Banner:</b> {banner}", styles["Normal"]))
            story.append(Spacer(1, 4))

            if offline_hint:
                story.append(Paragraph(
                    f"<b>Risk Note:</b> {_safe(offline_hint)}", styles["Normal"]
                ))
                story.append(Spacer(1, 4))

            if cves:
                cve_rows = [["CVE ID", "Severity", "Summary"]]
                for c in cves:
                    cve_rows.append([
                        _safe(c.get("id", "-")),
                        _safe(c.get("severity", "N/A")),
                        Paragraph(_safe(c.get("summary", "") or "-"), styles["Normal"])
                    ])
                cve_table = Table(cve_rows, colWidths=[1.3 * inch, 1 * inch, 3.5 * inch])
                cve_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]))
                story.append(cve_table)
            else:
<<<<<<< HEAD
                note_text = vuln.get("note") or "No specific CVEs matched via live NVD lookup for this banner."
                story.append(Paragraph(_safe(note_text), styles["SmallGrey"]))
=======
                story.append(Paragraph(
                    "No specific CVEs matched via live NVD lookup for this banner.",
                    styles["SmallGrey"]
                ))
>>>>>>> 469d7f64ffa615002824d1dffcff49d997ce5e95

            story.append(Spacer(1, 16))

    story.append(Spacer(1, 20))
    story.append(Paragraph(
        "Disclaimer: This report is generated automatically and is intended only for "
        "authorized security testing of systems you own or have explicit written "
        "permission to test. Results are best-effort and may include false positives "
        "or negatives; always verify manually before taking action.",
        styles["SmallGrey"]
    ))

    doc.build(story)
    buffer.seek(0)
    return buffer.read()
