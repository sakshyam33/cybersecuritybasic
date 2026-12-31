"""PDF report generation using ReportLab.

The report is generated in memory from the stored scan and findings. It never
contains cookie values or raw response bodies.
"""

from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

STATUS_BACKGROUNDS = {
    "Passed": colors.HexColor("#dcfce7"),
    "Failed": colors.HexColor("#fee2e2"),
    "Warning": colors.HexColor("#fef3c7"),
    "Not Assessed": colors.HexColor("#e5e7eb"),
}

DISCLAIMER = (
    "A high score does not guarantee security. Only scan websites you own or are "
    "authorized to test."
)


def _safe(value: object, limit: int | None = None) -> str:
    text = "" if value is None else str(value)
    if limit is not None and len(text) > limit:
        text = text[: limit - 3] + "..."
    text = escape(text)
    # Built-in ReportLab fonts are Latin-1. Replace unsupported characters so
    # one unusual URL cannot break the whole report.
    text = text.encode("latin-1", "replace").decode("latin-1")
    return text.replace("\n", "<br/>")


def _display_grade(scan: dict) -> str:
    if (scan.get("scan_status") or "").lower() != "complete":
        return "Incomplete"
    return scan.get("security_grade") or "N/A"


def _coverage(findings: list[dict]) -> float:
    if not findings:
        return 0.0
    assessed = sum(
        1
        for item in findings
        if item.get("status") in {"Passed", "Failed", "Warning"}
    )
    return round(assessed / len(findings) * 100, 1)


def _counts(findings: list[dict]) -> dict:
    counts = {"Passed": 0, "Failed": 0, "Warning": 0, "Not Assessed": 0}
    for finding in findings:
        status = finding.get("status", "Not Assessed")
        counts[status if status in counts else "Not Assessed"] += 1
    return counts


def generate_pdf(scan: dict, findings: list[dict]) -> bytes:
    """Build and return a PDF report as bytes."""
    buffer = BytesIO()
    page_size = landscape(A4)
    document = SimpleDocTemplate(
        buffer,
        pagesize=page_size,
        rightMargin=12 * mm,
        leftMargin=12 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title="WebGuard Security Report",
        author="WebGuard",
        subject="Passive website security assessment",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "WebGuardTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=22,
        leading=26,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=2,
    )
    subtitle_style = ParagraphStyle(
        "WebGuardSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    section_style = ParagraphStyle(
        "WebGuardSection",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=10,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "WebGuardBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#1f2937"),
    )
    note_style = ParagraphStyle(
        "WebGuardNote",
        parent=body_style,
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#475569"),
    )
    cell_style = ParagraphStyle(
        "WebGuardCell",
        parent=body_style,
        fontSize=7.2,
        leading=9,
    )
    cell_bold = ParagraphStyle(
        "WebGuardCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )
    header_cell = ParagraphStyle(
        "WebGuardHeaderCell",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    counts = _counts(findings)
    coverage = _coverage(findings)
    grade = _display_grade(scan)
    score = scan.get("security_score")
    score_text = "N/A" if score is None else f"{float(score):.1f} / 100"

    story: list = []
    story.append(Paragraph("WebGuard", title_style))
    story.append(
        Paragraph(
            "Basic Website Security Checker &mdash; Passive Security Assessment Report",
            subtitle_style,
        )
    )

    summary_data = [
        [
            Paragraph("Target website", cell_bold),
            Paragraph(_safe(scan.get("target_url"), 1500), cell_style),
            Paragraph("Scan date", cell_bold),
            Paragraph(_safe(scan.get("scan_date")), cell_style),
        ],
        [
            Paragraph("Overall score", cell_bold),
            Paragraph(score_text, cell_style),
            Paragraph("Security grade", cell_bold),
            Paragraph(_safe(grade), cell_style),
        ],
        [
            Paragraph("Assessment coverage", cell_bold),
            Paragraph(f"{coverage:.1f}%", cell_style),
            Paragraph("Scan status", cell_bold),
            Paragraph(_safe(scan.get("scan_status")), cell_style),
        ],
        [
            Paragraph("Total checks", cell_bold),
            Paragraph(str(len(findings)), cell_style),
            Paragraph("Passed / Failed", cell_bold),
            Paragraph(f"{counts['Passed']} / {counts['Failed']}", cell_style),
        ],
        [
            Paragraph("Warnings", cell_bold),
            Paragraph(str(counts["Warning"]), cell_style),
            Paragraph("Not assessed", cell_bold),
            Paragraph(str(counts["Not Assessed"]), cell_style),
        ],
        [
            Paragraph("Scan reference", cell_bold),
            Paragraph(f"#{_safe(scan.get('id', 'N/A'))}", cell_style),
            Paragraph("Report type", cell_bold),
            Paragraph("Passive security assessment", cell_style),
        ],
    ]
    summary_table = Table(
        summary_data,
        colWidths=[38 * mm, 72 * mm, 34 * mm, 100 * mm],
        hAlign="LEFT",
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(summary_table)

    if (scan.get("scan_status") or "").lower() != "complete":
        story.append(Spacer(1, 5 * mm))
        story.append(
            Paragraph(
                "<b>Incomplete assessment:</b> too many checks could not be performed, "
                "so the numeric score is provisional and no reliable letter grade is shown.",
                note_style,
            )
        )

    story.append(Paragraph("Assessment summary", section_style))
    story.append(
        Paragraph(
            "WebGuard performed six passive checks: HTTPS availability, HTTP-to-HTTPS "
            "redirection, TLS certificate validity, HTTP security headers, cookie "
            "attributes, and technology information disclosure. Results are based on "
            "the responses actually received at scan time.",
            body_style,
        )
    )
    story.append(Spacer(1, 2 * mm))
    story.append(
        Paragraph(
            f"Passed: {counts['Passed']} &nbsp;&nbsp; Failed: {counts['Failed']} "
            f"&nbsp;&nbsp; Warning: {counts['Warning']} &nbsp;&nbsp; "
            f"Not Assessed: {counts['Not Assessed']} &nbsp;&nbsp; "
            f"Coverage: {coverage:.1f}%",
            body_style,
        )
    )

    story.append(Paragraph("Detailed findings", section_style))
    if findings:
        table_data = [
            [
                Paragraph("Module", header_cell),
                Paragraph("Check", header_cell),
                Paragraph("Status", header_cell),
                Paragraph("Severity", header_cell),
                Paragraph("Description", header_cell),
                Paragraph("Recommendation", header_cell),
            ]
        ]
        for finding in findings:
            table_data.append(
                [
                    Paragraph(_safe(finding.get("module_name")), cell_style),
                    Paragraph(_safe(finding.get("check_name")), cell_style),
                    Paragraph(_safe(finding.get("status")), cell_style),
                    Paragraph(_safe(finding.get("severity")), cell_style),
                    Paragraph(_safe(finding.get("description"), 900), cell_style),
                    Paragraph(_safe(finding.get("recommendation"), 900), cell_style),
                ]
            )
        findings_table = Table(
            table_data,
            colWidths=[30 * mm, 33 * mm, 17 * mm, 15 * mm, 88 * mm, 74 * mm],
            repeatRows=1,
            hAlign="LEFT",
        )
        table_style_commands = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]
        for row_index, finding in enumerate(findings, start=1):
            status = finding.get("status", "Not Assessed")
            background = STATUS_BACKGROUNDS.get(status, STATUS_BACKGROUNDS["Not Assessed"])
            table_style_commands.append(("BACKGROUND", (2, row_index), (3, row_index), background))
        findings_table.setStyle(TableStyle(table_style_commands))
        story.append(findings_table)
    else:
        story.append(Paragraph("No findings were stored for this scan.", body_style))

    story.append(Spacer(1, 7 * mm))
    disclaimer_table = Table(
        [[Paragraph(f"<b>Important:</b> {_safe(DISCLAIMER)}", note_style)]],
        colWidths=[255 * mm],
        hAlign="LEFT",
    )
    disclaimer_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fef3c7")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#d97706")),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(disclaimer_table)
    story.append(Spacer(1, 2 * mm))
    story.append(
        Paragraph(
            "This report contains passive assessment results only. It is not a "
            "professional security audit and does not test for exploitable vulnerabilities.",
            note_style,
        )
    )

    def _footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(12 * mm, 7 * mm, "WebGuard - Basic Website Security Checker")
        canvas.drawRightString(page_size[0] - 12 * mm, 7 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()
