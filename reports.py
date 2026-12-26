"""
Mini SOC - Security Operations Center
Reports Module: CSV and PDF export with strict Real vs Demo data labeling,
date-range filtering, event counts, alert severity breakdown, and detection reasons.
"""

import csv
import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)

import database


def _origin_label(data_origin):
    val = (data_origin or "ALL").strip().upper()
    if val == "REAL":
        return "REAL WINDOWS SECURITY LOG DATA"
    if val == "LIVE":
        return "REAL MODE (WINDOWS LOGS + APP AUTH — NO DEMO DATA)"
    if val == "APP":
        return "MINI SOC APP AUTH DATA (REAL WEB CONSOLE LOGS)"
    if val == "DEMO":
        return "DEMO DATA (SYNTHETIC RFC 5737 TEST RECORDS)"
    return "ALL DATA (REAL, APP & DEMO — INDIVIDUALLY LABELED)"


def generate_events_csv(
    risk_level=None,
    event_type=None,
    status=None,
    search=None,
    username=None,
    event_id=None,
    start_date=None,
    end_date=None,
    data_origin=None,
):
    """Generates a CSV export of filtered security events with clear data-origin labeling."""
    events, _ = database.get_events(
        risk_level=risk_level,
        event_type=event_type,
        status=status,
        search=search,
        username=username,
        event_id=event_id,
        start_date=start_date,
        end_date=end_date,
        data_origin=data_origin,
        limit=5000,
    )

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Event ID",
        "Timestamp",
        "Collection Timestamp",
        "Data Origin",
        "Source",
        "Windows Event ID",
        "Windows Record ID",
        "Username",
        "Domain",
        "Logon Type",
        "Source IP",
        "Workstation",
        "Event Type",
        "Severity",
        "Status",
        "Endpoint",
        "Details",
        "Demo Data Flag",
    ])

    for ev in events:
        writer.writerow([
            ev["id"],
            ev.get("timestamp", ""),
            ev.get("collection_timestamp", ""),
            ev.get("data_origin", "APP"),
            ev.get("source", ""),
            ev.get("event_id") or "Not Available",
            ev.get("event_record_id") if ev.get("event_record_id") is not None else "Not Available",
            ev.get("username") if ev.get("username") not in ("", "—", "-", "Unknown", "N/A", None) else "Not Available",
            ev.get("domain") if ev.get("domain") not in ("", "—", "-", "Unknown", "N/A", None) else "Not Available",
            ev.get("logon_type") if ev.get("logon_type") not in ("", "—", "-", "Unknown", "N/A", None) else "Not Available",
            ev.get("source_ip") if ev.get("source_ip") not in ("", "—", "-", "Local / N/A", "N/A", None) else "Not Available",
            ev.get("workstation") if ev.get("workstation") not in ("", "—", "-", "Unknown", "N/A", None) else "Not Available",
            ev.get("event_type", ""),
            ev.get("risk_level", ""),
            ev.get("status", ""),
            ev.get("endpoint", ""),
            ev.get("details", ""),
            "YES" if ev.get("data_origin") == "DEMO" or ev.get("is_demo") else "NO",
        ])

    output.seek(0)
    return output.getvalue()


def generate_alerts_csv(status=None, risk_level=None, search=None, data_origin=None, rule_id=None):
    """Generates a CSV export of rule-based alerts including evidence and origin labeling."""
    alerts = database.get_alerts(
        status=status,
        risk_level=risk_level,
        search=search,
        data_origin=data_origin,
        rule_id=rule_id,
    )

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Alert ID",
        "Timestamp",
        "Data Origin",
        "Rule ID",
        "Alert Name",
        "Severity",
        "Source IP",
        "Username",
        "Detection Reason",
        "Evidence",
        "Recommended Defensive Action",
        "Status",
        "Event Count",
        "Investigation Notes",
        "Resolved At",
        "Resolved By",
    ])

    for a in alerts:
        writer.writerow([
            a["id"],
            a.get("timestamp", ""),
            a.get("data_origin", "DEMO"),
            a.get("rule_id") or "",
            a.get("alert_name", ""),
            a.get("risk_level", ""),
            a.get("source_ip", ""),
            a.get("username") or "",
            a.get("reason", ""),
            a.get("evidence") or "",
            a.get("recommended_action", ""),
            a.get("status", ""),
            a.get("event_count", 1),
            a.get("investigation_notes") or "",
            a.get("resolved_at") or "",
            a.get("resolved_by") or "",
        ])

    output.seek(0)
    return output.getvalue()


def generate_executive_pdf(data_origin=None, start_date=None, end_date=None, risk_level=None):
    """
    Generates a formal PDF SOC report including:
    - Clear Real vs Demo classification banner
    - Generation timestamp and date range
    - Verified event counts and severity breakdown (LOW/MEDIUM/HIGH/CRITICAL)
    - Alerts table with rule IDs, severities, and detection reasons
    - Windows Security Log collection status
    - Sample of matching events
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=34,
        leftMargin=34,
        topMargin=32,
        bottomMargin=32,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0f172a"),
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#475569"),
    )
    section_heading = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=10,
        spaceAfter=5,
    )
    table_header = ParagraphStyle(
        "TableHeader",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.white,
    )
    table_cell = ParagraphStyle(
        "TableCell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1e293b"),
    )
    table_cell_bold = ParagraphStyle(
        "TableCellBold",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1e293b"),
    )

    origin_clean = (data_origin or "ALL").strip().upper()
    origin_text = _origin_label(origin_clean)
    gen_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    range_label = (
        f"{start_date or 'Beginning'} to {end_date or 'Present'}"
        if (start_date or end_date)
        else "All Recorded Dates"
    )

    # Fetch exact filtered records
    events, total_matching_events = database.get_events(
        risk_level=risk_level or None,
        start_date=start_date or None,
        end_date=end_date or None,
        data_origin=origin_clean if origin_clean != "ALL" else None,
        limit=5000,
    )
    alerts = database.get_alerts(
        risk_level=risk_level or None,
        data_origin=origin_clean if origin_clean != "ALL" else None,
    )
    # Apply optional date range to alerts too
    if start_date:
        alerts = [a for a in alerts if (a.get("timestamp") or "")[:10] >= start_date[:10]]
    if end_date:
        alerts = [a for a in alerts if (a.get("timestamp") or "")[:10] <= end_date[:10]]

    # Exact counts derived from filtered event list
    failed_count = sum(1 for e in events if e.get("event_type") == "FAILED_LOGIN" or e.get("event_id") == 4625)
    success_count = sum(1 for e in events if e.get("event_type") == "SUCCESSFUL_LOGIN" or e.get("event_id") == 4624)
    logoff_count = sum(1 for e in events if e.get("event_type") == "LOGOFF" or e.get("event_id") == 4634)
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    origin_counts = {"REAL": 0, "APP": 0, "DEMO": 0}
    for e in events:
        lvl = (e.get("risk_level") or "LOW").upper()
        sev_counts[lvl] = sev_counts.get(lvl, 0) + 1
        org = (e.get("data_origin") or "APP").upper()
        origin_counts[org] = origin_counts.get(org, 0) + 1

    active_alerts_count = sum(1 for a in alerts if (a.get("status") or "").upper() in ("OPEN", "INVESTIGATING"))
    resolved_alerts_count = sum(1 for a in alerts if (a.get("status") or "").upper() == "RESOLVED")

    coll_status = database.get_latest_collection_status()

    # Color-code banner according to data classification
    if origin_clean == "DEMO":
        banner_bg = colors.HexColor("#fef3c7")
        banner_border = colors.HexColor("#d97706")
        banner_fg = "#92400e"
    elif origin_clean in ("REAL", "LIVE", "APP"):
        banner_bg = colors.HexColor("#dcfce7")
        banner_border = colors.HexColor("#16a34a")
        banner_fg = "#166534"
    else:
        banner_bg = colors.HexColor("#e0f2fe")
        banner_border = colors.HexColor("#0284c7")
        banner_fg = "#075985"

    story = []

    story.append(Paragraph("MINI SOC &bull; WINDOWS SECURITY OPERATIONS CENTER", title_style))
    story.append(Paragraph(
        f"Security Event &amp; Rule-Based Alert Report &nbsp;|&nbsp; Scope: <b>{escape(origin_text)}</b>",
        ParagraphStyle("Sub1", fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#1e40af")),
    ))
    story.append(Paragraph(
        f"Report Generated: <b>{escape(gen_time)}</b> &nbsp;|&nbsp; "
        f"Date Range: <b>{escape(range_label)}</b> &nbsp;|&nbsp; "
        f"Severity Filter: <b>{escape(risk_level.upper() if risk_level else 'ALL')}</b>",
        subtitle_style,
    ))
    story.append(Spacer(1, 8))

    # Classification Banner
    banner_tbl = Table(
        [[Paragraph(f"<font color='{banner_fg}'><b>DATA CLASSIFICATION: {escape(origin_text)}</b></font>", table_cell)]],
        colWidths=[544],
    )
    banner_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), banner_bg),
        ("BOX", (0, 0), (-1, -1), 1, banner_border),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(banner_tbl)
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=1.2, color=colors.HexColor("#2563eb"), spaceAfter=10))

    # KPI Summary Table
    kpi_data = [
        [
            Paragraph("<b>MATCHING EVENTS</b>", table_cell),
            Paragraph("<b>FAILED (4625)</b>", table_cell),
            Paragraph("<b>SUCCESS (4624)</b>", table_cell),
            Paragraph("<b>LOGOFF (4634)</b>", table_cell),
            Paragraph("<b>ACTIVE ALERTS</b>", table_cell),
            Paragraph("<b>RESOLVED</b>", table_cell),
        ],
        [
            Paragraph(f"<font size=13><b>{total_matching_events}</b></font>", table_cell_bold),
            Paragraph(f"<font size=13 color='#d97706'><b>{failed_count}</b></font>", table_cell_bold),
            Paragraph(f"<font size=13 color='#16a34a'><b>{success_count}</b></font>", table_cell_bold),
            Paragraph(f"<font size=13 color='#0284c7'><b>{logoff_count}</b></font>", table_cell_bold),
            Paragraph(f"<font size=13 color='#dc2626'><b>{active_alerts_count}</b></font>", table_cell_bold),
            Paragraph(f"<font size=13 color='#16a34a'><b>{resolved_alerts_count}</b></font>", table_cell_bold),
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[90, 90, 92, 92, 90, 90])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(kpi_table)
    story.append(Spacer(1, 8))

    # Origin & Collector Status Line
    story.append(Paragraph(
        f"Data Origin Counts in Report &mdash; Real Windows Logs: <b>{origin_counts['REAL']}</b> | "
        f"App Auth Logs: <b>{origin_counts['APP']}</b> | Demo Data: <b>{origin_counts['DEMO']}</b>. &nbsp;"
        f"Latest Windows Collector Status: <b>{escape(coll_status['status'])}</b> "
        f"(Last Success: <b>{escape(coll_status['last_success_at'] or 'Never')}</b>).",
        subtitle_style,
    ))
    story.append(Spacer(1, 10))

    # Section 1: Severity Breakdown
    story.append(Paragraph("1. Event Severity Breakdown", section_heading))
    sev_rows = [
        [
            Paragraph("Severity", table_header),
            Paragraph("Event Count", table_header),
            Paragraph("Interpretation", table_header),
        ],
        [Paragraph("<font color='#7f1d1d'><b>CRITICAL</b></font>", table_cell_bold), Paragraph(str(sev_counts["CRITICAL"]), table_cell), Paragraph("High-priority sequence warranting immediate verification.", table_cell)],
        [Paragraph("<font color='#dc2626'><b>HIGH</b></font>", table_cell_bold), Paragraph(str(sev_counts["HIGH"]), table_cell), Paragraph("Repeated failures or restricted-resource access requiring analyst review.", table_cell)],
        [Paragraph("<font color='#d97706'><b>MEDIUM</b></font>", table_cell_bold), Paragraph(str(sev_counts["MEDIUM"]), table_cell), Paragraph("Single failed logon, unusual login attribute, or unauthorized probe.", table_cell)],
        [Paragraph("<font color='#16a34a'><b>LOW</b></font>", table_cell_bold), Paragraph(str(sev_counts["LOW"]), table_cell), Paragraph("Routine successful logon, logoff, or baseline informational event.", table_cell)],
    ]
    sev_table = Table(sev_rows, colWidths=[90, 80, 374])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 12))

    # Section 2: Alerts with Detection Reasons
    story.append(Paragraph("2. Rule-Based Alerts Summary (Potential Suspicious Activity)", section_heading))
    if alerts:
        a_rows = [[
            Paragraph("Rule / Origin", table_header),
            Paragraph("Severity", table_header),
            Paragraph("Source IP / User", table_header),
            Paragraph("Status", table_header),
            Paragraph("Detection Reason &amp; Evidence Note", table_header),
        ]]
        for a in alerts[:20]:
            sev_hex = {
                "CRITICAL": "#7f1d1d",
                "HIGH": "#dc2626",
                "MEDIUM": "#d97706",
                "LOW": "#16a34a",
            }.get((a.get("risk_level") or "LOW").upper(), "#475569")
            stat_hex = "#16a34a" if (a.get("status") or "").upper() == "RESOLVED" else "#dc2626"
            a_rows.append([
                Paragraph(f"<b>{escape(a.get('rule_id') or 'N/A')}</b><br/>{escape(a.get('data_origin') or '')}", table_cell),
                Paragraph(f"<font color='{sev_hex}'><b>{escape(a.get('risk_level') or '')}</b></font>", table_cell),
                Paragraph(f"{escape(a.get('source_ip') or 'N/A')}<br/>{escape(a.get('username') or '')}", table_cell),
                Paragraph(f"<font color='{stat_hex}'><b>{escape(a.get('status') or '')}</b></font>", table_cell),
                Paragraph(escape((a.get("reason") or "")[:240]), table_cell),
            ])
        a_table = Table(a_rows, colWidths=[66, 52, 86, 56, 284])
        a_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(a_table)
    else:
        story.append(Paragraph("No rule-based alerts match the selected report filter and date range.", table_cell))

    story.append(Spacer(1, 12))

    # Section 3: Matching Events Sample
    story.append(Paragraph(f"3. Security Event Log Sample (Showing up to 25 of {total_matching_events})", section_heading))
    if events:
        e_rows = [[
            Paragraph("Timestamp", table_header),
            Paragraph("Origin", table_header),
            Paragraph("Evt ID", table_header),
            Paragraph("Username", table_header),
            Paragraph("Source IP", table_header),
            Paragraph("Risk", table_header),
            Paragraph("Type / Status", table_header),
        ]]
        for ev in events[:25]:
            sev_hex = {
                "CRITICAL": "#7f1d1d",
                "HIGH": "#dc2626",
                "MEDIUM": "#d97706",
                "LOW": "#16a34a",
            }.get((ev.get("risk_level") or "LOW").upper(), "#475569")
            e_rows.append([
                Paragraph(escape(ev.get("timestamp") or "Not Available"), table_cell),
                Paragraph(escape(ev.get("data_origin") or "APP"), table_cell),
                Paragraph(str(ev.get("event_id") or "Not Available"), table_cell),
                Paragraph(escape((ev.get("username") if ev.get("username") not in ("", "—", "-", "Unknown", "N/A", None) else "Not Available")[:18]), table_cell),
                Paragraph(escape(ev.get("source_ip") if ev.get("source_ip") not in ("", "—", "-", "Local / N/A", "N/A", None) else "Not Available"), table_cell),
                Paragraph(f"<font color='{sev_hex}'><b>{escape(ev.get('risk_level') or '')}</b></font>", table_cell),
                Paragraph(f"{escape(ev.get('event_type') or '')}<br/>{escape(ev.get('status') or '')}", table_cell),
            ])
        e_table = Table(e_rows, colWidths=[88, 42, 38, 86, 86, 48, 156])
        e_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(e_table)
    else:
        story.append(Paragraph(
            "No security events matched the selected data origin and date range. "
            "No synthetic or placeholder records were injected into this report.",
            table_cell,
        ))

    story.append(Spacer(1, 14))
    story.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor("#cbd5e1"), spaceAfter=6))
    story.append(Paragraph(
        "MINI SOC &bull; WINDOWS SECURITY OPERATIONS CENTER &bull; "
        "Note: Rule-based alerts indicate potential suspicious activity requiring analyst verification, not confirmed attacks.",
        ParagraphStyle("Footer", fontName="Helvetica", fontSize=6.8, textColor=colors.HexColor("#64748b"), alignment=1),
    ))

    doc.build(story)
    buffer.seek(0)
    return buffer.getvalue()
