"""Branded executive PDF report generator using ReportLab."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    Image as RLImage,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from scoring import build_remediation_plan, score_network
from translator import CRITICAL, HIGH, LOW, MEDIUM, SECURE
from version import APP_NAME, APP_VERSION, get_asset

NAVY = colors.HexColor("#0F172A")
SLATE = colors.HexColor("#1E293B")
ACCENT_BLUE = colors.HexColor("#3B82F6")
BORDER_GRAY = colors.HexColor("#CBD5E1")
ROW_ALT = colors.HexColor("#F8FAFC")
TEXT_DARK = colors.HexColor("#0F172A")
TEXT_MUTED = colors.HexColor("#475569")

SEV_HEX = {
    CRITICAL: "#DC2626",
    HIGH: "#EA580C",
    MEDIUM: "#D97706",
    LOW: "#2563EB",
    SECURE: "#059669",
}


class _NumberedCanvas(canvas.Canvas):
    """Canvas adding consistent header rule and 'Page X of Y' footer."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(num_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, page_count: int) -> None:
        width, _ = landscape(letter)
        self.saveState()
        self.setStrokeColor(BORDER_GRAY)
        self.setLineWidth(0.6)
        self.line(36, 30, width - 36, 30)
        self.setFont("Helvetica", 8)
        self.setFillColor(TEXT_MUTED)
        self.drawString(36, 18, f"{APP_NAME} v{APP_VERSION}  |  Non-Destructive Security Baseline Assessment")
        self.drawRightString(width - 36, 18, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


def _esc(value: Any) -> str:
    return escape(str(value or "")).replace("\n", "<br/>")


def build_pdf_report(
    audit_data: dict[str, Any],
    filename: str = "NetBaseline_Executive_Report.pdf",
    metadata: dict[str, Any] | None = None,
    diff_data: dict[str, Any] | None = None,
    include_layman: bool = True,
) -> str:
    """Render a branded, wrapped, multi-section executive PDF report."""
    meta = metadata or {}
    client_name = meta.get("client_name") or "Client Network Assessment"
    site_name = meta.get("site_name") or "Primary Local Subnet"
    auditor = meta.get("auditor") or "NetBaseline Auditor"
    notes = meta.get("notes") or ""

    devices = audit_data.get("devices", [])
    gateway = audit_data.get("gateway", {})
    if not gateway and "gateway_compromised" in audit_data:
        gateway = {
            "ip": audit_data.get("gateway_ip", "Gateway"),
            "compromised": audit_data.get("gateway_compromised", False),
            "details": audit_data.get("gateway_details", ""),
            "status_text": audit_data.get("gateway_details", ""),
        }

    net_summary = audit_data.get("network_summary") or score_network(devices, gateway)
    counts = net_summary.get("counts", {})
    remediation = build_remediation_plan(devices, gateway)

    doc = SimpleDocTemplate(
        filename,
        pagesize=landscape(letter),
        leftMargin=36,
        rightMargin=36,
        topMargin=32,
        bottomMargin=42,
        title=f"{APP_NAME} Report - {client_name}",
        author=auditor,
    )

    base = getSampleStyleSheet()
    s_title = ParagraphStyle("NBTitle", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=colors.white)
    s_sub = ParagraphStyle("NBSub", parent=base["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#94A3B8"))
    s_meta = ParagraphStyle("NBMeta", parent=base["Normal"], fontName="Helvetica", fontSize=8.5, leading=12, textColor=colors.HexColor("#E2E8F0"), alignment=TA_RIGHT)
    s_h2 = ParagraphStyle("NBH2", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=NAVY, spaceBefore=10, spaceAfter=6)
    s_body = ParagraphStyle("NBBody", parent=base["Normal"], fontName="Helvetica", fontSize=9, leading=12.5, textColor=TEXT_DARK)
    s_muted = ParagraphStyle("NBMuted", parent=base["Normal"], fontName="Helvetica", fontSize=8.5, leading=11.5, textColor=TEXT_MUTED)
    s_cell = ParagraphStyle("NBCell", parent=base["Normal"], fontName="Helvetica", fontSize=8, leading=10.5, textColor=TEXT_DARK)
    s_cell_bold = ParagraphStyle("NBCellB", parent=s_cell, fontName="Helvetica-Bold")
    s_th = ParagraphStyle("NBTH", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white)
    s_kpi_val = ParagraphStyle("NBKpiVal", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=16, leading=19, alignment=TA_CENTER, textColor=NAVY)
    s_kpi_lbl = ParagraphStyle("NBKpiLbl", parent=base["Normal"], fontName="Helvetica", fontSize=7.5, leading=10, alignment=TA_CENTER, textColor=TEXT_MUTED)

    story: list[Any] = []

    # 1. Branded Dark Header Banner (720pt total width)
    logo_path = get_asset("logo/png/128.png")
    logo_flowable: Any = Paragraph("<b>NB</b>", s_title)
    if logo_path:
        try:
            logo_flowable = RLImage(logo_path, width=42, height=42)
        except Exception:
            pass

    timestamp_str = audit_data.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target_str = audit_data.get("target") or "Local Subnet"
    profile_str = str(audit_data.get("profile", "standard")).upper()

    left_block = [
        Paragraph(f"{APP_NAME} Security Assessment", s_title),
        Paragraph(f"Prepared for <b>{_esc(client_name)}</b> — {_esc(site_name)}", s_sub),
    ]
    right_block = Paragraph(
        f"<b>Auditor:</b> {_esc(auditor)}<br/>"
        f"<b>Date:</b> {_esc(timestamp_str)}<br/>"
        f"<b>Scope:</b> {_esc(target_str)} ({_esc(profile_str)})<br/>"
        f"<b>Engine:</b> {APP_NAME} v{APP_VERSION}",
        s_meta,
    )

    banner = Table([[logo_flowable, left_block, right_block]], colWidths=[54, 426, 240])
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ("LINEBELOW", (0, 0), (-1, -1), 2.5, ACCENT_BLUE),
    ]))
    story.append(banner)
    story.append(Spacer(1, 12))

    if notes:
        story.append(Paragraph(f"<b>Engagement Notes:</b> {_esc(notes)}", s_muted))
        story.append(Spacer(1, 8))

    # 2. Executive Posture KPI Strip
    grade = net_summary.get("grade", "A")
    grade_hex = net_summary.get("grade_color", "#34D399")
    score_val = net_summary.get("score", 100)
    crit_high = counts.get(CRITICAL, 0) + counts.get(HIGH, 0)

    kpi_cells = [
        [
            Paragraph(f"<font color='{grade_hex}'><b>{ _esc(grade) }</b></font>", s_kpi_val),
            Paragraph(f"<b>{score_val}/100</b>", s_kpi_val),
            Paragraph(f"<b>{audit_data.get('total_devices', len(devices))}</b>", s_kpi_val),
            Paragraph(f"<b>{net_summary.get('total_open_ports', 0)}</b>", s_kpi_val),
            Paragraph(f"<font color='#DC2626'><b>{crit_high}</b></font>", s_kpi_val),
            Paragraph(f"<font color='#D97706'><b>{counts.get(MEDIUM, 0)}</b></font>", s_kpi_val),
        ],
        [
            Paragraph("Posture Grade", s_kpi_lbl),
            Paragraph("Baseline Score", s_kpi_lbl),
            Paragraph("Active Hosts", s_kpi_lbl),
            Paragraph("Open Services", s_kpi_lbl),
            Paragraph("Critical / High", s_kpi_lbl),
            Paragraph("Medium Risks", s_kpi_lbl),
        ],
    ]
    kpi_tbl = Table(kpi_cells, colWidths=[120] * 6)
    kpi_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), ROW_ALT),
        ("BOX", (0, 0), (-1, -1), 0.75, BORDER_GRAY),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
        ("TOPPADDING", (0, 0), (-1, 0), 8),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
        ("TOPPADDING", (0, 1), (-1, 1), 2),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 8),
    ]))
    story.append(kpi_tbl)
    story.append(Spacer(1, 12))

    # 3. Perimeter Gateway Box
    story.append(Paragraph("Perimeter &amp; Gateway Assessment", s_h2))
    gw_ip = gateway.get("ip", "Unavailable")
    if gateway.get("compromised"):
        gw_msg = f"<font color='#DC2626'><b>CRITICAL EXPOSURE ({_esc(gw_ip)}):</b></font> {_esc(gateway.get('details') or 'Default credentials accepted.')}"
        gw_bg = colors.HexColor("#FEF2F2")
    elif gateway.get("upnp_exposed"):
        gw_msg = f"<font color='#D97706'><b>WARNING ({_esc(gw_ip)}):</b></font> Default credentials rejected, but UPnP discovery (UDP/1900) is enabled on the gateway."
        gw_bg = colors.HexColor("#FFFBEB")
    else:
        gw_msg = f"<font color='#059669'><b>VERIFIED ({_esc(gw_ip)}):</b></font> {_esc(gateway.get('status_text') or 'Gateway rejected common default credentials.')}"
        gw_bg = colors.HexColor("#ECFDF5")

    extra_gw = []
    if gateway.get("web_title"):
        extra_gw.append(f"Portal: {gateway['web_title']}")
    if gateway.get("server"):
        extra_gw.append(f"Server: {gateway['server']}")
    if gateway.get("redirects_to_https"):
        extra_gw.append("HTTP redirects cleanly to HTTPS")
    if extra_gw:
        gw_msg += f"<br/><font color='#475569'><i>{_esc(' | '.join(extra_gw))}</i></font>"

    gw_box = Table([[Paragraph(gw_msg, s_body)]], colWidths=[720])
    gw_box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), gw_bg),
        ("BOX", (0, 0), (-1, -1), 0.75, BORDER_GRAY),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(gw_box)
    story.append(Spacer(1, 10))

    # 4. Priority Remediation Roadmap
    story.append(Paragraph("Prioritized Remediation Roadmap", s_h2))
    action_items = [r for r in remediation if r["severity"] in (CRITICAL, HIGH, MEDIUM, LOW)]
    if not action_items:
        story.append(Paragraph("<font color='#059669'><b>No actionable risks detected.</b></font> Continue periodic baseline audits.", s_body))
    else:
        rem_rows = [[
            Paragraph("Severity", s_th),
            Paragraph("Port", s_th),
            Paragraph("Finding", s_th),
            Paragraph("Affected Assets", s_th),
            Paragraph("Recommended Action", s_th),
        ]]
        for item in action_items[:15]:
            sev = item["severity"]
            sev_hex = SEV_HEX.get(sev, "#475569")
            hosts_txt = ", ".join(item["hosts"][:4])
            if len(item["hosts"]) > 4:
                hosts_txt += f" (+{len(item['hosts']) - 4} more)"
            rem_rows.append([
                Paragraph(f"<font color='{sev_hex}'><b>{_esc(sev)}</b></font>", s_cell),
                Paragraph(_esc(item["port"]), s_cell_bold),
                Paragraph(_esc(item["title"]), s_cell_bold),
                Paragraph(_esc(hosts_txt), s_cell),
                Paragraph(_esc(item["recommendation"]), s_cell),
            ])
        rem_tbl = Table(rem_rows, colWidths=[68, 42, 165, 165, 280], repeatRows=1)
        rem_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SLATE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(rem_tbl)
    story.append(Spacer(1, 12))

    # 5. Optional Baseline Diff Section
    if diff_data:
        story.append(Paragraph(f"Baseline Drift Summary (vs. {_esc(diff_data.get('baseline_label', 'Baseline'))})", s_h2))
        delta = diff_data.get("score_delta", 0)
        delta_sign = f"+{delta}" if delta > 0 else str(delta)
        diff_summary = (
            f"<b>Score Delta:</b> {delta_sign} pts ({diff_data.get('baseline_grade', '?')} -> {diff_data.get('current_grade', '?')}) &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>New Devices:</b> {len(diff_data.get('new_devices', []))} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Changed Devices:</b> {len(diff_data.get('changed_devices', []))} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Offline Devices:</b> {len(diff_data.get('missing_devices', []))} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Ports Opened / Closed:</b> +{diff_data.get('total_ports_opened', 0)} / -{diff_data.get('total_ports_closed', 0)}"
        )
        story.append(Paragraph(diff_summary, s_body))
        story.append(Spacer(1, 10))

    # 6. Asset Exposure Inventory (Fully Wrapped Cells)
    story.append(Paragraph(f"Detailed Asset Exposure Inventory ({len(devices)} Devices)", s_h2))
    inv_rows = [[
        Paragraph("Endpoint &amp; MAC", s_th),
        Paragraph("Classification &amp; Vendor", s_th),
        Paragraph("Posture", s_th),
        Paragraph("Open Services &amp; Technical Evidence", s_th),
        Paragraph("Findings Summary", s_th),
    ]]

    if devices:
        sorted_devs = sorted(devices, key=lambda d: [int(x) for x in d.get("ip", "0.0.0.0").split(".")])
        for dev in sorted_devs:
            ip = dev.get("ip", "")
            host = dev.get("hostname", "Unknown Hostname")
            mac = dev.get("mac", "Unknown")
            label = dev.get("custom_label", "")
            trusted_tag = " [TRUSTED]" if dev.get("trusted") else ""
            ep_html = f"<b>{_esc(ip)}</b>{_esc(trusted_tag)}<br/>{_esc(host)}<br/><font color='#475569'>MAC: {_esc(mac)}</font>"
            if label:
                ep_html += f"<br/><font color='#2563EB'><b>Label: {_esc(label)}</b></font>"

            cls_html = f"<b>{_esc(dev.get('device_type', 'Device'))}</b><br/><font color='#475569'>{_esc(dev.get('vendor', 'Unknown'))}</font>"
            if dev.get("notes"):
                cls_html += f"<br/><i>Note: {_esc(dev['notes'])}</i>"

            risk = dev.get("risk", {})
            max_sev = risk.get("max_severity", SECURE)
            sev_hex = SEV_HEX.get(max_sev, "#059669")
            posture_html = f"<font color='{sev_hex}'><b>{_esc(max_sev)}</b></font><br/>Score: <b>{risk.get('score', 100)}</b> ({_esc(risk.get('grade', 'A+'))})"

            open_ports = dev.get("open_ports", {})
            if not open_ports:
                svc_html = "<font color='#059669'>No tested ports open</font>"
            else:
                svc_lines = []
                for p, pdata in open_ports.items():
                    line = f"<b>{p}/{pdata.get('protocol', 'tcp').upper()}</b> ({_esc(pdata.get('service', ''))})"
                    ev_bits = []
                    if pdata.get("banner"):
                        ev_bits.append(pdata["banner"])
                    if pdata.get("details"):
                        ev_bits.append(pdata["details"])
                    if ev_bits:
                        line += f": <font color='#475569'>{_esc(' ; '.join(ev_bits))}</font>"
                    svc_lines.append(line)
                svc_html = "<br/>".join(svc_lines)

            findings = dev.get("findings", [])
            flagged = [f for f in findings if f.get("is_flagged")]
            if not flagged:
                find_html = "<font color='#059669'>Clean / No exposure</font>"
            else:
                find_html = "<br/>".join(
                    f"<font color='{SEV_HEX.get(f['severity'], '#475569')}'><b>[{_esc(f['severity'])}]</b></font> {_esc(f['title'])}"
                    for f in flagged
                )

            inv_rows.append([
                Paragraph(ep_html, s_cell),
                Paragraph(cls_html, s_cell),
                Paragraph(posture_html, s_cell),
                Paragraph(svc_html, s_cell),
                Paragraph(find_html, s_cell),
            ])
    else:
        # Backward-compatibility fallback for v1 inventory format
        for item in audit_data.get("inventory", []):
            inv_rows.append([
                Paragraph(_esc(item.get("ip", "")), s_cell_bold),
                Paragraph(_esc(item.get("classification", "")), s_cell),
                Paragraph("—", s_cell),
                Paragraph(_esc(item.get("exposure", "")), s_cell),
                Paragraph(_esc(item.get("finding", "")), s_cell),
            ])

    inv_tbl = Table(inv_rows, colWidths=[125, 130, 75, 225, 165], repeatRows=1)
    inv_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(inv_tbl)

    # 7. Client-Friendly (Layman) Appendix
    if include_layman and action_items:
        story.append(Spacer(1, 14))
        layman_block = [Paragraph("Client-Friendly Summary (Plain-English Guide)", s_h2)]
        for item in action_items[:12]:
            sev_hex = SEV_HEX.get(item["severity"], "#475569")
            layman_block.append(
                Paragraph(
                    f"<font color='{sev_hex}'><b>[{_esc(item['severity'])}]</b></font> "
                    f"<b>{_esc(item['title'])}</b> — {_esc(item['layman'])} "
                    f"<i>(Hosts: {_esc(', '.join(item['hosts'][:4]))})</i>",
                    s_body,
                )
            )
            layman_block.append(Spacer(1, 4))
        story.append(KeepTogether(layman_block[:6]))
        if len(layman_block) > 6:
            story.extend(layman_block[6:])

    # 8. Assessment Limitations & Rules of Engagement
    story.append(Spacer(1, 14))
    roe_text = (
        "<i><b>Assessment Scope &amp; Rules of Engagement:</b> NetBaseline conducts strictly non-destructive, read-only "
        "local network discovery (ARP / TCP connect), banner inspection, TLS certificate verification, and passive protocol checks. "
        "It does not perform password brute-forcing, vulnerability exploitation, denial-of-service stress testing, or client data extraction.</i>"
    )
    story.append(Paragraph(roe_text, s_muted))

    doc.build(story, canvasmaker=_NumberedCanvas)
    return filename
