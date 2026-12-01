"""Multi-format report exporters: Interactive HTML, Excel CSV, and JSON Baseline."""

from __future__ import annotations

import csv
from datetime import datetime
import html
import json
from pathlib import Path
from typing import Any

from baseline import serialize_audit_snapshot
from scoring import build_remediation_plan, score_network
from translator import CRITICAL, HIGH, LOW, MEDIUM, SECURE
from version import APP_NAME, APP_VERSION


def export_json_baseline(
    audit_data: dict[str, Any],
    filename: str,
    label: str = "",
) -> str:
    """Export the full assessment as a portable .netbaseline.json snapshot."""
    snapshot = serialize_audit_snapshot(audit_data, label=label)
    Path(filename).write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    return filename


def export_csv_inventory(audit_data: dict[str, Any], filename: str) -> str:
    """Export discovered endpoints and findings to a UTF-8 BOM CSV for Excel."""
    devices = sorted(
        audit_data.get("devices", []),
        key=lambda d: [int(x) for x in d.get("ip", "0.0.0.0").split(".")],
    )
    headers = [
        "IP Address",
        "Hostname",
        "MAC Address",
        "Manufacturer",
        "Device Classification",
        "Custom Label",
        "Trusted",
        "Latency (ms)",
        "Posture Score",
        "Grade",
        "Max Severity",
        "Open Ports",
        "Banners & Evidence",
        "Flagged Findings",
        "Notes",
    ]
    with open(filename, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        for dev in devices:
            open_ports = dev.get("open_ports", {})
            port_summary = ", ".join(
                f"{p}/{pdata.get('protocol', 'tcp')}:{pdata.get('service', '')}"
                for p, pdata in open_ports.items()
            ) or "None"
            evidence_bits = []
            for p, pdata in open_ports.items():
                if pdata.get("banner"):
                    evidence_bits.append(f"{p}: {pdata['banner']}")
                elif pdata.get("details"):
                    evidence_bits.append(f"{p}: {pdata['details']}")
            findings_txt = " | ".join(
                f"[{f['severity']}] {f['title']}"
                for f in dev.get("findings", [])
                if f.get("is_flagged")
            ) or "No exposure"
            risk = dev.get("risk", {})
            writer.writerow([
                dev.get("ip", ""),
                dev.get("hostname", ""),
                dev.get("mac", ""),
                dev.get("vendor", ""),
                dev.get("device_type", ""),
                dev.get("custom_label", ""),
                "Yes" if dev.get("trusted") else "No",
                dev.get("latency_ms") if dev.get("latency_ms") is not None else "",
                risk.get("score", 100),
                risk.get("grade", "A+"),
                risk.get("max_severity", SECURE),
                port_summary,
                " ; ".join(evidence_bits),
                findings_txt,
                dev.get("notes", ""),
            ])
    return filename


def export_html_report(
    audit_data: dict[str, Any],
    filename: str,
    metadata: dict[str, Any] | None = None,
    diff_data: dict[str, Any] | None = None,
) -> str:
    """Generate a self-contained, searchable interactive HTML security report."""
    meta = metadata or {}
    client = html.escape(meta.get("client_name") or "Client Network Assessment")
    site = html.escape(meta.get("site_name") or "Primary Local Subnet")
    auditor = html.escape(meta.get("auditor") or "NetBaseline Auditor")
    notes = html.escape(meta.get("notes") or "")
    timestamp = html.escape(audit_data.get("timestamp") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    target = html.escape(audit_data.get("target") or "Local Subnet")
    profile = html.escape(str(audit_data.get("profile", "standard")).upper())

    devices = sorted(
        audit_data.get("devices", []),
        key=lambda d: [int(x) for x in d.get("ip", "0.0.0.0").split(".")],
    )
    gateway = audit_data.get("gateway", {})
    net = audit_data.get("network_summary") or score_network(devices, gateway)
    counts = net.get("counts", {})
    remediation = build_remediation_plan(devices, gateway)

    inline_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="40" height="40">'
        '<rect width="512" height="512" rx="112" fill="#09090B"/>'
        '<path d="M 64 256 L 448 256" stroke="#3B82F6" stroke-width="48" stroke-linecap="round"/>'
        '<path d="M 160 384 V 128 L 352 384 V 128" stroke="#FAFAFA" stroke-width="48" stroke-linecap="round" stroke-linejoin="round" fill="none"/>'
        "</svg>"
    )

    gw_class = "gw-danger" if gateway.get("compromised") else ("gw-warn" if gateway.get("upnp_exposed") else "gw-ok")
    gw_status = html.escape(gateway.get("status_text") or "Gateway verified.")
    gw_ip = html.escape(gateway.get("ip", "Unavailable"))

    rem_rows_html = []
    for item in remediation:
        sev = item["severity"]
        rem_rows_html.append(
            f'<tr>'
            f'<td><span class="badge sev-{sev}">{html.escape(sev)}</span></td>'
            f'<td><strong>{html.escape(str(item["port"]))}</strong></td>'
            f'<td><strong>{html.escape(item["title"])}</strong><div class="layman-only muted">{html.escape(item["layman"])}</div></td>'
            f'<td>{html.escape(", ".join(item["hosts"]))}</td>'
            f'<td>{html.escape(item["recommendation"])}</td>'
            f'</tr>'
        )
    rem_section = (
        f'<table class="data-table"><thead><tr><th>Severity</th><th>Port</th><th>Finding</th><th>Affected Hosts</th><th>Remediation</th></tr></thead>'
        f'<tbody>{"".join(rem_rows_html)}</tbody></table>'
        if rem_rows_html
        else '<p class="ok-banner">No actionable security exposures detected across tested ports.</p>'
    )

    diff_section = ""
    if diff_data:
        delta = diff_data.get("score_delta", 0)
        sign = f"+{delta}" if delta > 0 else str(delta)
        diff_section = f"""
        <section class="panel">
          <h2>Baseline Drift Summary (vs. {html.escape(str(diff_data.get('baseline_label', 'Baseline')))})</h2>
          <div class="kpi-grid">
            <div class="kpi"><div class="kpi-val">{sign} pts</div><div class="kpi-lbl">Score Delta ({html.escape(str(diff_data.get('baseline_grade','?')))} → {html.escape(str(diff_data.get('current_grade','?')))})</div></div>
            <div class="kpi"><div class="kpi-val">{len(diff_data.get('new_devices', []))}</div><div class="kpi-lbl">New / Rogue Devices</div></div>
            <div class="kpi"><div class="kpi-val">{len(diff_data.get('changed_devices', []))}</div><div class="kpi-lbl">Changed Devices</div></div>
            <div class="kpi"><div class="kpi-val">{len(diff_data.get('missing_devices', []))}</div><div class="kpi-lbl">Offline Devices</div></div>
          </div>
        </section>
        """

    cards_html = []
    for dev in devices:
        ip = html.escape(dev.get("ip", ""))
        hostname = html.escape(dev.get("hostname", "Unknown Hostname"))
        mac = html.escape(dev.get("mac", "Unknown"))
        vendor = html.escape(dev.get("vendor", "Unknown Manufacturer"))
        dtype = html.escape(dev.get("device_type", "Network Device"))
        label = html.escape(dev.get("custom_label", ""))
        notes_d = html.escape(dev.get("notes", ""))
        trusted = bool(dev.get("trusted", False))
        risk = dev.get("risk", {})
        max_sev = risk.get("max_severity", SECURE)
        score = risk.get("score", 100)
        grade = html.escape(risk.get("grade", "A+"))

        findings_items = []
        for f in dev.get("findings", []):
            ev = f'<div class="evidence">{html.escape(f["evidence"])}</div>' if f.get("evidence") else ""
            findings_items.append(
                f'<div class="finding">'
                f'<div class="finding-head"><span class="badge sev-{f["severity"]}">{f["severity"]}</span> '
                f'<strong>Port {f["port"]} ({html.escape(f["service"])}): {html.escape(f["title"])}</strong></div>'
                f'<div class="tech-only">{html.escape(f["desc"])}</div>'
                f'<div class="layman-only"><em>Client Explanation:</em> {html.escape(f["layman"])}</div>'
                f'{ev}'
                f'<div class="rec">Action: {html.escape(f["rec"])}</div>'
                f'</div>'
            )
        findings_block = "".join(findings_items) if findings_items else '<div class="muted">No in-scope ports responded to probing.</div>'

        search_blob = f"{ip} {hostname} {mac} {vendor} {dtype} {label}".lower()
        label_badge = f'<span class="pill pill-blue">{label}</span>' if label else ""
        trust_badge = '<span class="pill pill-green">TRUSTED</span>' if trusted else ""
        note_html = f'<div class="muted" style="margin-top:6px;">Note: {notes_d}</div>' if notes_d else ""

        cards_html.append(
            f'<article class="device-card" data-sev="{max_sev}" data-search="{html.escape(search_blob)}">'
            f'<div class="card-header" onclick="this.parentElement.classList.toggle(\'collapsed\')">'
            f'<div>'
            f'<div class="card-title">{ip} &bull; {hostname} {label_badge} {trust_badge}</div>'
            f'<div class="card-sub">{dtype} — {vendor} &bull; MAC: <code>{mac}</code></div>'
            f'</div>'
            f'<div class="card-right">'
            f'<span class="badge sev-{max_sev}">{max_sev}</span>'
            f'<span class="score-pill">{score}/100 ({grade})</span>'
            f'</div>'
            f'</div>'
            f'<div class="card-body">{note_html}{findings_block}</div>'
            f'</article>'
        )

    doc_html = f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{APP_NAME} Report — {client}</title>
<style>
  :root[data-theme="dark"] {{
    --bg: #09090B; --surface: #18181B; --surface-2: #1F1F23; --border: #27272A;
    --text: #FAFAFA; --muted: #A1A1AA; --accent: #3B82F6;
  }}
  :root[data-theme="light"] {{
    --bg: #F8FAFC; --surface: #FFFFFF; --surface-2: #F1F5F9; --border: #CBD5E1;
    --text: #0F172A; --muted: #475569; --accent: #2563EB;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .container {{ max-width: 1180px; margin: 0 auto; padding: 24px; }}
  .topbar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px 24px; margin-bottom: 20px; }}
  .brand {{ display: flex; align-items: center; gap: 14px; }}
  .brand h1 {{ margin: 0; font-size: 22px; }}
  .meta {{ font-size: 13px; color: var(--muted); text-align: right; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; text-align: center; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; }}
  .kpi-lbl {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 20px; }}
  .panel h2 {{ margin: 0 0 12px 0; font-size: 16px; }}
  .gw-ok {{ border-left: 4px solid #34D399; }}
  .gw-warn {{ border-left: 4px solid #FBBF24; }}
  .gw-danger {{ border-left: 4px solid #EF4444; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 16px; }}
  .search-input {{ flex: 1; min-width: 220px; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 13px; }}
  .btn {{ padding: 8px 13px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text); cursor: pointer; font-size: 12px; font-weight: 600; }}
  .btn.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }}
  .sev-CRITICAL {{ background: #DC2626; }} .sev-HIGH {{ background: #EA580C; }} .sev-MEDIUM {{ background: #D97706; }} .sev-LOW {{ background: #2563EB; }} .sev-SECURE {{ background: #059669; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; margin-left: 6px; }}
  .pill-blue {{ background: rgba(59,130,246,0.18); color: #60A5FA; }}
  .pill-green {{ background: rgba(52,211,153,0.18); color: #34D399; }}
  .data-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .data-table th, .data-table td {{ padding: 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  .data-table th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; }}
  .device-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; margin-bottom: 12px; overflow: hidden; }}
  .card-header {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 14px 18px; cursor: pointer; }}
  .card-title {{ font-weight: 700; font-size: 15px; }}
  .card-sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .card-right {{ display: flex; align-items: center; gap: 8px; flex-shrink: 0; }}
  .score-pill {{ font-size: 12px; font-weight: 600; color: var(--muted); }}
  .card-body {{ padding: 0 18px 16px 18px; border-top: 1px solid var(--border); }}
  .device-card.collapsed .card-body {{ display: none; }}
  .finding {{ background: var(--surface-2); border-radius: 8px; padding: 11px 14px; margin-top: 10px; font-size: 13px; }}
  .finding-head {{ margin-bottom: 4px; }}
  .evidence {{ font-family: Consolas, monospace; font-size: 12px; color: #FBBF24; margin-top: 4px; word-break: break-word; }}
  .rec {{ font-size: 12px; color: var(--muted); font-style: italic; margin-top: 4px; }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  body.layman-mode .tech-only {{ display: none; }}
  body:not(.layman-mode) .layman-only {{ display: none; }}
  .ok-banner {{ color: #34D399; font-weight: 600; }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 28px; }}
</style>
</head>
<body>
<div class="container">
  <header class="topbar">
    <div class="brand">
      {inline_svg}
      <div>
        <h1>{APP_NAME} Security Assessment</h1>
        <div class="muted">{client} &bull; {site}</div>
      </div>
    </div>
    <div class="meta">
      <div><strong>Auditor:</strong> {auditor} &bull; <strong>Date:</strong> {timestamp}</div>
      <div><strong>Target:</strong> {target} &bull; <strong>Profile:</strong> {profile} &bull; v{APP_VERSION}</div>
      {f'<div><strong>Notes:</strong> {notes}</div>' if notes else ''}
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-val" style="color:{net.get('grade_color','#34D399')}">{html.escape(str(net.get('grade','A')))}</div><div class="kpi-lbl">Posture Grade</div></div>
    <div class="kpi"><div class="kpi-val">{net.get('score', 100)}/100</div><div class="kpi-lbl">Baseline Score</div></div>
    <div class="kpi"><div class="kpi-val">{len(devices)}</div><div class="kpi-lbl">Active Hosts</div></div>
    <div class="kpi"><div class="kpi-val">{net.get('total_open_ports', 0)}</div><div class="kpi-lbl">Open Services</div></div>
    <div class="kpi"><div class="kpi-val" style="color:#EF4444">{counts.get(CRITICAL,0) + counts.get(HIGH,0)}</div><div class="kpi-lbl">Critical / High</div></div>
    <div class="kpi"><div class="kpi-val" style="color:#FBBF24">{counts.get(MEDIUM,0)}</div><div class="kpi-lbl">Medium Risks</div></div>
  </section>

  <section class="panel {gw_class}">
    <h2>Perimeter Gateway ({gw_ip})</h2>
    <div>{gw_status}</div>
  </section>

  {diff_section}

  <section class="panel">
    <h2>Prioritized Remediation Roadmap</h2>
    {rem_section}
  </section>

  <div class="toolbar">
    <input id="searchBox" class="search-input" type="search" placeholder="Filter by IP, hostname, MAC, vendor, or label..." oninput="filterCards()">
    <button class="btn active" onclick="setSev('ALL', this)">All</button>
    <button class="btn" onclick="setSev('CRITICAL', this)">Critical</button>
    <button class="btn" onclick="setSev('HIGH', this)">High</button>
    <button class="btn" onclick="setSev('MEDIUM', this)">Medium</button>
    <button class="btn" onclick="toggleLayman(this)">Client Plain-English Mode</button>
    <button class="btn" onclick="toggleTheme()">Light / Dark</button>
  </div>

  <section id="deviceList">
    {''.join(cards_html)}
  </section>

  <footer>Generated by {APP_NAME} v{APP_VERSION} &bull; Read-Only Non-Destructive Network Security Baseline</footer>
</div>
<script>
  let activeSev = 'ALL';
  function setSev(sev, btn) {{
    activeSev = sev;
    document.querySelectorAll('.toolbar .btn').forEach(b => {{ if (['All','Critical','High','Medium'].includes(b.textContent)) b.classList.remove('active'); }});
    btn.classList.add('active');
    filterCards();
  }}
  function filterCards() {{
    const q = document.getElementById('searchBox').value.trim().toLowerCase();
    document.querySelectorAll('.device-card').forEach(card => {{
      const sevOk = activeSev === 'ALL' || card.dataset.sev === activeSev;
      const textOk = !q || card.dataset.search.includes(q);
      card.style.display = (sevOk && textOk) ? '' : 'none';
    }});
  }}
  function toggleLayman(btn) {{
    document.body.classList.toggle('layman-mode');
    btn.classList.toggle('active');
  }}
  function toggleTheme() {{
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
  }}
</script>
</body>
</html>
"""
    Path(filename).write_text(doc_html, encoding="utf-8")
    return filename
