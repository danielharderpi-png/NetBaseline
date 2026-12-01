"""Risk scoring, security posture grading, and prioritized remediation planning."""

from __future__ import annotations

from typing import Any

from translator import (
    CRITICAL,
    HIGH,
    LOW,
    MEDIUM,
    SECURE,
    SEVERITY_COLORS,
    SEVERITY_ORDER,
    SEVERITY_RANK,
    SEVERITY_WEIGHTS,
)


def score_to_grade(score: int) -> tuple[str, str]:
    """Map a 0-100 security score to a letter grade and semantic hex color."""
    if score >= 95:
        return "A+", "#34D399"
    if score >= 88:
        return "A", "#34D399"
    if score >= 76:
        return "B", "#60A5FA"
    if score >= 62:
        return "C", "#FBBF24"
    if score >= 45:
        return "D", "#F97316"
    return "F", "#EF4444"


def score_device(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute a 0-100 posture score, risk points, severity counts, and grade for one host."""
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    risk_points = 0
    max_severity = SECURE

    for f in findings:
        sev = f.get("severity", LOW)
        if sev not in counts:
            sev = LOW
        counts[sev] += 1
        risk_points += SEVERITY_WEIGHTS.get(sev, 0)
        if SEVERITY_RANK[sev] > SEVERITY_RANK[max_severity]:
            max_severity = sev

    score = max(0, 100 - min(100, risk_points))
    grade, grade_color = score_to_grade(score)
    flagged_count = counts[CRITICAL] + counts[HIGH] + counts[MEDIUM] + counts[LOW]

    return {
        "score": score,
        "risk_points": risk_points,
        "grade": grade,
        "grade_color": grade_color,
        "max_severity": max_severity,
        "max_severity_color": SEVERITY_COLORS[max_severity],
        "counts": counts,
        "flagged_count": flagged_count,
    }


def score_network(
    devices: list[dict[str, Any]],
    gateway_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate host findings and gateway health into an overall network security posture."""
    totals = {sev: 0 for sev in SEVERITY_ORDER}
    total_open_ports = 0
    flagged_devices = 0
    total_risk_points = 0

    for dev in devices:
        dev_score = dev.get("risk", {})
        counts = dev_score.get("counts", {})
        for sev in SEVERITY_ORDER:
            totals[sev] += counts.get(sev, 0)
        total_open_ports += len(dev.get("open_ports", {}))
        if dev_score.get("flagged_count", 0) > 0:
            flagged_devices += 1
        total_risk_points += dev_score.get("risk_points", 0)

    gateway_penalty = 0
    if gateway_result and gateway_result.get("compromised"):
        totals[CRITICAL] += 1
        gateway_penalty = 30
    elif gateway_result and gateway_result.get("upnp_exposed"):
        totals[MEDIUM] += 1
        gateway_penalty = 6

    host_count = max(1, len(devices))
    avg_host_penalty = total_risk_points / host_count
    # Combine average host exposure with peak severity impact so 1 critical NAS/server still matters
    peak_penalty = min(
        40,
        totals[CRITICAL] * 12 + totals[HIGH] * 5 + totals[MEDIUM] * 2,
    )
    combined_penalty = round(min(100, (avg_host_penalty * 0.65) + (peak_penalty * 0.65) + gateway_penalty))
    overall_score = max(0, 100 - combined_penalty)
    grade, grade_color = score_to_grade(overall_score)

    return {
        "score": overall_score,
        "grade": grade,
        "grade_color": grade_color,
        "total_hosts": len(devices),
        "flagged_hosts": flagged_devices,
        "total_open_ports": total_open_ports,
        "counts": totals,
        "total_risks": totals[CRITICAL] + totals[HIGH] + totals[MEDIUM],
    }


def build_remediation_plan(
    devices: list[dict[str, Any]],
    gateway_result: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Aggregate findings across hosts into a prioritized remediation action plan."""
    grouped: dict[tuple[str, int, str], dict[str, Any]] = {}

    if gateway_result and gateway_result.get("compromised"):
        key = (CRITICAL, 0, "Gateway Default Credentials")
        grouped[key] = {
            "severity": CRITICAL,
            "port": "GW",
            "title": "Perimeter Router Accepting Default Credentials",
            "recommendation": "Change the router administrator password immediately, disable remote WAN login, and enable HTTPS management.",
            "layman": "Your main office internet router is using a factory default password—anyone nearby could take over the network.",
            "hosts": [gateway_result.get("ip", "Gateway")],
        }

    if gateway_result and gateway_result.get("upnp_exposed"):
        key = (MEDIUM, 1900, "Gateway UPnP Enabled")
        grouped[key] = {
            "severity": MEDIUM,
            "port": 1900,
            "title": "Perimeter Gateway UPnP Discovery Active",
            "recommendation": "Disable Universal Plug and Play (UPnP) in router settings to prevent devices from opening firewall ports automatically.",
            "layman": "Your router lets plugged-in devices automatically punch holes in your firewall without IT approval.",
            "hosts": [gateway_result.get("ip", "Gateway")],
        }

    for dev in devices:
        ip = dev.get("ip", "Unknown")
        hostname = dev.get("hostname", "")
        label = dev.get("custom_label") or (hostname if hostname and hostname != "Unknown Hostname" else "")
        host_display = f"{ip} ({label})" if label else ip

        for finding in dev.get("findings", []):
            sev = finding.get("severity", LOW)
            if sev == SECURE:
                continue
            port = finding.get("port", 0)
            title = finding.get("title", "Exposed Service")
            key = (sev, int(port) if str(port).isdigit() else 0, title)
            if key not in grouped:
                grouped[key] = {
                    "severity": sev,
                    "port": port,
                    "title": title,
                    "recommendation": finding.get("rec", ""),
                    "layman": finding.get("layman", ""),
                    "hosts": [],
                }
            if host_display not in grouped[key]["hosts"]:
                grouped[key]["hosts"].append(host_display)

    items = list(grouped.values())
    items.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item["severity"], 0),
            -len(item["hosts"]),
            str(item["port"]),
        )
    )
    return items
