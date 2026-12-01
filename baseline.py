"""Baseline persistence, known-device registry, settings store, and diff engine."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

from version import APP_VERSION, get_data_dir

SCHEMA_VERSION = "2.0"

DEFAULT_SETTINGS: dict[str, Any] = {
    "theme": "dark",
    "default_profile": "standard",
    "port_timeout": 0.5,
    "max_workers": 15,
    "auditor_name": "",
    "auto_save_baseline": True,
    "show_splash": True,
}


def normalize_mac(mac: str | None) -> str:
    """Normalize a MAC address to uppercase colon-separated form when valid."""
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac).upper()
    if len(cleaned) != 12 or cleaned == "000000000000" or cleaned == "FFFFFFFFFFFF":
        return ""
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def device_identity_key(device: dict[str, Any]) -> str:
    """Return a stable match key preferring normalized MAC address with IP fallback."""
    mac = normalize_mac(device.get("mac"))
    if mac:
        return f"mac:{mac}"
    return f"ip:{device.get('ip', 'unknown')}"


class BaselineStore:
    """Manages local baseline snapshots, known device metadata, and user settings."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir else get_data_dir()
        self.baselines_dir = self.base_dir / "baselines"
        self.baselines_dir.mkdir(parents=True, exist_ok=True)
        self.known_devices_path = self.base_dir / "known_devices.json"
        self.settings_path = self.base_dir / "settings.json"

    # --- Settings ---
    def load_settings(self) -> dict[str, Any]:
        settings = dict(DEFAULT_SETTINGS)
        if self.settings_path.exists():
            try:
                loaded = json.loads(self.settings_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    settings.update(loaded)
            except Exception:
                pass
        return settings

    def save_settings(self, settings: dict[str, Any]) -> Path:
        merged = dict(DEFAULT_SETTINGS)
        merged.update(settings)
        self.settings_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
        return self.settings_path

    # --- Known / Authorized Devices Registry ---
    def load_known_devices(self) -> dict[str, dict[str, Any]]:
        if not self.known_devices_path.exists():
            return {}
        try:
            data = json.loads(self.known_devices_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def save_known_devices(self, registry: dict[str, dict[str, Any]]) -> Path:
        self.known_devices_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")
        return self.known_devices_path

    def get_device_meta(self, mac: str | None, ip: str | None = None) -> dict[str, Any]:
        registry = self.load_known_devices()
        n_mac = normalize_mac(mac)
        if n_mac and f"mac:{n_mac}" in registry:
            return registry[f"mac:{n_mac}"]
        if ip and f"ip:{ip}" in registry:
            return registry[f"ip:{ip}"]
        return {}

    def set_device_meta(
        self,
        mac: str | None,
        ip: str | None,
        *,
        label: str = "",
        notes: str = "",
        trusted: bool = False,
        vendor: str = "",
    ) -> str:
        registry = self.load_known_devices()
        n_mac = normalize_mac(mac)
        key = f"mac:{n_mac}" if n_mac else f"ip:{ip or 'unknown'}"
        if not label and not notes and not trusted:
            registry.pop(key, None)
        else:
            registry[key] = {
                "key": key,
                "mac": n_mac,
                "last_ip": ip or "",
                "vendor": vendor,
                "label": label.strip(),
                "notes": notes.strip(),
                "trusted": bool(trusted),
                "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
        self.save_known_devices(registry)
        return key

    def remove_device_meta(self, key: str) -> bool:
        registry = self.load_known_devices()
        if key in registry:
            del registry[key]
            self.save_known_devices(registry)
            return True
        return False

    # --- Baseline Snapshots ---
    def save_baseline(self, audit_data: dict[str, Any], name: str | None = None) -> Path:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        subnet_slug = re.sub(r"[^0-9A-Za-z._-]+", "_", str(audit_data.get("target", "lan")))
        base_name = re.sub(r"[^0-9A-Za-z._-]+", "_", name.strip()) if name else f"baseline_{subnet_slug}_{timestamp}"
        if not base_name.endswith(".netbaseline.json"):
            base_name += ".netbaseline.json"
        dest = self.baselines_dir / base_name
        payload = serialize_audit_snapshot(audit_data, label=name or base_name)
        dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return dest

    def load_baseline(self, path: str | Path) -> dict[str, Any]:
        p = Path(path)
        data = json.loads(p.read_text(encoding="utf-8"))
        return data

    def list_baselines(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for path in sorted(self.baselines_dir.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                summary = data.get("network_summary", {})
                entries.append({
                    "path": str(path),
                    "filename": path.name,
                    "label": data.get("baseline_label") or path.stem,
                    "timestamp": data.get("timestamp", ""),
                    "target": data.get("target", ""),
                    "profile": data.get("profile", "standard"),
                    "total_devices": data.get("total_devices", len(data.get("devices", []))),
                    "score": summary.get("score", 0),
                    "grade": summary.get("grade", "?"),
                    "total_risks": summary.get("total_risks", 0),
                })
            except Exception:
                continue
        return entries

    def delete_baseline(self, path: str | Path) -> bool:
        p = Path(path)
        if p.exists():
            p.unlink()
            return True
        return False


def serialize_audit_snapshot(audit_data: dict[str, Any], label: str = "") -> dict[str, Any]:
    """Normalize an audit dictionary into a portable JSON-serializable baseline snapshot."""
    devices_copy = []
    for dev in audit_data.get("devices", []):
        open_ports_ser = {
            str(port): info
            for port, info in dev.get("open_ports", {}).items()
        }
        devices_copy.append({
            "ip": dev.get("ip", ""),
            "mac": dev.get("mac", ""),
            "vendor": dev.get("vendor", "Unknown Manufacturer"),
            "hostname": dev.get("hostname", "Unknown Hostname"),
            "device_type": dev.get("device_type", "Network Connected Device"),
            "confidence": dev.get("confidence", "Low"),
            "latency_ms": dev.get("latency_ms"),
            "custom_label": dev.get("custom_label", ""),
            "notes": dev.get("notes", ""),
            "trusted": bool(dev.get("trusted", False)),
            "open_ports": open_ports_ser,
            "findings": dev.get("findings", []),
            "risk": dev.get("risk", {}),
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "app_version": APP_VERSION,
        "baseline_label": label,
        "timestamp": audit_data.get("timestamp") or datetime.now().isoformat(timespec="seconds"),
        "target": audit_data.get("target", ""),
        "interface_name": audit_data.get("interface_name", ""),
        "profile": audit_data.get("profile", "standard"),
        "duration_seconds": audit_data.get("duration_seconds", 0.0),
        "total_devices": audit_data.get("total_devices", len(devices_copy)),
        "gateway": audit_data.get("gateway", {}),
        "network_summary": audit_data.get("network_summary", {}),
        "devices": devices_copy,
    }


def _extract_ports_map(dev: dict[str, Any]) -> dict[int, str]:
    result: dict[int, str] = {}
    for port_key, info in (dev.get("open_ports") or {}).items():
        try:
            p_int = int(port_key)
        except (TypeError, ValueError):
            continue
        svc = info.get("service", str(p_int)) if isinstance(info, dict) else str(p_int)
        result[p_int] = svc
    return result


def diff_audits(baseline_data: dict[str, Any], current_data: dict[str, Any]) -> dict[str, Any]:
    """Compare a current audit against a saved baseline snapshot."""
    base_devices = baseline_data.get("devices", [])
    curr_devices = current_data.get("devices", [])

    base_map: dict[str, dict[str, Any]] = {}
    for d in base_devices:
        base_map[device_identity_key(d)] = d

    curr_map: dict[str, dict[str, Any]] = {}
    for d in curr_devices:
        curr_map[device_identity_key(d)] = d

    new_devices: list[dict[str, Any]] = []
    missing_devices: list[dict[str, Any]] = []
    changed_devices: list[dict[str, Any]] = []
    unchanged_count = 0

    for key, curr in curr_map.items():
        if key not in base_map:
            new_devices.append(curr)
            continue

        base = base_map[key]
        base_ports = _extract_ports_map(base)
        curr_ports = _extract_ports_map(curr)

        ports_opened = sorted(set(curr_ports.keys()) - set(base_ports.keys()))
        ports_closed = sorted(set(base_ports.keys()) - set(curr_ports.keys()))

        ip_changed = (base.get("ip") != curr.get("ip"))
        hostname_changed = (
            base.get("hostname", "Unknown Hostname") != curr.get("hostname", "Unknown Hostname")
            and curr.get("hostname") not in ("", "Unknown Hostname")
        )
        base_score = int((base.get("risk") or {}).get("score", 100))
        curr_score = int((curr.get("risk") or {}).get("score", 100))
        score_delta = curr_score - base_score

        if ports_opened or ports_closed or ip_changed or hostname_changed or score_delta != 0:
            changed_devices.append({
                "key": key,
                "ip": curr.get("ip"),
                "previous_ip": base.get("ip"),
                "mac": curr.get("mac"),
                "vendor": curr.get("vendor"),
                "hostname": curr.get("hostname"),
                "custom_label": curr.get("custom_label", ""),
                "trusted": bool(curr.get("trusted", False)),
                "ip_changed": ip_changed,
                "hostname_changed": hostname_changed,
                "previous_hostname": base.get("hostname"),
                "ports_opened": [{"port": p, "service": curr_ports[p]} for p in ports_opened],
                "ports_closed": [{"port": p, "service": base_ports[p]} for p in ports_closed],
                "score_delta": score_delta,
                "previous_score": base_score,
                "current_score": curr_score,
            })
        else:
            unchanged_count += 1

    for key, base in base_map.items():
        if key not in curr_map:
            missing_devices.append(base)

    base_net = baseline_data.get("network_summary") or {}
    curr_net = current_data.get("network_summary") or {}
    base_gw = baseline_data.get("gateway") or {}
    curr_gw = current_data.get("gateway") or {}

    base_score = int(base_net.get("score", 0))
    curr_score = int(curr_net.get("score", 0))

    return {
        "baseline_label": baseline_data.get("baseline_label") or baseline_data.get("timestamp", "Baseline"),
        "baseline_timestamp": baseline_data.get("timestamp", ""),
        "current_timestamp": current_data.get("timestamp", ""),
        "baseline_score": base_score,
        "current_score": curr_score,
        "score_delta": curr_score - base_score,
        "baseline_grade": base_net.get("grade", "?"),
        "current_grade": curr_net.get("grade", "?"),
        "gateway_regressed": bool(not base_gw.get("compromised") and curr_gw.get("compromised")),
        "gateway_fixed": bool(base_gw.get("compromised") and not curr_gw.get("compromised")),
        "new_devices": sorted(new_devices, key=lambda d: d.get("ip", "")),
        "missing_devices": sorted(missing_devices, key=lambda d: d.get("ip", "")),
        "changed_devices": sorted(changed_devices, key=lambda d: d.get("ip", "")),
        "unchanged_count": unchanged_count,
        "total_ports_opened": sum(len(c["ports_opened"]) for c in changed_devices),
        "total_ports_closed": sum(len(c["ports_closed"]) for c in changed_devices),
    }
