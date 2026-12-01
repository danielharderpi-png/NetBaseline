"""Gateway and Device card widgets for the NetBaseline dashboard."""

from __future__ import annotations

from typing import Any, Callable
import webbrowser

import customtkinter as ctk

from translator import CRITICAL, HIGH, LOW, MEDIUM, SECURE
from ui.theme import SEVERITY_PILL, get_palette


class GatewayCard(ctk.CTkFrame):
    """Perimeter router/gateway posture card."""

    def __init__(
        self,
        master: Any,
        gateway: dict[str, Any],
        *,
        theme: str = "dark",
    ) -> None:
        p = get_palette(theme)
        compromised = bool(gateway.get("compromised"))
        upnp = bool(gateway.get("upnp_exposed"))
        border = p["danger"] if compromised else (p["warning"] if upnp else p["border"])

        super().__init__(
            master,
            fg_color=p["card"],
            corner_radius=12,
            border_width=1,
            border_color=border,
        )
        self.grid_columnconfigure(0, weight=1)
        self.gateway = gateway

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=18, pady=(14, 4))
        top.grid_columnconfigure(0, weight=1)

        ip = gateway.get("ip", "Unavailable")
        ctk.CTkLabel(
            top,
            text=f"Perimeter Gateway  •  {ip}",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color=p["text"],
        ).grid(row=0, column=0, sticky="w")

        sev = CRITICAL if compromised else (MEDIUM if upnp else SECURE)
        pill_bg, pill_fg = SEVERITY_PILL[sev]
        badge_txt = "EXPOSED" if compromised else ("UPnP WARNING" if upnp else "VERIFIED")
        ctk.CTkLabel(
            top,
            text=f"  {badge_txt}  ",
            fg_color=pill_bg,
            text_color=pill_fg,
            corner_radius=6,
            font=ctk.CTkFont(size=10, weight="bold"),
        ).grid(row=0, column=1, sticky="e", padx=(8, 0))

        if ip and ip != "Unavailable" and gateway.get("protocols_open"):
            proto = "https" if "HTTPS" in gateway.get("protocols_open", []) else "http"
            ctk.CTkButton(
                top,
                text="Open Portal",
                width=84,
                height=24,
                corner_radius=6,
                fg_color=p["surface"],
                hover_color=p["border_strong"],
                text_color=p["text"],
                font=ctk.CTkFont(size=11),
                command=lambda u=f"{proto}://{ip}": webbrowser.open(u),
            ).grid(row=0, column=2, sticky="e", padx=(8, 0))

        if compromised:
            msg = f"Default Credentials Accepted: {gateway.get('details', '')}"
            msg_color = p["danger"]
        elif upnp:
            msg = "Default credentials rejected, but UPnP (UDP/1900) is active on the gateway."
            msg_color = p["warning"]
        else:
            msg = gateway.get("status_text", "Gateway is protected against common default passwords.")
            msg_color = p["success"] if "NO FINDINGS" in msg or "protected" in msg.lower() else p["text_muted"]

        ctk.CTkLabel(
            self,
            text=msg,
            font=ctk.CTkFont(size=12, weight="bold" if compromised else "normal"),
            text_color=msg_color,
            justify="left",
        ).grid(row=1, column=0, sticky="w", padx=18, pady=(0, 6))

        meta_bits = []
        if gateway.get("web_title"):
            meta_bits.append(f"Portal: {gateway['web_title']}")
        if gateway.get("server"):
            meta_bits.append(f"Server: {gateway['server']}")
        if gateway.get("redirects_to_https"):
            meta_bits.append("HTTP → HTTPS Redirect Active")
        tls = gateway.get("tls") or {}
        if tls.get("version"):
            meta_bits.append(f"{tls['version']}" + (" (Self-Signed)" if tls.get("self_signed") else ""))

        if meta_bits:
            ctk.CTkLabel(
                self,
                text="  •  ".join(meta_bits),
                font=ctk.CTkFont(size=11),
                text_color=p["text_muted"],
            ).grid(row=2, column=0, sticky="w", padx=18, pady=(0, 14))
        else:
            ctk.CTkFrame(self, fg_color="transparent", height=8).grid(row=2, column=0)


class DeviceCard(ctk.CTkFrame):
    """Expandable interactive card representing one discovered network endpoint."""

    def __init__(
        self,
        master: Any,
        device: dict[str, Any],
        *,
        theme: str = "dark",
        layman_mode: bool = False,
        diff_badge: str = "",
        on_copy: Callable[[str, str], None] | None = None,
        on_edit_meta: Callable[[dict[str, Any]], None] | None = None,
        on_rescan: Callable[[str], None] | None = None,
    ) -> None:
        self.p = get_palette(theme)
        self.device = device
        self.layman_mode = layman_mode
        self.on_copy = on_copy
        self.on_edit_meta = on_edit_meta
        self.on_rescan = on_rescan
        self.is_expanded = False
        self._wrap_labels: list[ctk.CTkLabel] = []
        self._tech_labels: list[tuple[ctk.CTkLabel, str, str]] = []

        risk = device.get("risk", {})
        max_sev = risk.get("max_severity", SECURE)
        is_flagged = risk.get("flagged_count", 0) > 0
        border_col = self.p["border_strong"] if is_flagged else self.p["border"]
        bg_col = self.p["card"] if is_flagged else self.p["card_alt"]

        super().__init__(
            master,
            fg_color=bg_col,
            corner_radius=12,
            border_width=1,
            border_color=border_col,
        )
        self.grid_columnconfigure(0, weight=1)

        # --- Top Header Row ---
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=18, pady=(14, 4))
        top.grid_columnconfigure(0, weight=1)

        ip = device.get("ip", "")
        hostname = device.get("hostname", "Unknown Hostname")
        title_parts = [f"{ip}  •  {hostname}"]
        if device.get("custom_label"):
            title_parts.append(f"[{device['custom_label']}]")

        ctk.CTkLabel(
            top,
            text="  ".join(title_parts),
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=self.p["text"] if is_flagged else self.p["text_muted"],
        ).grid(row=0, column=0, sticky="w")

        badges_frame = ctk.CTkFrame(top, fg_color="transparent")
        badges_frame.grid(row=0, column=1, sticky="e")

        if diff_badge:
            diff_col = "#3B82F6" if diff_badge == "NEW" else "#FBBF24"
            ctk.CTkLabel(
                badges_frame,
                text=f" {diff_badge} ",
                fg_color=diff_col,
                text_color="#09090B" if diff_badge != "NEW" else "#FFFFFF",
                corner_radius=5,
                font=ctk.CTkFont(size=10, weight="bold"),
            ).pack(side="left", padx=(0, 6))

        if device.get("trusted"):
            ctk.CTkLabel(
                badges_frame,
                text=" TRUSTED ",
                fg_color="#065F46",
                text_color="#6EE7B7",
                corner_radius=5,
                font=ctk.CTkFont(size=10, weight="bold"),
            ).pack(side="left", padx=(0, 6))

        pill_bg, pill_fg = SEVERITY_PILL[max_sev]
        ctk.CTkLabel(
            badges_frame,
            text=f" {max_sev} • {risk.get('score', 100)} ",
            fg_color=pill_bg,
            text_color=pill_fg,
            corner_radius=5,
            font=ctk.CTkFont(size=10, weight="bold"),
        ).pack(side="left", padx=(0, 8))

        self.toggle_btn = ctk.CTkButton(
            badges_frame,
            text="▼ Details",
            width=82,
            height=24,
            corner_radius=6,
            fg_color=self.p["surface"],
            hover_color=self.p["border_strong"],
            text_color=self.p["text_muted"],
            font=ctk.CTkFont(size=11),
            command=self.toggle_details,
        )
        self.toggle_btn.pack(side="left")

        # --- Subtitle + Quick Action Row ---
        sub_row = ctk.CTkFrame(self, fg_color="transparent")
        sub_row.grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 10))
        sub_row.grid_columnconfigure(0, weight=1)

        latency_str = f"  •  {device['latency_ms']} ms" if device.get("latency_ms") is not None else ""
        sub_text = f"{device.get('device_type', 'Device')} — {device.get('vendor', 'Unknown')}{latency_str}"
        ctk.CTkLabel(
            sub_row,
            text=sub_text,
            font=ctk.CTkFont(size=12),
            text_color=self.p["text_dim"],
        ).grid(row=0, column=0, sticky="w")

        actions = ctk.CTkFrame(sub_row, fg_color="transparent")
        actions.grid(row=0, column=1, sticky="e")

        self._make_action_btn(actions, "Copy IP", lambda: self._copy(ip, "IP")).pack(side="left", padx=2)
        mac = device.get("mac", "")
        if mac and not mac.startswith("Unknown"):
            self._make_action_btn(actions, "Copy MAC", lambda: self._copy(mac, "MAC")).pack(side="left", padx=2)

        open_ports = device.get("open_ports", {})
        web_port = next((wp for wp in (443, 8443, 80, 8080) if wp in open_ports or str(wp) in open_ports), None)
        if web_port is not None:
            proto = "https" if int(web_port) in (443, 8443) else "http"
            self._make_action_btn(
                actions,
                "Web UI",
                lambda u=f"{proto}://{ip}:{web_port}": webbrowser.open(u),
            ).pack(side="left", padx=2)

        if self.on_edit_meta:
            self._make_action_btn(actions, "Label/Trust", lambda: self.on_edit_meta(self.device)).pack(side="left", padx=2)
        if self.on_rescan:
            self._make_action_btn(actions, "Re-scan", lambda: self.on_rescan(ip)).pack(side="left", padx=2)

        # --- Findings Section ---
        findings_frame = ctk.CTkFrame(self, fg_color="transparent")
        findings_frame.grid(row=2, column=0, sticky="ew", padx=18, pady=(0, 8))
        findings_frame.grid_columnconfigure(0, weight=1)

        findings = device.get("findings", [])
        if not findings:
            ctk.CTkLabel(
                findings_frame,
                text="No in-scope ports responded to baseline polling.",
                font=ctk.CTkFont(size=12),
                text_color=self.p["text_dim"],
            ).grid(row=0, column=0, sticky="w", pady=(0, 6))
        else:
            for idx, f in enumerate(findings):
                f_box = ctk.CTkFrame(findings_frame, fg_color=self.p["surface"], corner_radius=8)
                f_box.grid(row=idx, column=0, sticky="ew", pady=(0, 8))
                f_box.grid_columnconfigure(0, weight=1)

                f_head = ctk.CTkFrame(f_box, fg_color="transparent")
                f_head.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 4))
                f_head.grid_columnconfigure(1, weight=1)

                s_bg, s_fg = SEVERITY_PILL[f["severity"]]
                ctk.CTkLabel(
                    f_head,
                    text=f" {f['severity']} ",
                    fg_color=s_bg,
                    text_color=s_fg,
                    corner_radius=4,
                    font=ctk.CTkFont(size=10, weight="bold"),
                ).grid(row=0, column=0, sticky="w", padx=(0, 8))

                ctk.CTkLabel(
                    f_head,
                    text=f"Port {f['port']}/{f.get('protocol', 'tcp').upper()}: {f['title']}",
                    font=ctk.CTkFont(size=13, weight="bold"),
                    text_color=f.get("color", self.p["text"]),
                ).grid(row=0, column=1, sticky="w")

                initial_text = f["layman"] if self.layman_mode else f["desc"]
                desc_lbl = ctk.CTkLabel(
                    f_box,
                    text=initial_text,
                    font=ctk.CTkFont(size=12),
                    text_color=self.p["text"],
                    justify="left",
                    wraplength=700,
                )
                desc_lbl.grid(row=1, column=0, sticky="w", padx=12, pady=(0, 4))
                self._wrap_labels.append(desc_lbl)
                self._tech_labels.append((desc_lbl, f["desc"], f["layman"]))

                next_row = 2
                if f.get("evidence"):
                    ev_lbl = ctk.CTkLabel(
                        f_box,
                        text=f"Evidence: {f['evidence']}",
                        font=ctk.CTkFont(size=11, family="Consolas"),
                        text_color=self.p["warning"],
                        justify="left",
                        wraplength=700,
                    )
                    ev_lbl.grid(row=next_row, column=0, sticky="w", padx=12, pady=(0, 4))
                    self._wrap_labels.append(ev_lbl)
                    next_row += 1

                rec_lbl = ctk.CTkLabel(
                    f_box,
                    text=f"Recommendation: {f['rec']}",
                    font=ctk.CTkFont(size=11, slant="italic"),
                    text_color=self.p["text_muted"],
                    justify="left",
                    wraplength=700,
                )
                rec_lbl.grid(row=next_row, column=0, sticky="w", padx=12, pady=(0, 10))
                self._wrap_labels.append(rec_lbl)

        # --- Expandable Technical + Client Appendix Frame ---
        self.details_frame = ctk.CTkFrame(self, fg_color=self.p["surface"], corner_radius=8)
        self.details_frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self.details_frame,
            text=f"Hardware MAC: {mac or 'Unknown'}   •   Discovery: {device.get('discovery_method', 'ARP')}   •   Confidence: {device.get('confidence', 'Low')}",
            font=ctk.CTkFont(size=11, family="Consolas"),
            text_color=self.p["text_muted"],
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(10, 4))

        if device.get("notes"):
            note_lbl = ctk.CTkLabel(
                self.details_frame,
                text=f"Auditor Notes: {device['notes']}",
                font=ctk.CTkFont(size=12),
                text_color=self.p["text"],
                justify="left",
                wraplength=700,
            )
            note_lbl.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 4))
            self._wrap_labels.append(note_lbl)

        if findings:
            ctk.CTkLabel(
                self.details_frame,
                text="How to explain this to a client:",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=self.p["text"],
            ).grid(row=2, column=0, sticky="w", padx=14, pady=(6, 4))
            for idx, f in enumerate(findings, start=3):
                l_lbl = ctk.CTkLabel(
                    self.details_frame,
                    text=f"• {f['title']}: {f['layman']}",
                    font=ctk.CTkFont(size=11, slant="italic"),
                    text_color=self.p["text_muted"],
                    justify="left",
                    wraplength=700,
                )
                l_lbl.grid(row=idx, column=0, sticky="w", padx=20, pady=(0, 6))
                self._wrap_labels.append(l_lbl)

        self.bind("<Configure>", self._on_resize)

    def _make_action_btn(self, parent: Any, text: str, cmd: Callable[[], None]) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent,
            text=text,
            width=58,
            height=22,
            corner_radius=5,
            fg_color="transparent",
            border_width=1,
            border_color=self.p["border"],
            hover_color=self.p["surface"],
            text_color=self.p["text_muted"],
            font=ctk.CTkFont(size=10),
            command=cmd,
        )

    def _copy(self, value: str, label: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(value)
            if self.on_copy:
                self.on_copy(label, value)
        except Exception:
            pass

    def _on_resize(self, event: Any) -> None:
        wrap = max(320, int(event.width) - 96)
        for lbl in self._wrap_labels:
            try:
                lbl.configure(wraplength=wrap)
            except Exception:
                pass

    def set_expanded(self, expanded: bool) -> None:
        self.is_expanded = expanded
        if expanded:
            self.details_frame.grid(row=3, column=0, sticky="ew", padx=18, pady=(0, 14))
            self.toggle_btn.configure(text="▲ Hide")
        else:
            self.details_frame.grid_forget()
            self.toggle_btn.configure(text="▼ Details")

    def toggle_details(self) -> None:
        self.set_expanded(not self.is_expanded)

    def set_layman_mode(self, enabled: bool) -> None:
        self.layman_mode = enabled
        for lbl, tech_txt, layman_txt in self._tech_labels:
            try:
                lbl.configure(text=layman_txt if enabled else tech_txt)
            except Exception:
                pass
