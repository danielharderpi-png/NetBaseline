"""Baseline comparison (drift detection) view."""

from __future__ import annotations

from typing import Any, Callable

import customtkinter as ctk
from customtkinter import filedialog

from baseline import BaselineStore, diff_audits
from ui.theme import get_palette


class BaselineDiffView(ctk.CTkFrame):
    """Compare the active assessment (or two snapshots) against a saved baseline."""

    def __init__(
        self,
        master: Any,
        store: BaselineStore,
        *,
        theme: str = "dark",
        get_current_audit: Callable[[], dict[str, Any] | None],
        on_trust_device: Callable[[dict[str, Any]], None] | None = None,
        on_diff_updated: Callable[[dict[str, Any] | None], None] | None = None,
    ) -> None:
        self.p = get_palette(theme)
        super().__init__(master, fg_color=self.p["bg"], corner_radius=0)
        self.store = store
        self.get_current_audit = get_current_audit
        self.on_trust_device = on_trust_device
        self.on_diff_updated = on_diff_updated
        self._baseline_paths: dict[str, str] = {}
        self._custom_path: str | None = None
        self.latest_diff: dict[str, Any] | None = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # Header
        hdr = ctk.CTkFrame(self, fg_color=self.p["card"], corner_radius=12, border_width=1, border_color=self.p["border"])
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 12))
        hdr.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Baseline Drift Comparison",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=self.p["text"],
        ).grid(row=0, column=0, columnspan=4, padx=18, pady=(14, 4), sticky="w")

        ctk.CTkLabel(
            hdr,
            text="Detect rogue devices, newly opened ports, MAC changes, and remediated risks against a saved baseline.",
            font=ctk.CTkFont(size=12),
            text_color=self.p["text_muted"],
        ).grid(row=1, column=0, columnspan=4, padx=18, pady=(0, 12), sticky="w")

        ctk.CTkLabel(hdr, text="Reference Baseline:", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.p["text"]).grid(row=2, column=0, padx=(18, 8), pady=(0, 14), sticky="w")

        self.baseline_var = ctk.StringVar(value="No saved baselines")
        self.baseline_menu = ctk.CTkOptionMenu(
            hdr,
            variable=self.baseline_var,
            values=["No saved baselines"],
            fg_color=self.p["surface"],
            button_color=self.p["border_strong"],
            text_color=self.p["text"],
        )
        self.baseline_menu.grid(row=2, column=1, padx=6, pady=(0, 14), sticky="ew")

        ctk.CTkButton(
            hdr,
            text="Browse JSON...",
            width=110,
            fg_color="transparent",
            border_width=1,
            border_color=self.p["border_strong"],
            text_color=self.p["text"],
            hover_color=self.p["surface"],
            command=self._browse_file,
        ).grid(row=2, column=2, padx=6, pady=(0, 14))

        ctk.CTkButton(
            hdr,
            text="Compare Now",
            width=120,
            fg_color=self.p["accent"],
            hover_color=self.p["accent_hover"],
            text_color="#FFFFFF",
            font=ctk.CTkFont(weight="bold"),
            command=self.run_comparison,
        ).grid(row=2, column=3, padx=(6, 18), pady=(0, 14))

        self.kpi_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.kpi_frame.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 10))
        for i in range(4):
            self.kpi_frame.grid_columnconfigure(i, weight=1)

        self.results_scroll = ctk.CTkScrollableFrame(self, fg_color=self.p["bg"], corner_radius=0)
        self.results_scroll.grid(row=2, column=0, sticky="nsew", padx=16, pady=(0, 16))
        self.results_scroll.grid_columnconfigure(0, weight=1)

        self.refresh_baselines()

    def refresh_baselines(self) -> None:
        items = self.store.list_baselines()
        self._baseline_paths.clear()
        labels = []
        for item in items:
            lbl = f"{item['label']} ({item['timestamp'][:16]} • {item['total_devices']} hosts)"
            self._baseline_paths[lbl] = item["path"]
            labels.append(lbl)
        if not labels:
            labels = ["No saved baselines"]
        self.baseline_menu.configure(values=labels)
        if self.baseline_var.get() not in labels:
            self.baseline_var.set(labels[0])

    def _browse_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Baseline JSON Snapshot",
            filetypes=[("NetBaseline JSON", "*.json"), ("All Files", "*.*")],
        )
        if path:
            self._custom_path = path
            name = f"File: {path}"
            self._baseline_paths[name] = path
            vals = list(self.baseline_menu.cget("values"))
            if name not in vals:
                vals.insert(0, name)
            self.baseline_menu.configure(values=vals)
            self.baseline_var.set(name)
            self.run_comparison()

    def compare_against_path(self, baseline_path: str) -> None:
        self.refresh_baselines()
        for lbl, path in self._baseline_paths.items():
            if path == baseline_path:
                self.baseline_var.set(lbl)
                break
        else:
            lbl = f"File: {baseline_path}"
            self._baseline_paths[lbl] = baseline_path
            self.baseline_var.set(lbl)
        self.run_comparison()

    def run_comparison(self) -> None:
        for w in self.kpi_frame.winfo_children():
            w.destroy()
        for w in self.results_scroll.winfo_children():
            w.destroy()

        current = self.get_current_audit()
        if not current:
            ctk.CTkLabel(
                self.results_scroll,
                text="Run a network assessment (or load a scan from History) first to compare against a baseline.",
                font=ctk.CTkFont(size=13),
                text_color=self.p["text_muted"],
            ).grid(row=0, column=0, pady=80)
            return

        selected = self.baseline_var.get()
        path = self._baseline_paths.get(selected)
        if not path:
            ctk.CTkLabel(
                self.results_scroll,
                text="No baseline snapshot selected. Save a baseline from the Dashboard or browse for a .netbaseline.json file.",
                font=ctk.CTkFont(size=13),
                text_color=self.p["text_muted"],
            ).grid(row=0, column=0, pady=80)
            return

        baseline_data = self.store.load_baseline(path)
        diff = diff_audits(baseline_data, current)
        self.latest_diff = diff
        if self.on_diff_updated:
            self.on_diff_updated(diff)

        delta = diff["score_delta"]
        sign = f"+{delta}" if delta > 0 else str(delta)
        delta_col = self.p["success"] if delta >= 0 else self.p["danger"]
        kpis = [
            ("Score Delta", f"{sign} ({diff['baseline_grade']} → {diff['current_grade']})", delta_col),
            ("New / Rogue Devices", str(len(diff["new_devices"])), self.p["warning"] if diff["new_devices"] else self.p["success"]),
            ("Changed Devices", str(len(diff["changed_devices"])), self.p["accent"] if diff["changed_devices"] else self.p["text_muted"]),
            ("Offline / Missing", str(len(diff["missing_devices"])), self.p["text_muted"]),
        ]
        for idx, (title, val, col) in enumerate(kpis):
            box = ctk.CTkFrame(self.kpi_frame, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["border"])
            box.grid(row=0, column=idx, sticky="ew", padx=4)
            ctk.CTkLabel(box, text=val, font=ctk.CTkFont(size=20, weight="bold"), text_color=col).pack(pady=(12, 2))
            ctk.CTkLabel(box, text=title, font=ctk.CTkFont(size=11), text_color=self.p["text_muted"]).pack(pady=(0, 12))

        row = 0
        if diff["gateway_regressed"]:
            gw_warn = ctk.CTkFrame(self.results_scroll, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["danger"])
            gw_warn.grid(row=row, column=0, sticky="ew", pady=(0, 10))
            ctk.CTkLabel(gw_warn, text="CRITICAL DRIFT: Perimeter gateway now accepts default credentials!", text_color=self.p["danger"], font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=16, pady=12)
            row += 1

        if diff["new_devices"]:
            ctk.CTkLabel(self.results_scroll, text=f"New / Unrecognized Devices ({len(diff['new_devices'])})", font=ctk.CTkFont(size=14, weight="bold"), text_color=self.p["warning"]).grid(row=row, column=0, sticky="w", pady=(8, 6))
            row += 1
            for dev in diff["new_devices"]:
                c = ctk.CTkFrame(self.results_scroll, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["warning"])
                c.grid(row=row, column=0, sticky="ew", pady=(0, 8))
                c.grid_columnconfigure(0, weight=1)
                ctk.CTkLabel(
                    c,
                    text=f"{dev.get('ip')}  •  {dev.get('hostname')}  ({dev.get('vendor')})  MAC: {dev.get('mac')}",
                    font=ctk.CTkFont(size=13, weight="bold"),
                    text_color=self.p["text"],
                ).grid(row=0, column=0, padx=14, pady=12, sticky="w")
                if self.on_trust_device:
                    ctk.CTkButton(
                        c,
                        text="Label / Trust",
                        width=96,
                        height=26,
                        fg_color=self.p["surface"],
                        text_color=self.p["text"],
                        hover_color=self.p["border_strong"],
                        command=lambda d=dev: self.on_trust_device(d),
                    ).grid(row=0, column=1, padx=14, pady=10, sticky="e")
                row += 1

        if diff["changed_devices"]:
            ctk.CTkLabel(self.results_scroll, text=f"Changed Devices ({len(diff['changed_devices'])})", font=ctk.CTkFont(size=14, weight="bold"), text_color=self.p["accent"]).grid(row=row, column=0, sticky="w", pady=(10, 6))
            row += 1
            for ch in diff["changed_devices"]:
                c = ctk.CTkFrame(self.results_scroll, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["border"])
                c.grid(row=row, column=0, sticky="ew", pady=(0, 8))
                c.grid_columnconfigure(0, weight=1)
                ctk.CTkLabel(
                    c,
                    text=f"{ch['ip']}  •  {ch.get('hostname')}  (Score {ch['previous_score']} → {ch['current_score']})",
                    font=ctk.CTkFont(size=13, weight="bold"),
                    text_color=self.p["text"],
                ).grid(row=0, column=0, padx=14, pady=(10, 4), sticky="w")
                details = []
                if ch["ip_changed"]:
                    details.append(f"IP moved: {ch['previous_ip']} → {ch['ip']}")
                if ch["ports_opened"]:
                    details.append("Opened: " + ", ".join(f"{x['port']}/{x['service']}" for x in ch["ports_opened"]))
                if ch["ports_closed"]:
                    details.append("Closed/Remediated: " + ", ".join(f"{x['port']}/{x['service']}" for x in ch["ports_closed"]))
                ctk.CTkLabel(c, text="  |  ".join(details) or "Metadata updated", font=ctk.CTkFont(size=12), text_color=self.p["text_muted"]).grid(row=1, column=0, padx=14, pady=(0, 10), sticky="w")
                row += 1

        if diff["missing_devices"]:
            ctk.CTkLabel(self.results_scroll, text=f"Offline / Missing Since Baseline ({len(diff['missing_devices'])})", font=ctk.CTkFont(size=14, weight="bold"), text_color=self.p["text_muted"]).grid(row=row, column=0, sticky="w", pady=(10, 6))
            row += 1
            for dev in diff["missing_devices"]:
                c = ctk.CTkFrame(self.results_scroll, fg_color=self.p["card_alt"], corner_radius=10, border_width=1, border_color=self.p["border"])
                c.grid(row=row, column=0, sticky="ew", pady=(0, 6))
                ctk.CTkLabel(
                    c,
                    text=f"{dev.get('ip')}  •  {dev.get('hostname')}  ({dev.get('vendor')})  MAC: {dev.get('mac')}",
                    font=ctk.CTkFont(size=12),
                    text_color=self.p["text_dim"],
                ).pack(anchor="w", padx=14, pady=10)
                row += 1

        if not diff["new_devices"] and not diff["changed_devices"] and not diff["missing_devices"] and not diff["gateway_regressed"]:
            ctk.CTkLabel(
                self.results_scroll,
                text=f"Zero drift detected across {diff['unchanged_count']} endpoints compared to '{diff['baseline_label']}'.",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=self.p["success"],
            ).grid(row=row, column=0, pady=40)
