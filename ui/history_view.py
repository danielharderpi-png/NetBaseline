"""Saved baselines history & authorized device registry view."""

from __future__ import annotations

from typing import Any, Callable

import customtkinter as ctk

from baseline import BaselineStore
from ui.theme import get_palette


class HistoryView(ctk.CTkFrame):
    """Manage saved baseline snapshots and known/trusted device metadata."""

    def __init__(
        self,
        master: Any,
        store: BaselineStore,
        *,
        theme: str = "dark",
        on_load_baseline: Callable[[dict[str, Any]], None] | None = None,
        on_compare_baseline: Callable[[str], None] | None = None,
    ) -> None:
        self.p = get_palette(theme)
        super().__init__(master, fg_color=self.p["bg"], corner_radius=0)
        self.store = store
        self.on_load_baseline = on_load_baseline
        self.on_compare_baseline = on_compare_baseline

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        hdr = ctk.CTkFrame(self, fg_color=self.p["card"], corner_radius=12, border_width=1, border_color=self.p["border"])
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 12))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Scan History & Known Devices",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=self.p["text"],
        ).grid(row=0, column=0, padx=18, pady=(14, 8), sticky="w")

        self.tab_var = ctk.StringVar(value="Saved Baselines")
        self.tab_seg = ctk.CTkSegmentedButton(
            hdr,
            values=["Saved Baselines", "Known Devices"],
            variable=self.tab_var,
            selected_color=self.p["accent"],
            selected_hover_color=self.p["accent_hover"],
            command=lambda _v: self.refresh(),
        )
        self.tab_seg.grid(row=1, column=0, padx=18, pady=(0, 14), sticky="w")

        self.scroll = ctk.CTkScrollableFrame(self, fg_color=self.p["bg"], corner_radius=0)
        self.scroll.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 16))
        self.scroll.grid_columnconfigure(0, weight=1)

        self.refresh()

    def refresh(self) -> None:
        for w in self.scroll.winfo_children():
            w.destroy()

        if self.tab_var.get() == "Saved Baselines":
            self._render_baselines()
        else:
            self._render_known_devices()

    def _render_baselines(self) -> None:
        items = self.store.list_baselines()
        if not items:
            ctk.CTkLabel(
                self.scroll,
                text="No saved baselines yet. Run a scan and click 'Save Baseline' (or enable Auto-Save in Settings).",
                font=ctk.CTkFont(size=13),
                text_color=self.p["text_muted"],
            ).grid(row=0, column=0, pady=80)
            return

        for idx, item in enumerate(items):
            card = ctk.CTkFrame(self.scroll, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["border"])
            card.grid(row=idx, column=0, sticky="ew", pady=(0, 10))
            card.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                card,
                text=f"{item['label']}  •  Grade {item['grade']} ({item['score']}/100)",
                font=ctk.CTkFont(size=14, weight="bold"),
                text_color=self.p["text"],
            ).grid(row=0, column=0, padx=16, pady=(12, 2), sticky="w")

            ctk.CTkLabel(
                card,
                text=f"Target: {item['target']}  •  Profile: {item['profile'].upper()}  •  Hosts: {item['total_devices']}  •  Risks: {item['total_risks']}  •  {item['timestamp']}",
                font=ctk.CTkFont(size=11),
                text_color=self.p["text_muted"],
            ).grid(row=1, column=0, padx=16, pady=(0, 12), sticky="w")

            btns = ctk.CTkFrame(card, fg_color="transparent")
            btns.grid(row=0, column=1, rowspan=2, padx=16, pady=10, sticky="e")

            ctk.CTkButton(
                btns,
                text="Load",
                width=72,
                height=28,
                fg_color=self.p["accent"],
                hover_color=self.p["accent_hover"],
                text_color="#FFFFFF",
                command=lambda p=item["path"]: self._load_path(p),
            ).pack(side="left", padx=4)

            ctk.CTkButton(
                btns,
                text="Compare",
                width=82,
                height=28,
                fg_color=self.p["surface"],
                hover_color=self.p["border_strong"],
                text_color=self.p["text"],
                command=lambda p=item["path"]: self.on_compare_baseline(p) if self.on_compare_baseline else None,
            ).pack(side="left", padx=4)

            ctk.CTkButton(
                btns,
                text="Delete",
                width=70,
                height=28,
                fg_color="transparent",
                border_width=1,
                border_color=self.p["danger"],
                text_color=self.p["danger"],
                hover_color=self.p["surface"],
                command=lambda p=item["path"]: self._delete_baseline(p),
            ).pack(side="left", padx=4)

    def _load_path(self, path: str) -> None:
        if self.on_load_baseline:
            data = self.store.load_baseline(path)
            self.on_load_baseline(data)

    def _delete_baseline(self, path: str) -> None:
        self.store.delete_baseline(path)
        self.refresh()

    def _render_known_devices(self) -> None:
        registry = self.store.load_known_devices()
        if not registry:
            ctk.CTkLabel(
                self.scroll,
                text="No labeled or trusted devices yet. Click 'Label/Trust' on any device card to save persistent notes.",
                font=ctk.CTkFont(size=13),
                text_color=self.p["text_muted"],
            ).grid(row=0, column=0, pady=80)
            return

        for idx, (key, meta) in enumerate(sorted(registry.items(), key=lambda x: x[1].get("last_ip", ""))):
            card = ctk.CTkFrame(self.scroll, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["border"])
            card.grid(row=idx, column=0, sticky="ew", pady=(0, 10))
            card.grid_columnconfigure(0, weight=1)

            trust_txt = " [TRUSTED]" if meta.get("trusted") else ""
            title = f"{meta.get('label') or 'Labeled Device'}{trust_txt}  •  {meta.get('last_ip', '')}"
            ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=14, weight="bold"), text_color=self.p["text"]).grid(row=0, column=0, padx=16, pady=(12, 2), sticky="w")
            ctk.CTkLabel(
                card,
                text=f"MAC: {meta.get('mac') or 'N/A'}  •  Vendor: {meta.get('vendor', 'Unknown')}  •  Notes: {meta.get('notes') or 'None'}",
                font=ctk.CTkFont(size=11),
                text_color=self.p["text_muted"],
            ).grid(row=1, column=0, padx=16, pady=(0, 12), sticky="w")

            ctk.CTkButton(
                card,
                text="Remove",
                width=80,
                height=28,
                fg_color="transparent",
                border_width=1,
                border_color=self.p["danger"],
                text_color=self.p["danger"],
                hover_color=self.p["surface"],
                command=lambda k=key: self._remove_device(k),
            ).grid(row=0, column=1, rowspan=2, padx=16, pady=10, sticky="e")

    def _remove_device(self, key: str) -> None:
        self.store.remove_device_meta(key)
        self.refresh()
