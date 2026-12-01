"""NetBaseline v2.0.0 — Desktop Network Security & Baseline Auditor."""

from __future__ import annotations

import concurrent.futures
from datetime import datetime
import os
import threading
import time
from typing import Any

import customtkinter as ctk
from PIL import Image

from baseline import BaselineStore, normalize_mac
from exporters import export_csv_inventory, export_html_report, export_json_baseline
from report import build_pdf_report
from scanner import (
    check_router_gateway,
    classify_device,
    deep_scan_device,
    get_default_gateway,
    list_network_interfaces,
    scan_subnet,
)
from scoring import score_network
from translator import CRITICAL, HIGH, LOW, MEDIUM, SECURE
from ui.cards import DeviceCard, GatewayCard
from ui.dialogs import DeviceNoteDialog, ExportDialog
from ui.diff_view import BaselineDiffView
from ui.history_view import HistoryView
from ui.settings_view import SettingsView
from ui.theme import get_palette
from version import APP_AUTHOR, APP_NAME, APP_SUBTITLE, APP_VERSION, get_asset


class AuditGUI(ctk.CTk):
    """Main desktop application window for NetBaseline."""

    def __init__(self) -> None:
        super().__init__()

        self.store = BaselineStore()
        self.settings = self.store.load_settings()
        self.theme_name = self.settings.get("theme", "dark")
        self.p = get_palette(self.theme_name)
        ctk.set_appearance_mode("dark" if self.theme_name == "dark" else "light")

        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1320x880")
        self.minsize(1040, 700)
        self.configure(fg_color=self.p["bg"])

        # State
        self.audit_data: dict[str, Any] | None = None
        self.active_diff: dict[str, Any] | None = None
        self.interfaces: list[dict[str, str]] = []
        self.iface_by_label: dict[str, dict[str, str]] = {}
        self.device_cards: list[DeviceCard] = []
        self.gateway_card: GatewayCard | None = None
        self._cancel_event = threading.Event()
        self._scanning = False
        self._scan_start_time = 0.0
        self._state_lock = threading.Lock()
        self._all_expanded = False

        self.metric_hosts = 0
        self.metric_ports = 0
        self.metric_risks = 0

        # Icon & optional splash
        ico_path = get_asset("logo/NetBaseline.ico")
        if ico_path:
            try:
                self.iconbitmap(ico_path)
            except Exception:
                pass

        self.splash: ctk.CTkToplevel | None = None
        if self.settings.get("show_splash", True):
            self._show_splash()

        # Root Grid
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        self._build_sidebar()
        self._build_content_views()
        self._bind_shortcuts()
        self._refresh_interfaces()
        self._show_view("dashboard")

    # ------------------------------------------------------------------
    # Splash Screen
    # ------------------------------------------------------------------
    def _show_splash(self) -> None:
        self.withdraw()
        self.splash = ctk.CTkToplevel(self)
        self.splash.overrideredirect(True)
        self.splash.configure(fg_color="#09090B")
        self.splash.attributes("-topmost", True)

        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = 380, 360
        self.splash.geometry(f"{w}x{h}+{(sw // 2) - (w // 2)}+{(sh // 2) - (h // 2)}")

        splash_png = get_asset("logo/png/256.png")
        if splash_png:
            try:
                img = ctk.CTkImage(Image.open(splash_png), size=(156, 156))
                ctk.CTkLabel(self.splash, image=img, text="").pack(expand=True, pady=(48, 8))
            except Exception:
                pass

        ctk.CTkLabel(
            self.splash,
            text=f"NETBASELINE v{APP_VERSION}",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color="#FAFAFA",
        ).pack()
        ctk.CTkLabel(
            self.splash,
            text="INITIALIZING ENGINE... (CLICK TO SKIP)",
            font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
            text_color="#3B82F6",
        ).pack(pady=(6, 44))

        self.splash.bind("<Button-1>", lambda _e: self._end_splash())
        self.after(1100, self._end_splash)

    def _end_splash(self) -> None:
        if self.splash is not None:
            try:
                self.splash.destroy()
            except Exception:
                pass
            self.splash = None
        self.deiconify()

    # ------------------------------------------------------------------
    # Sidebar
    # ------------------------------------------------------------------
    def _build_sidebar(self) -> None:
        sb = ctk.CTkFrame(
            self,
            width=300,
            corner_radius=0,
            fg_color=self.p["sidebar"],
            border_width=1,
            border_color=self.p["border"],
        )
        sb.grid(row=0, column=0, sticky="nsew")
        sb.grid_propagate(False)
        sb.grid_columnconfigure(0, weight=1)
        sb.grid_rowconfigure(9, weight=1)  # flexible spacer

        # Brand Header
        brand_row = ctk.CTkFrame(sb, fg_color="transparent")
        brand_row.grid(row=0, column=0, padx=20, pady=(22, 2), sticky="ew")
        brand_row.grid_columnconfigure(0, weight=1)

        icon_png = get_asset("logo/png/32.png")
        if icon_png:
            try:
                icon_img = ctk.CTkImage(Image.open(icon_png), size=(26, 26))
                logo_lbl = ctk.CTkLabel(
                    brand_row,
                    image=icon_img,
                    text=f" {APP_NAME}",
                    compound="left",
                    font=ctk.CTkFont(family="Segoe UI", size=22, weight="bold"),
                    text_color=self.p["text"],
                )
            except Exception:
                logo_lbl = ctk.CTkLabel(brand_row, text=APP_NAME, font=ctk.CTkFont(size=22, weight="bold"), text_color=self.p["text"])
        else:
            logo_lbl = ctk.CTkLabel(brand_row, text=APP_NAME, font=ctk.CTkFont(size=22, weight="bold"), text_color=self.p["text"])
        logo_lbl.grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            brand_row,
            text=f" v{APP_VERSION} ",
            fg_color=self.p["surface"],
            text_color=self.p["accent"],
            corner_radius=6,
            font=ctk.CTkFont(size=10, weight="bold"),
        ).grid(row=0, column=1, sticky="e")

        ctk.CTkLabel(
            sb,
            text=APP_SUBTITLE,
            font=ctk.CTkFont(size=11),
            text_color=self.p["text_muted"],
        ).grid(row=1, column=0, padx=20, pady=(0, 14), sticky="w")

        # Navigation Tabs
        nav = ctk.CTkFrame(sb, fg_color="transparent")
        nav.grid(row=2, column=0, padx=16, pady=(0, 14), sticky="ew")
        nav.grid_columnconfigure(0, weight=1)

        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("dashboard", "Assessment Dashboard"),
            ("diff", "Baseline Drift Diff"),
            ("history", "History & Known Devices"),
            ("settings", "Settings & Diagnostics"),
        ]
        for idx, (key, label) in enumerate(nav_items):
            btn = ctk.CTkButton(
                nav,
                text=label,
                height=32,
                corner_radius=7,
                anchor="w",
                font=ctk.CTkFont(size=12, weight="bold"),
                fg_color="transparent",
                text_color=self.p["text_muted"],
                hover_color=self.p["surface"],
                command=lambda k=key: self._show_view(k),
            )
            btn.grid(row=idx, column=0, pady=2, sticky="ew")
            self.nav_buttons[key] = btn

        # Target & Profile Configuration
        cfg = ctk.CTkFrame(sb, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["border"])
        cfg.grid(row=3, column=0, padx=16, pady=(0, 12), sticky="ew")
        cfg.grid_columnconfigure(0, weight=1)

        nic_hdr = ctk.CTkFrame(cfg, fg_color="transparent")
        nic_hdr.grid(row=0, column=0, padx=12, pady=(10, 4), sticky="ew")
        nic_hdr.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(nic_hdr, text="Adapter & Target CIDR", font=ctk.CTkFont(size=11, weight="bold"), text_color=self.p["text_muted"]).grid(row=0, column=0, sticky="w")
        ctk.CTkButton(
            nic_hdr,
            text="↻",
            width=26,
            height=22,
            corner_radius=5,
            fg_color=self.p["surface"],
            hover_color=self.p["border_strong"],
            text_color=self.p["text"],
            command=self._refresh_interfaces,
        ).grid(row=0, column=1, sticky="e")

        self.iface_var = ctk.StringVar(value="Detecting adapters...")
        self.iface_menu = ctk.CTkOptionMenu(
            cfg,
            variable=self.iface_var,
            values=["Detecting adapters..."],
            fg_color=self.p["surface"],
            button_color=self.p["border_strong"],
            text_color=self.p["text"],
            font=ctk.CTkFont(size=11),
            command=self._on_iface_selected,
        )
        self.iface_menu.grid(row=1, column=0, padx=12, pady=(0, 6), sticky="ew")

        self.target_entry = ctk.CTkEntry(
            cfg,
            placeholder_text="CIDR / Range (e.g. 192.168.1.0/24)",
            fg_color=self.p["input"],
            border_color=self.p["border"],
            text_color=self.p["text"],
            font=ctk.CTkFont(size=12, family="Consolas"),
        )
        self.target_entry.grid(row=2, column=0, padx=12, pady=(0, 8), sticky="ew")

        ctk.CTkLabel(cfg, text="Scan Profile", font=ctk.CTkFont(size=11, weight="bold"), text_color=self.p["text_muted"]).grid(row=3, column=0, padx=12, pady=(0, 4), sticky="w")
        default_prof = self.settings.get("default_profile", "standard").capitalize()
        if default_prof not in ("Quick", "Standard", "Deep"):
            default_prof = "Standard"
        self.profile_var = ctk.StringVar(value=default_prof)
        self.profile_seg = ctk.CTkSegmentedButton(
            cfg,
            values=["Quick", "Standard", "Deep"],
            variable=self.profile_var,
            selected_color=self.p["accent"],
            selected_hover_color=self.p["accent_hover"],
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.profile_seg.grid(row=4, column=0, padx=12, pady=(0, 12), sticky="ew")

        # Run / Stop Action
        self.scan_button = ctk.CTkButton(
            sb,
            text="Run Assessment  (Ctrl+R)",
            command=self.toggle_scan,
            height=40,
            corner_radius=8,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=self.p["primary_btn_bg"],
            text_color=self.p["primary_btn_fg"],
            hover_color=self.p["primary_btn_hover"],
        )
        self.scan_button.grid(row=4, column=0, padx=16, pady=(0, 8), sticky="ew")

        self.progress_bar = ctk.CTkProgressBar(sb, height=6, progress_color=self.p["accent"], fg_color=self.p["border"])
        self.progress_bar.grid(row=5, column=0, padx=16, pady=(2, 6), sticky="ew")
        self.progress_bar.set(0)

        stat_row = ctk.CTkFrame(sb, fg_color="transparent")
        stat_row.grid(row=6, column=0, padx=16, pady=(0, 10), sticky="ew")
        stat_row.grid_columnconfigure(0, weight=1)

        self.status_label = ctk.CTkLabel(stat_row, text="Ready", font=ctk.CTkFont(size=11), text_color=self.p["text_muted"], anchor="w")
        self.status_label.grid(row=0, column=0, sticky="w")
        self.timer_label = ctk.CTkLabel(stat_row, text="00:00", font=ctk.CTkFont(size=11, family="Consolas"), text_color=self.p["text_dim"])
        self.timer_label.grid(row=0, column=1, sticky="e")

        # Live Telemetry Panel
        tele = ctk.CTkFrame(sb, fg_color=self.p["card"], corner_radius=10, border_width=1, border_color=self.p["border"])
        tele.grid(row=7, column=0, padx=16, pady=(0, 10), sticky="ew")
        tele.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(tele, text="Posture Grade", font=ctk.CTkFont(size=11), text_color=self.p["text_muted"]).grid(row=0, column=0, padx=12, pady=(10, 2), sticky="w")
        self.lbl_grade_val = ctk.CTkLabel(tele, text="—", font=ctk.CTkFont(size=13, weight="bold"), text_color=self.p["text"])
        self.lbl_grade_val.grid(row=0, column=1, padx=12, pady=(10, 2), sticky="e")

        ctk.CTkLabel(tele, text="Active Hosts", font=ctk.CTkFont(size=11), text_color=self.p["text_muted"]).grid(row=1, column=0, padx=12, pady=2, sticky="w")
        self.lbl_host_val = ctk.CTkLabel(tele, text="0", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.p["text"])
        self.lbl_host_val.grid(row=1, column=1, padx=12, pady=2, sticky="e")

        ctk.CTkLabel(tele, text="Open Services", font=ctk.CTkFont(size=11), text_color=self.p["text_muted"]).grid(row=2, column=0, padx=12, pady=2, sticky="w")
        self.lbl_port_val = ctk.CTkLabel(tele, text="0", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.p["accent"])
        self.lbl_port_val.grid(row=2, column=1, padx=12, pady=2, sticky="e")

        ctk.CTkLabel(tele, text="Flagged Hosts", font=ctk.CTkFont(size=11), text_color=self.p["text_muted"]).grid(row=3, column=0, padx=12, pady=(2, 10), sticky="w")
        self.lbl_risk_val = ctk.CTkLabel(tele, text="0", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.p["text_muted"])
        self.lbl_risk_val.grid(row=3, column=1, padx=12, pady=(2, 10), sticky="e")

        # Export & Baseline Actions
        act_row = ctk.CTkFrame(sb, fg_color="transparent")
        act_row.grid(row=10, column=0, padx=16, pady=(0, 12), sticky="ew")
        act_row.grid_columnconfigure((0, 1), weight=1)

        self.save_baseline_btn = ctk.CTkButton(
            act_row,
            text="Save Baseline",
            state="disabled",
            height=34,
            corner_radius=8,
            fg_color=self.p["surface"],
            hover_color=self.p["border_strong"],
            text_color=self.p["text"],
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self.save_current_baseline,
        )
        self.save_baseline_btn.grid(row=0, column=0, padx=(0, 4), sticky="ew")

        self.export_btn = ctk.CTkButton(
            act_row,
            text="Export (Ctrl+E)",
            state="disabled",
            height=34,
            corner_radius=8,
            fg_color="transparent",
            border_width=1,
            border_color=self.p["border_strong"],
            hover_color=self.p["surface"],
            text_color=self.p["text"],
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self.open_export_dialog,
        )
        self.export_btn.grid(row=0, column=1, padx=(4, 0), sticky="ew")

        ctk.CTkLabel(
            sb,
            text=f"Engineered by {APP_AUTHOR}\n{APP_NAME} Security • Est. 2026",
            font=ctk.CTkFont(size=10),
            text_color=self.p["text_dim"],
            justify="left",
        ).grid(row=11, column=0, padx=18, pady=(0, 16), sticky="w")

    # ------------------------------------------------------------------
    # Content Views
    # ------------------------------------------------------------------
    def _build_content_views(self) -> None:
        self.content_container = ctk.CTkFrame(self, fg_color=self.p["bg"], corner_radius=0)
        self.content_container.grid(row=0, column=1, sticky="nsew")
        self.content_container.grid_rowconfigure(0, weight=1)
        self.content_container.grid_columnconfigure(0, weight=1)

        # 1. Dashboard View
        self.dashboard_view = ctk.CTkFrame(self.content_container, fg_color=self.p["bg"], corner_radius=0)
        self.dashboard_view.grid_rowconfigure(2, weight=1)
        self.dashboard_view.grid_columnconfigure(0, weight=1)

        self._build_dashboard_header()
        self._build_dashboard_toolbar()

        self.main_scroll = ctk.CTkScrollableFrame(self.dashboard_view, fg_color=self.p["bg"], corner_radius=0)
        self.main_scroll.grid(row=2, column=0, sticky="nsew", padx=18, pady=(0, 16))
        self.main_scroll.grid_columnconfigure(0, weight=1)

        self.empty_state = ctk.CTkLabel(
            self.main_scroll,
            text="Select a network adapter or enter a CIDR range, then click 'Run Assessment' (Ctrl+R).",
            font=ctk.CTkFont(size=14),
            text_color=self.p["text_dim"],
        )
        self.empty_state.grid(row=0, column=0, pady=180)

        def snappy_scroll(event: Any) -> str | None:
            try:
                widget = self.winfo_containing(event.x_root, event.y_root)
                curr = widget
                inside_main = False
                while curr is not None:
                    if curr is self.main_scroll:
                        inside_main = True
                        break
                    curr = getattr(curr, "master", None)
                if not inside_main or self.current_view != "dashboard":
                    return None
                units = int(-(event.delta / 2)) if abs(event.delta) >= 120 else int(-(event.delta * 3))
                self.main_scroll._parent_canvas.yview_scroll(units, "units")
                return "break"
            except Exception:
                return None

        self.bind_all("<MouseWheel>", snappy_scroll)

        # 2. Baseline Diff View
        self.diff_view = BaselineDiffView(
            self.content_container,
            self.store,
            theme=self.theme_name,
            get_current_audit=lambda: self.audit_data,
            on_trust_device=self._edit_device_metadata,
            on_diff_updated=self._on_diff_updated,
        )

        # 3. History & Known Devices View
        self.history_view = HistoryView(
            self.content_container,
            self.store,
            theme=self.theme_name,
            on_load_baseline=self._load_audit_into_dashboard,
            on_compare_baseline=self._jump_to_compare,
        )

        # 4. Settings & Diagnostics View
        self.settings_view = SettingsView(
            self.content_container,
            self.store,
            self.settings,
            on_settings_saved=self._on_settings_saved,
        )

        self.views = {
            "dashboard": self.dashboard_view,
            "diff": self.diff_view,
            "history": self.history_view,
            "settings": self.settings_view,
        }
        self.current_view = "dashboard"

    def _build_dashboard_header(self) -> None:
        hdr = ctk.CTkFrame(self.dashboard_view, fg_color=self.p["card"], corner_radius=12, border_width=1, border_color=self.p["border"])
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(18, 10))
        hdr.grid_columnconfigure(1, weight=1)

        self.grade_badge = ctk.CTkLabel(
            hdr,
            text=" — ",
            width=64,
            height=54,
            corner_radius=10,
            fg_color=self.p["surface"],
            text_color=self.p["text_muted"],
            font=ctk.CTkFont(size=24, weight="bold"),
        )
        self.grade_badge.grid(row=0, column=0, rowspan=2, padx=(16, 14), pady=14)

        self.posture_title = ctk.CTkLabel(
            hdr,
            text="Network Security Posture",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color=self.p["text"],
        )
        self.posture_title.grid(row=0, column=1, sticky="sw", pady=(14, 2))

        self.posture_sub = ctk.CTkLabel(
            hdr,
            text="No active assessment yet. Run a scan or load a saved baseline from History.",
            font=ctk.CTkFont(size=12),
            text_color=self.p["text_muted"],
        )
        self.posture_sub.grid(row=1, column=1, sticky="nw", pady=(0, 14))

        self.sev_pills_frame = ctk.CTkFrame(hdr, fg_color="transparent")
        self.sev_pills_frame.grid(row=0, column=2, rowspan=2, padx=16, pady=12, sticky="e")

    def _build_dashboard_toolbar(self) -> None:
        bar = ctk.CTkFrame(self.dashboard_view, fg_color="transparent")
        bar.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 10))
        bar.grid_columnconfigure(0, weight=1)

        self.search_entry = ctk.CTkEntry(
            bar,
            placeholder_text="Search IP, hostname, MAC, vendor, port, or label (Ctrl+F)...",
            fg_color=self.p["card"],
            border_color=self.p["border"],
            text_color=self.p["text"],
            height=34,
        )
        self.search_entry.grid(row=0, column=0, padx=(0, 8), sticky="ew")
        self.search_entry.bind("<KeyRelease>", lambda _e: self.apply_filters())

        self.sev_filter_var = ctk.StringVar(value="All")
        self.sev_filter_seg = ctk.CTkSegmentedButton(
            bar,
            values=["All", "Flagged", "Critical", "High", "Medium", "Clean"],
            variable=self.sev_filter_var,
            selected_color=self.p["accent"],
            selected_hover_color=self.p["accent_hover"],
            command=lambda _v: self.apply_filters(),
            height=34,
        )
        self.sev_filter_seg.grid(row=0, column=1, padx=(0, 8))

        self.sort_var = ctk.StringVar(value="Sort: Risk")
        self.sort_menu = ctk.CTkOptionMenu(
            bar,
            values=["Sort: Risk", "Sort: IP", "Sort: Ports", "Sort: Type"],
            variable=self.sort_var,
            width=120,
            height=34,
            fg_color=self.p["card"],
            button_color=self.p["border_strong"],
            text_color=self.p["text"],
            command=lambda _v: self._rerender_device_cards(),
        )
        self.sort_menu.grid(row=0, column=2, padx=(0, 8))

        self.layman_var = ctk.BooleanVar(value=False)
        self.layman_switch = ctk.CTkSwitch(
            bar,
            text="Client Mode",
            variable=self.layman_var,
            command=self._toggle_layman_mode,
            font=ctk.CTkFont(size=12),
            text_color=self.p["text"],
            progress_color=self.p["accent"],
        )
        self.layman_switch.grid(row=0, column=3, padx=(0, 8))

        self.expand_all_btn = ctk.CTkButton(
            bar,
            text="Expand All",
            width=90,
            height=34,
            fg_color=self.p["card"],
            hover_color=self.p["surface"],
            border_width=1,
            border_color=self.p["border"],
            text_color=self.p["text"],
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._toggle_expand_all,
        )
        self.expand_all_btn.grid(row=0, column=4)

    def _bind_shortcuts(self) -> None:
        self.bind("<Control-r>", lambda _e: self.toggle_scan())
        self.bind("<Control-R>", lambda _e: self.toggle_scan())
        self.bind("<Control-f>", lambda _e: (self._show_view("dashboard"), self.search_entry.focus_set()))
        self.bind("<Control-F>", lambda _e: (self._show_view("dashboard"), self.search_entry.focus_set()))
        self.bind("<Control-e>", lambda _e: self.open_export_dialog() if self.audit_data else None)
        self.bind("<Control-E>", lambda _e: self.open_export_dialog() if self.audit_data else None)
        self.bind("<Escape>", self._on_escape)

    def _on_escape(self, _e: Any) -> None:
        if self.search_entry.get():
            self.search_entry.delete(0, "end")
            self.apply_filters()

    def _show_view(self, key: str) -> None:
        self.current_view = key
        for name, frame in self.views.items():
            if name == key:
                frame.grid(row=0, column=0, sticky="nsew")
            else:
                frame.grid_forget()

        for name, btn in self.nav_buttons.items():
            if name == key:
                btn.configure(fg_color=self.p["surface"], text_color=self.p["text"])
            else:
                btn.configure(fg_color="transparent", text_color=self.p["text_muted"])

        if key == "diff":
            self.diff_view.refresh_baselines()
        elif key == "history":
            self.history_view.refresh()

    # ------------------------------------------------------------------
    # Interface Discovery & Target Management
    # ------------------------------------------------------------------
    def _refresh_interfaces(self) -> None:
        self.interfaces = list_network_interfaces()
        self.iface_by_label.clear()
        if not self.interfaces:
            self.iface_menu.configure(values=["Manual Target Only"])
            self.iface_var.set("Manual Target Only")
            if not self.target_entry.get().strip():
                self.target_entry.insert(0, "192.168.1.0/24")
            return

        labels = []
        for item in self.interfaces:
            lbl = item["label"]
            self.iface_by_label[lbl] = item
            labels.append(lbl)
        self.iface_menu.configure(values=labels)
        self.iface_var.set(labels[0])
        self._on_iface_selected(labels[0])

    def _on_iface_selected(self, label: str) -> None:
        item = self.iface_by_label.get(label)
        if item:
            self.target_entry.delete(0, "end")
            self.target_entry.insert(0, item["cidr"])

    # ------------------------------------------------------------------
    # Scanning Workflow
    # ------------------------------------------------------------------
    def toggle_scan(self) -> None:
        if self._scanning:
            self._cancel_event.set()
            self.update_status("Cancelling assessment...")
            self.scan_button.configure(state="disabled", text="Stopping...")
        else:
            self.start_scan_thread()

    def start_scan_thread(self) -> None:
        target = self.target_entry.get().strip()
        if not target:
            self.update_status("Enter a valid CIDR or IP target.")
            return

        self._show_view("dashboard")
        self._scanning = True
        self._cancel_event.clear()
        self._scan_start_time = time.perf_counter()

        self.scan_button.configure(text="Stop Scan", fg_color=self.p["danger"], text_color="#FFFFFF", hover_color="#B91C1C")
        self.export_btn.configure(state="disabled")
        self.save_baseline_btn.configure(state="disabled")
        self.progress_bar.set(0)

        with self._state_lock:
            self.metric_hosts = 0
            self.metric_ports = 0
            self.metric_risks = 0
        self.device_cards.clear()
        self.gateway_card = None

        for w in self.main_scroll.winfo_children():
            w.destroy()
        self._update_telemetry(grade="—", grade_color=self.p["text"])
        self._update_posture_header(None)

        iface_item = self.iface_by_label.get(self.iface_var.get())
        iface_name = iface_item["iface"] if iface_item else None
        gateway_ip = (iface_item.get("gateway") if iface_item else "") or get_default_gateway()
        profile = self.profile_var.get().lower()

        self._tick_timer()
        threading.Thread(
            target=self._run_audit_worker,
            args=(target, iface_name, gateway_ip, profile),
            daemon=True,
        ).start()

    def _tick_timer(self) -> None:
        if not self._scanning:
            return
        elapsed = int(time.perf_counter() - self._scan_start_time)
        mins, secs = divmod(elapsed, 60)
        self.timer_label.configure(text=f"{mins:02d}:{secs:02d}")
        self.after(1000, self._tick_timer)

    def _run_audit_worker(self, target: str, iface_name: str | None, gateway_ip: str, profile: str) -> None:
        timeout = float(self.settings.get("port_timeout", 0.5))
        max_workers = int(self.settings.get("max_workers", 15))
        t0 = time.perf_counter()
        scanned_devices: list[dict[str, Any]] = []
        gateway_result: dict[str, Any] = {"ip": gateway_ip or "Unavailable", "compromised": False, "status_text": "Skipped"}

        try:
            self.after(0, self.update_status, f"Checking gateway {gateway_ip or 'N/A'}...", 0.05)
            gateway_result = check_router_gateway(gateway_ip, cancel_event=self._cancel_event)
            self.after(0, self._render_gateway_card, gateway_result)

            if self._cancel_event.is_set():
                raise InterruptedError("Scan cancelled by user.")

            self.after(0, self.update_status, f"Discovering hosts on {target}...", 0.12)
            found_devices = scan_subnet(target, iface=iface_name, cancel_event=self._cancel_event)
            total_devs = len(found_devices)

            if total_devs == 0:
                self.after(0, self._show_empty_scan_notice, target)
            else:
                completed = 0
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                    future_map = {
                        pool.submit(deep_scan_device, dev["ip"], profile, timeout, self._cancel_event): dev
                        for dev in found_devices
                    }
                    for fut in concurrent.futures.as_completed(future_map):
                        if self._cancel_event.is_set():
                            break
                        base_dev = future_map[fut]
                        completed += 1
                        prog = 0.15 + (0.85 * (completed / total_devs))
                        self.after(0, self.update_status, f"Auditing {completed}/{total_devs}: {base_dev['ip']}...", prog)

                        try:
                            scan_res = fut.result()
                        except Exception:
                            continue

                        hostname = scan_res["hostname"]
                        open_ports = scan_res["open_ports"]
                        findings = scan_res["findings"]
                        risk = scan_res["risk"]
                        device_type, confidence = classify_device(
                            base_dev["vendor"],
                            hostname,
                            open_ports,
                            findings,
                            gateway_ip=gateway_ip,
                            ip=base_dev["ip"],
                        )
                        saved_meta = self.store.get_device_meta(base_dev.get("mac"), base_dev.get("ip"))

                        full_dev: dict[str, Any] = {
                            "ip": base_dev["ip"],
                            "mac": base_dev.get("mac", ""),
                            "vendor": base_dev.get("vendor", "Unknown Manufacturer"),
                            "latency_ms": base_dev.get("latency_ms"),
                            "discovery_method": base_dev.get("discovery_method", "ARP"),
                            "hostname": hostname,
                            "device_type": device_type,
                            "confidence": confidence,
                            "custom_label": saved_meta.get("label", ""),
                            "notes": saved_meta.get("notes", ""),
                            "trusted": bool(saved_meta.get("trusted", False)),
                            "open_ports": open_ports,
                            "findings": findings,
                            "risk": risk,
                        }
                        scanned_devices.append(full_dev)

                        with self._state_lock:
                            self.metric_hosts += 1
                            self.metric_ports += len(open_ports)
                            if risk.get("flagged_count", 0) > 0:
                                self.metric_risks += 1

                        self.after(0, self._add_device_card, full_dev)
                        self.after(0, self._update_telemetry)

            net_summary = score_network(scanned_devices, gateway_result)
            duration = round(time.perf_counter() - t0, 2)
            audit_payload = {
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "target": target,
                "interface_name": iface_name or "",
                "profile": profile,
                "duration_seconds": duration,
                "total_devices": len(scanned_devices),
                "gateway": gateway_result,
                "network_summary": net_summary,
                "devices": sorted(scanned_devices, key=lambda d: [int(x) for x in d["ip"].split(".")]),
            }
            self.audit_data = audit_payload

            if self._cancel_event.is_set():
                self.after(0, self.update_status, f"Cancelled ({len(scanned_devices)} hosts audited)", 1.0)
            else:
                if self.settings.get("auto_save_baseline", True) and scanned_devices:
                    self.store.save_baseline(audit_payload)
                self.after(0, self.update_status, f"Assessment complete ({duration}s)", 1.0)

            self.after(0, self._finalize_dashboard_ui)

        except InterruptedError:
            self.after(0, self.update_status, "Assessment cancelled.", 0.0)
        except Exception as exc:
            self.after(0, self.update_status, f"Error: {exc}", 0.0)
        finally:
            self._scanning = False
            self.after(0, self._reset_scan_button)

    def _reset_scan_button(self) -> None:
        self.scan_button.configure(
            state="normal",
            text="Run Assessment  (Ctrl+R)",
            fg_color=self.p["primary_btn_bg"],
            text_color=self.p["primary_btn_fg"],
            hover_color=self.p["primary_btn_hover"],
        )
        if self.audit_data:
            self.export_btn.configure(state="normal")
            self.save_baseline_btn.configure(state="normal")

    def _show_empty_scan_notice(self, target: str) -> None:
        ctk.CTkLabel(
            self.main_scroll,
            text=f"No responsive hosts discovered on {target}. Verify adapter selection, subnet mask, or Npcap/firewall status.",
            font=ctk.CTkFont(size=13),
            text_color=self.p["text_muted"],
        ).grid(row=1, column=0, pady=80)

    def _render_gateway_card(self, gateway: dict[str, Any]) -> None:
        if self.gateway_card is not None:
            self.gateway_card.destroy()
        self.gateway_card = GatewayCard(self.main_scroll, gateway, theme=self.theme_name)
        self.gateway_card.grid(row=0, column=0, sticky="ew", pady=(0, 12))

    def _add_device_card(self, device: dict[str, Any]) -> None:
        diff_badge = self._diff_badge_for_device(device)
        card = DeviceCard(
            self.main_scroll,
            device,
            theme=self.theme_name,
            layman_mode=bool(self.layman_var.get()),
            diff_badge=diff_badge,
            on_copy=self._on_copied,
            on_edit_meta=self._edit_device_metadata,
            on_rescan=self._rescan_single_device,
        )
        self.device_cards.append(card)
        card.grid(row=len(self.device_cards), column=0, sticky="ew", pady=(0, 10))
        self.apply_filters()

    def _diff_badge_for_device(self, device: dict[str, Any]) -> str:
        if not self.active_diff:
            return ""
        n_mac = normalize_mac(device.get("mac"))
        ip = device.get("ip")
        for d in self.active_diff.get("new_devices", []):
            if (n_mac and normalize_mac(d.get("mac")) == n_mac) or d.get("ip") == ip:
                return "NEW"
        for ch in self.active_diff.get("changed_devices", []):
            if (n_mac and normalize_mac(ch.get("mac")) == n_mac) or ch.get("ip") == ip:
                return "CHANGED"
        return ""

    def _finalize_dashboard_ui(self) -> None:
        if not self.audit_data:
            return
        net = self.audit_data["network_summary"]
        self._update_telemetry(grade=f"{net['grade']} ({net['score']})", grade_color=net["grade_color"])
        self._update_posture_header(self.audit_data)
        self._rerender_device_cards()

    def _update_telemetry(self, grade: str | None = None, grade_color: str | None = None) -> None:
        with self._state_lock:
            h, p_cnt, r_cnt = self.metric_hosts, self.metric_ports, self.metric_risks
        self.lbl_host_val.configure(text=str(h))
        self.lbl_port_val.configure(text=str(p_cnt))
        self.lbl_risk_val.configure(text=str(r_cnt), text_color=self.p["danger"] if r_cnt > 0 else self.p["text_muted"])
        if grade is not None:
            self.lbl_grade_val.configure(text=grade, text_color=grade_color or self.p["text"])

    def _update_posture_header(self, audit_data: dict[str, Any] | None) -> None:
        for w in self.sev_pills_frame.winfo_children():
            w.destroy()

        if not audit_data:
            self.grade_badge.configure(text=" — ", fg_color=self.p["surface"], text_color=self.p["text_muted"])
            self.posture_title.configure(text="Network Security Posture")
            self.posture_sub.configure(text="Scan in progress or awaiting assessment...")
            return

        net = audit_data["network_summary"]
        counts = net.get("counts", {})
        self.grade_badge.configure(text=f" {net['grade']} ", fg_color=net["grade_color"], text_color="#09090B")
        self.posture_title.configure(text=f"Security Posture: {net['score']}/100  (Grade {net['grade']})")
        self.posture_sub.configure(
            text=f"Target: {audit_data.get('target')}  •  Profile: {audit_data.get('profile', 'standard').upper()}  •  "
                 f"Hosts: {audit_data.get('total_devices')}  •  Duration: {audit_data.get('duration_seconds', 0)}s"
        )

        pills = [
            ("CRIT", counts.get(CRITICAL, 0), "#DC2626"),
            ("HIGH", counts.get(HIGH, 0), "#EA580C"),
            ("MED", counts.get(MEDIUM, 0), "#D97706"),
            ("LOW", counts.get(LOW, 0), "#2563EB"),
            ("CLEAN", counts.get(SECURE, 0), "#059669"),
        ]
        for idx, (label, val, col) in enumerate(pills):
            ctk.CTkLabel(
                self.sev_pills_frame,
                text=f" {label}: {val} ",
                fg_color=col if val > 0 else self.p["surface"],
                text_color="#FFFFFF" if val > 0 else self.p["text_dim"],
                corner_radius=6,
                font=ctk.CTkFont(size=11, weight="bold"),
            ).grid(row=0, column=idx, padx=3)

    def update_status(self, text: str, progress: float | None = None) -> None:
        self.status_label.configure(text=text)
        if progress is not None:
            self.progress_bar.set(max(0.0, min(1.0, progress)))

    # ------------------------------------------------------------------
    # Filtering, Sorting & Card QoL Actions
    # ------------------------------------------------------------------
    def _rerender_device_cards(self) -> None:
        if not self.audit_data:
            return
        devices = list(self.audit_data.get("devices", []))
        mode = self.sort_var.get()

        if mode == "Sort: Risk":
            devices.sort(key=lambda d: (d.get("risk", {}).get("score", 100), -len(d.get("open_ports", {}))))
        elif mode == "Sort: Ports":
            devices.sort(key=lambda d: -len(d.get("open_ports", {})))
        elif mode == "Sort: Type":
            devices.sort(key=lambda d: (d.get("device_type", ""), d.get("ip", "")))
        else:
            devices.sort(key=lambda d: [int(x) for x in d.get("ip", "0.0.0.0").split(".")])

        for card in self.device_cards:
            card.destroy()
        self.device_cards.clear()

        for idx, dev in enumerate(devices, start=1):
            card = DeviceCard(
                self.main_scroll,
                dev,
                theme=self.theme_name,
                layman_mode=bool(self.layman_var.get()),
                diff_badge=self._diff_badge_for_device(dev),
                on_copy=self._on_copied,
                on_edit_meta=self._edit_device_metadata,
                on_rescan=self._rescan_single_device,
            )
            if self._all_expanded:
                card.set_expanded(True)
            self.device_cards.append(card)
            card.grid(row=idx, column=0, sticky="ew", pady=(0, 10))
        self.apply_filters()

    def apply_filters(self) -> None:
        query = self.search_entry.get().strip().lower()
        sev_filter = self.sev_filter_var.get().upper()

        for idx, card in enumerate(self.device_cards, start=1):
            dev = card.device
            risk = dev.get("risk", {})
            max_sev = risk.get("max_severity", SECURE)
            flagged = risk.get("flagged_count", 0) > 0

            sev_ok = True
            if sev_filter == "FLAGGED":
                sev_ok = flagged
            elif sev_filter == "CLEAN":
                sev_ok = not flagged
            elif sev_filter in (CRITICAL, HIGH, MEDIUM):
                sev_ok = any(f.get("severity") == sev_filter for f in dev.get("findings", [])) or max_sev == sev_filter

            if sev_ok and query:
                port_str = " ".join(
                    f"{p} {pdata.get('service','')} {pdata.get('banner','')} {pdata.get('details','')}"
                    for p, pdata in dev.get("open_ports", {}).items()
                )
                blob = " ".join([
                    str(dev.get("ip", "")),
                    str(dev.get("hostname", "")),
                    str(dev.get("mac", "")),
                    str(dev.get("vendor", "")),
                    str(dev.get("device_type", "")),
                    str(dev.get("custom_label", "")),
                    str(dev.get("notes", "")),
                    port_str,
                ]).lower()
                text_ok = query in blob
            else:
                text_ok = True

            if sev_ok and text_ok:
                card.grid(row=idx, column=0, sticky="ew", pady=(0, 10))
            else:
                card.grid_forget()

    def _toggle_layman_mode(self) -> None:
        enabled = bool(self.layman_var.get())
        for card in self.device_cards:
            card.set_layman_mode(enabled)

    def _toggle_expand_all(self) -> None:
        self._all_expanded = not self._all_expanded
        self.expand_all_btn.configure(text="Collapse All" if self._all_expanded else "Expand All")
        for card in self.device_cards:
            card.set_expanded(self._all_expanded)

    def _on_copied(self, label: str, value: str) -> None:
        self.update_status(f"Copied {label}: {value}")

    def _edit_device_metadata(self, device: dict[str, Any]) -> None:
        def on_save(label: str, notes: str, trusted: bool) -> None:
            self.store.set_device_meta(
                device.get("mac"),
                device.get("ip"),
                label=label,
                notes=notes,
                trusted=trusted,
                vendor=device.get("vendor", ""),
            )
            device["custom_label"] = label
            device["notes"] = notes
            device["trusted"] = trusted
            self._rerender_device_cards()
            self.update_status(f"Saved metadata for {device.get('ip')}.")

        DeviceNoteDialog(self, device, theme=self.theme_name, on_save=on_save)

    def _rescan_single_device(self, ip: str) -> None:
        if self._scanning or not self.audit_data:
            return
        profile = self.audit_data.get("profile", self.profile_var.get().lower())
        timeout = float(self.settings.get("port_timeout", 0.5))
        self.update_status(f"Re-scanning {ip}...")

        def worker() -> None:
            res = deep_scan_device(ip, profile=profile, timeout=timeout)
            def apply_update() -> None:
                if not self.audit_data:
                    return
                for dev in self.audit_data.get("devices", []):
                    if dev.get("ip") == ip:
                        dev["hostname"] = res["hostname"]
                        dev["open_ports"] = res["open_ports"]
                        dev["findings"] = res["findings"]
                        dev["risk"] = res["risk"]
                        dtype, conf = classify_device(dev["vendor"], res["hostname"], res["open_ports"], res["findings"], ip=ip)
                        dev["device_type"] = dtype
                        dev["confidence"] = conf
                        break
                self.audit_data["network_summary"] = score_network(self.audit_data["devices"], self.audit_data.get("gateway"))
                with self._state_lock:
                    self.metric_hosts = len(self.audit_data["devices"])
                    self.metric_ports = sum(len(d.get("open_ports", {})) for d in self.audit_data["devices"])
                    self.metric_risks = sum(1 for d in self.audit_data["devices"] if d.get("risk", {}).get("flagged_count", 0) > 0)
                self._finalize_dashboard_ui()
                self._update_telemetry(
                    grade=f"{self.audit_data['network_summary']['grade']} ({self.audit_data['network_summary']['score']})",
                    grade_color=self.audit_data["network_summary"]["grade_color"],
                )
                self.update_status(f"Re-scan complete for {ip}.")
            self.after(0, apply_update)

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------
    # Baselines, History & Exports
    # ------------------------------------------------------------------
    def save_current_baseline(self) -> None:
        if not self.audit_data:
            return
        path = self.store.save_baseline(self.audit_data)
        self.update_status(f"Baseline saved: {path.name}")
        self.diff_view.refresh_baselines()
        self.history_view.refresh()

    def _load_audit_into_dashboard(self, snapshot: dict[str, Any]) -> None:
        # Normalize stringified JSON port keys back to ints
        for dev in snapshot.get("devices", []):
            raw_ports = dev.get("open_ports", {})
            dev["open_ports"] = {int(k): v for k, v in raw_ports.items()}
        self.audit_data = snapshot

        for w in self.main_scroll.winfo_children():
            w.destroy()
        self.device_cards.clear()
        self.gateway_card = None

        if snapshot.get("gateway"):
            self._render_gateway_card(snapshot["gateway"])

        devs = snapshot.get("devices", [])
        with self._state_lock:
            self.metric_hosts = len(devs)
            self.metric_ports = sum(len(d.get("open_ports", {})) for d in devs)
            self.metric_risks = sum(1 for d in devs if d.get("risk", {}).get("flagged_count", 0) > 0)

        self._finalize_dashboard_ui()
        self.export_btn.configure(state="normal")
        self.save_baseline_btn.configure(state="normal")
        self.update_status(f"Loaded baseline: {snapshot.get('baseline_label') or snapshot.get('timestamp')}")
        self._show_view("dashboard")

    def _jump_to_compare(self, baseline_path: str) -> None:
        self._show_view("diff")
        self.diff_view.compare_against_path(baseline_path)

    def _on_diff_updated(self, diff: dict[str, Any] | None) -> None:
        self.active_diff = diff
        if self.audit_data:
            self._rerender_device_cards()

    def open_export_dialog(self) -> None:
        if not self.audit_data:
            return

        def perform_export(opts: dict[str, Any], filepath: str) -> None:
            fmt = opts["format"]
            diff_payload = self.active_diff if opts.get("include_diff") else None
            try:
                if fmt == "PDF":
                    build_pdf_report(
                        self.audit_data,
                        filename=filepath,
                        metadata=opts,
                        diff_data=diff_payload,
                        include_layman=opts.get("include_layman", True),
                    )
                elif fmt == "HTML":
                    export_html_report(self.audit_data, filename=filepath, metadata=opts, diff_data=diff_payload)
                elif fmt == "CSV":
                    export_csv_inventory(self.audit_data, filename=filepath)
                elif fmt == "JSON":
                    export_json_baseline(self.audit_data, filename=filepath, label=opts.get("client_name", ""))

                self.update_status(f"Saved {fmt} report: {os.path.basename(filepath)}")
                if opts.get("open_after") and os.name == "nt":
                    try:
                        os.startfile(filepath)  # type: ignore[attr-defined]
                    except Exception:
                        pass
            except Exception as exc:
                self.update_status(f"Export failed: {exc}")

        ExportDialog(
            self,
            theme=self.theme_name,
            default_auditor=self.settings.get("auditor_name", ""),
            has_diff=self.active_diff is not None,
            on_export=perform_export,
        )

    def _on_settings_saved(self, updated: dict[str, Any]) -> None:
        self.settings = updated
        prof = updated.get("default_profile", "standard").capitalize()
        if prof in ("Quick", "Standard", "Deep"):
            self.profile_var.set(prof)
        self.update_status("Preferences saved.")


if __name__ == "__main__":
    app = AuditGUI()
    app.mainloop()
