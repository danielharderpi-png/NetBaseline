"""Application preferences, preflight diagnostics, and GitHub update checker."""

from __future__ import annotations

import threading
from typing import Any, Callable
import webbrowser

import customtkinter as ctk
import requests

from baseline import BaselineStore
from scanner import check_preflight
from ui.theme import get_palette
from version import APP_AUTHOR, APP_NAME, APP_VERSION, GITHUB_RELEASES_API, GITHUB_RELEASES_URL, GITHUB_REPO_URL


def _parse_semver(tag: str) -> tuple[int, ...]:
    clean = tag.strip().lstrip("vV")
    parts = []
    for chunk in clean.split("."):
        num = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts)


class SettingsView(ctk.CTkFrame):
    """Settings, system preflight checks, and release update checker."""

    def __init__(
        self,
        master: Any,
        store: BaselineStore,
        settings: dict[str, Any],
        *,
        on_settings_saved: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.p = get_palette(settings.get("theme", "dark"))
        super().__init__(master, fg_color=self.p["bg"], corner_radius=0)
        self.store = store
        self.settings = dict(settings)
        self.on_settings_saved = on_settings_saved

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(self, fg_color=self.p["bg"], corner_radius=0)
        scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        scroll.grid_columnconfigure(0, weight=1)

        # --- Preferences Card ---
        pref = ctk.CTkFrame(scroll, fg_color=self.p["card"], corner_radius=12, border_width=1, border_color=self.p["border"])
        pref.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        pref.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(pref, text="Application Preferences", font=ctk.CTkFont(size=17, weight="bold"), text_color=self.p["text"]).grid(row=0, column=0, columnspan=2, padx=18, pady=(16, 12), sticky="w")

        ctk.CTkLabel(pref, text="Appearance Theme", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=1, column=0, padx=18, pady=8, sticky="w")
        self.theme_var = ctk.StringVar(value=self.settings.get("theme", "dark").capitalize())
        ctk.CTkOptionMenu(pref, values=["Dark", "Light"], variable=self.theme_var, fg_color=self.p["surface"], button_color=self.p["border_strong"], text_color=self.p["text"]).grid(row=1, column=1, padx=18, pady=8, sticky="e")

        ctk.CTkLabel(pref, text="Default Scan Profile", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=2, column=0, padx=18, pady=8, sticky="w")
        self.profile_var = ctk.StringVar(value=self.settings.get("default_profile", "standard").capitalize())
        ctk.CTkOptionMenu(pref, values=["Quick", "Standard", "Deep"], variable=self.profile_var, fg_color=self.p["surface"], button_color=self.p["border_strong"], text_color=self.p["text"]).grid(row=2, column=1, padx=18, pady=8, sticky="e")

        ctk.CTkLabel(pref, text="Port Probe Timeout (sec)", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=3, column=0, padx=18, pady=8, sticky="w")
        self.timeout_var = ctk.StringVar(value=str(self.settings.get("port_timeout", 0.5)))
        ctk.CTkOptionMenu(pref, values=["0.3", "0.5", "0.8", "1.2"], variable=self.timeout_var, fg_color=self.p["surface"], button_color=self.p["border_strong"], text_color=self.p["text"]).grid(row=3, column=1, padx=18, pady=8, sticky="e")

        ctk.CTkLabel(pref, text="Concurrent Host Workers", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=4, column=0, padx=18, pady=8, sticky="w")
        self.workers_var = ctk.StringVar(value=str(self.settings.get("max_workers", 15)))
        ctk.CTkOptionMenu(pref, values=["8", "15", "25", "35"], variable=self.workers_var, fg_color=self.p["surface"], button_color=self.p["border_strong"], text_color=self.p["text"]).grid(row=4, column=1, padx=18, pady=8, sticky="e")

        ctk.CTkLabel(pref, text="Default Auditor Name", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=5, column=0, padx=18, pady=8, sticky="w")
        self.auditor_entry = ctk.CTkEntry(pref, width=220, fg_color=self.p["input"], border_color=self.p["border"], text_color=self.p["text"])
        self.auditor_entry.insert(0, self.settings.get("auditor_name", ""))
        self.auditor_entry.grid(row=5, column=1, padx=18, pady=8, sticky="e")

        self.autosave_var = ctk.BooleanVar(value=bool(self.settings.get("auto_save_baseline", True)))
        ctk.CTkCheckBox(pref, text="Auto-save baseline snapshot after every completed scan", variable=self.autosave_var, text_color=self.p["text"], fg_color=self.p["accent"]).grid(row=6, column=0, columnspan=2, padx=18, pady=6, sticky="w")

        self.splash_var = ctk.BooleanVar(value=bool(self.settings.get("show_splash", True)))
        ctk.CTkCheckBox(pref, text="Show startup splash screen", variable=self.splash_var, text_color=self.p["text"], fg_color=self.p["accent"]).grid(row=7, column=0, columnspan=2, padx=18, pady=(4, 12), sticky="w")

        self.save_status = ctk.CTkLabel(pref, text="", font=ctk.CTkFont(size=12), text_color=self.p["success"])
        self.save_status.grid(row=8, column=0, padx=18, pady=(0, 16), sticky="w")

        ctk.CTkButton(
            pref,
            text="Save Preferences",
            width=150,
            fg_color=self.p["accent"],
            hover_color=self.p["accent_hover"],
            text_color="#FFFFFF",
            font=ctk.CTkFont(weight="bold"),
            command=self._save_prefs,
        ).grid(row=8, column=1, padx=18, pady=(0, 16), sticky="e")

        # --- System Preflight Diagnostics ---
        diag = ctk.CTkFrame(scroll, fg_color=self.p["card"], corner_radius=12, border_width=1, border_color=self.p["border"])
        diag.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        diag.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(diag, text="System Preflight Diagnostics", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.p["text"]).grid(row=0, column=0, padx=18, pady=(16, 8), sticky="w")
        ctk.CTkButton(
            diag,
            text="Re-run Check",
            width=110,
            height=28,
            fg_color=self.p["surface"],
            hover_color=self.p["border_strong"],
            text_color=self.p["text"],
            command=self.refresh_preflight,
        ).grid(row=0, column=1, padx=18, pady=(16, 8), sticky="e")

        self.diag_label = ctk.CTkLabel(diag, text="Checking environment...", justify="left", font=ctk.CTkFont(size=12, family="Consolas"), text_color=self.p["text_muted"])
        self.diag_label.grid(row=1, column=0, columnspan=2, padx=18, pady=(0, 16), sticky="w")

        # --- About & Release Updates ---
        about = ctk.CTkFrame(scroll, fg_color=self.p["card"], corner_radius=12, border_width=1, border_color=self.p["border"])
        about.grid(row=2, column=0, sticky="ew")
        about.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            about,
            text=f"{APP_NAME} v{APP_VERSION}  •  Engineered by {APP_AUTHOR}",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=self.p["text"],
        ).grid(row=0, column=0, padx=18, pady=(16, 4), sticky="w")

        self.update_lbl = ctk.CTkLabel(
            about,
            text=f"Repository: {GITHUB_REPO_URL}",
            font=ctk.CTkFont(size=12),
            text_color=self.p["text_muted"],
        )
        self.update_lbl.grid(row=1, column=0, padx=18, pady=(0, 14), sticky="w")

        u_btns = ctk.CTkFrame(about, fg_color="transparent")
        u_btns.grid(row=0, column=1, rowspan=2, padx=18, pady=14, sticky="e")

        ctk.CTkButton(
            u_btns,
            text="Check for Updates",
            width=135,
            fg_color=self.p["surface"],
            hover_color=self.p["border_strong"],
            text_color=self.p["text"],
            command=self._check_updates,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            u_btns,
            text="GitHub Releases",
            width=125,
            fg_color="transparent",
            border_width=1,
            border_color=self.p["border_strong"],
            text_color=self.p["text"],
            hover_color=self.p["surface"],
            command=lambda: webbrowser.open(GITHUB_RELEASES_URL),
        ).pack(side="left")

        self.refresh_preflight()

    def _save_prefs(self) -> None:
        updated = {
            "theme": self.theme_var.get().lower(),
            "default_profile": self.profile_var.get().lower(),
            "port_timeout": float(self.timeout_var.get()),
            "max_workers": int(self.workers_var.get()),
            "auditor_name": self.auditor_entry.get().strip(),
            "auto_save_baseline": bool(self.autosave_var.get()),
            "show_splash": bool(self.splash_var.get()),
        }
        self.store.save_settings(updated)
        self.settings = updated
        self.save_status.configure(text="Preferences saved (restart app if changing theme).")
        if self.on_settings_saved:
            self.on_settings_saved(updated)

    def refresh_preflight(self) -> None:
        info = check_preflight()
        lines = [
            f"Admin Elevation     : {'OK (Elevated)' if info['is_admin'] else 'Standard User (TCP fallback may be used)'}",
            f"Npcap / Layer-2 ARP : {'OK (Available)' if info['npcap_available'] else 'Not Detected (TCP connect fallback active)'}",
            f"Offline OUI Cache   : {'OK' if info['oui_cache_available'] else 'Missing'} ({info['oui_cache_path']})",
            f"Active IPv4 Adapters: {info['interface_count']}",
            f"Local Data Folder   : {self.store.base_dir}",
        ]
        self.diag_label.configure(text="\n".join(lines))

    def _check_updates(self) -> None:
        self.update_lbl.configure(text="Checking GitHub Releases...", text_color=self.p["text_muted"])

        def worker() -> None:
            try:
                resp = requests.get(GITHUB_RELEASES_API, timeout=4)
                if resp.status_code == 200:
                    data = resp.json()
                    latest = str(data.get("tag_name", "")).strip()
                    if latest and _parse_semver(latest) > _parse_semver(APP_VERSION):
                        msg = f"Update available: {latest} (you are running v{APP_VERSION}). Click GitHub Releases to download."
                        col = self.p["warning"]
                    else:
                        msg = f"You are up to date (v{APP_VERSION})."
                        col = self.p["success"]
                elif resp.status_code == 404:
                    msg = f"Running v{APP_VERSION}. No published GitHub releases found yet."
                    col = self.p["text_muted"]
                else:
                    msg = f"GitHub returned status {resp.status_code}."
                    col = self.p["text_muted"]
            except Exception as exc:
                msg = f"Update check failed: {exc}"
                col = self.p["danger"]
            self.after(0, lambda: self.update_lbl.configure(text=msg, text_color=col))

        threading.Thread(target=worker, daemon=True).start()
