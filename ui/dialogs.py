"""Modal dialogs for multi-format report export and device labeling/trusting."""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any, Callable

import customtkinter as ctk
from customtkinter import filedialog

from ui.theme import get_palette


class DeviceNoteDialog(ctk.CTkToplevel):
    """Dialog to assign a friendly label, security notes, and trusted flag to a device."""

    def __init__(
        self,
        parent: Any,
        device: dict[str, Any],
        theme: str = "dark",
        on_save: Callable[[str, str, bool], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self.p = get_palette(theme)
        self.on_save = on_save
        self.title("Edit Device Metadata")
        self.geometry("460x360")
        self.resizable(False, False)
        self.configure(fg_color=self.p["bg"])
        self.transient(parent)
        self.grab_set()

        self.grid_columnconfigure(0, weight=1)

        header = ctk.CTkLabel(
            self,
            text=f"Device: {device.get('ip', '')}  ({device.get('mac', 'Unknown')})",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color=self.p["text"],
        )
        header.grid(row=0, column=0, padx=20, pady=(20, 4), sticky="w")

        sub = ctk.CTkLabel(
            self,
            text=f"{device.get('hostname', '')} — {device.get('vendor', '')}",
            font=ctk.CTkFont(size=12),
            text_color=self.p["text_muted"],
        )
        sub.grid(row=1, column=0, padx=20, pady=(0, 14), sticky="w")

        lbl_title = ctk.CTkLabel(self, text="Friendly Label (e.g., Front Desk POS, Office NAS)", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.p["text"])
        lbl_title.grid(row=2, column=0, padx=20, pady=(0, 4), sticky="w")

        self.label_entry = ctk.CTkEntry(self, fg_color=self.p["input"], border_color=self.p["border"], text_color=self.p["text"])
        self.label_entry.insert(0, device.get("custom_label", ""))
        self.label_entry.grid(row=3, column=0, padx=20, pady=(0, 12), sticky="ew")

        notes_title = ctk.CTkLabel(self, text="Auditor Notes", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.p["text"])
        notes_title.grid(row=4, column=0, padx=20, pady=(0, 4), sticky="w")

        self.notes_box = ctk.CTkTextbox(self, height=85, fg_color=self.p["input"], border_color=self.p["border"], border_width=1, text_color=self.p["text"])
        self.notes_box.insert("1.0", device.get("notes", ""))
        self.notes_box.grid(row=5, column=0, padx=20, pady=(0, 12), sticky="ew")

        self.trusted_var = ctk.BooleanVar(value=bool(device.get("trusted", False)))
        self.trusted_chk = ctk.CTkCheckBox(
            self,
            text="Mark as Known / Authorized Device",
            variable=self.trusted_var,
            text_color=self.p["text"],
            fg_color=self.p["accent"],
        )
        self.trusted_chk.grid(row=6, column=0, padx=20, pady=(0, 16), sticky="w")

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.grid(row=7, column=0, padx=20, pady=(0, 20), sticky="e")

        ctk.CTkButton(
            btn_row,
            text="Cancel",
            width=90,
            fg_color="transparent",
            border_width=1,
            border_color=self.p["border_strong"],
            text_color=self.p["text"],
            hover_color=self.p["surface"],
            command=self.destroy,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_row,
            text="Save Device",
            width=110,
            fg_color=self.p["accent"],
            hover_color=self.p["accent_hover"],
            text_color="#FFFFFF",
            font=ctk.CTkFont(weight="bold"),
            command=self._save,
        ).pack(side="left")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.label_entry.focus_set()

    def _save(self) -> None:
        label = self.label_entry.get().strip()
        notes = self.notes_box.get("1.0", "end").strip()
        trusted = bool(self.trusted_var.get())
        if self.on_save:
            self.on_save(label, notes, trusted)
        self.destroy()


class ExportDialog(ctk.CTkToplevel):
    """Dialog to configure engagement metadata and export PDF, HTML, CSV, or JSON."""

    def __init__(
        self,
        parent: Any,
        *,
        theme: str = "dark",
        default_auditor: str = "",
        has_diff: bool = False,
        on_export: Callable[[dict[str, Any], str], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self.p = get_palette(theme)
        self.on_export = on_export
        self.title("Export Assessment Deliverables")
        self.geometry("520x560")
        self.resizable(False, False)
        self.configure(fg_color=self.p["bg"])
        self.transient(parent)
        self.grab_set()

        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self,
            text="Export Security Report",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=self.p["text"],
        ).grid(row=0, column=0, padx=24, pady=(20, 4), sticky="w")

        ctk.CTkLabel(
            self,
            text="Configure client branding and choose your output format.",
            font=ctk.CTkFont(size=12),
            text_color=self.p["text_muted"],
        ).grid(row=1, column=0, padx=24, pady=(0, 14), sticky="w")

        form = ctk.CTkFrame(self, fg_color=self.p["card"], border_width=1, border_color=self.p["border"], corner_radius=10)
        form.grid(row=2, column=0, padx=24, pady=(0, 14), sticky="ew")
        form.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(form, text="Client Name", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=0, column=0, padx=14, pady=(14, 8), sticky="w")
        self.client_entry = ctk.CTkEntry(form, placeholder_text="e.g., Acme Dental Clinic", fg_color=self.p["input"], border_color=self.p["border"], text_color=self.p["text"])
        self.client_entry.grid(row=0, column=1, padx=14, pady=(14, 8), sticky="ew")

        ctk.CTkLabel(form, text="Site / Location", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=1, column=0, padx=14, pady=6, sticky="w")
        self.site_entry = ctk.CTkEntry(form, placeholder_text="Main Office LAN", fg_color=self.p["input"], border_color=self.p["border"], text_color=self.p["text"])
        self.site_entry.grid(row=1, column=1, padx=14, pady=6, sticky="ew")

        ctk.CTkLabel(form, text="Auditor", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=2, column=0, padx=14, pady=6, sticky="w")
        self.auditor_entry = ctk.CTkEntry(form, placeholder_text="Your Name / Company", fg_color=self.p["input"], border_color=self.p["border"], text_color=self.p["text"])
        if default_auditor:
            self.auditor_entry.insert(0, default_auditor)
        self.auditor_entry.grid(row=2, column=1, padx=14, pady=6, sticky="ew")

        ctk.CTkLabel(form, text="Notes", text_color=self.p["text"], font=ctk.CTkFont(size=12)).grid(row=3, column=0, padx=14, pady=(6, 14), sticky="nw")
        self.notes_entry = ctk.CTkTextbox(form, height=64, fg_color=self.p["input"], border_color=self.p["border"], border_width=1, text_color=self.p["text"])
        self.notes_entry.grid(row=3, column=1, padx=14, pady=(6, 14), sticky="ew")

        fmt_box = ctk.CTkFrame(self, fg_color=self.p["card"], border_width=1, border_color=self.p["border"], corner_radius=10)
        fmt_box.grid(row=3, column=0, padx=24, pady=(0, 14), sticky="ew")
        fmt_box.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(fmt_box, text="Deliverable Format", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.p["text"]).grid(row=0, column=0, padx=14, pady=(12, 8), sticky="w")

        self.format_var = ctk.StringVar(value="PDF")
        self.format_seg = ctk.CTkSegmentedButton(
            fmt_box,
            values=["PDF", "HTML", "CSV", "JSON"],
            variable=self.format_var,
            selected_color=self.p["accent"],
            selected_hover_color=self.p["accent_hover"],
        )
        self.format_seg.grid(row=1, column=0, padx=14, pady=(0, 10), sticky="ew")

        self.layman_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            fmt_box,
            text="Include Client-Friendly Plain-English Appendix (PDF)",
            variable=self.layman_var,
            text_color=self.p["text"],
            fg_color=self.p["accent"],
        ).grid(row=2, column=0, padx=14, pady=4, sticky="w")

        self.include_diff_var = ctk.BooleanVar(value=has_diff)
        diff_chk = ctk.CTkCheckBox(
            fmt_box,
            text="Include Active Baseline Drift Summary",
            variable=self.include_diff_var,
            text_color=self.p["text"],
            fg_color=self.p["accent"],
            state="normal" if has_diff else "disabled",
        )
        diff_chk.grid(row=3, column=0, padx=14, pady=4, sticky="w")

        self.open_after_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            fmt_box,
            text="Open exported file automatically",
            variable=self.open_after_var,
            text_color=self.p["text"],
            fg_color=self.p["accent"],
        ).grid(row=4, column=0, padx=14, pady=(4, 12), sticky="w")

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.grid(row=4, column=0, padx=24, pady=(0, 20), sticky="e")

        ctk.CTkButton(
            btn_row,
            text="Cancel",
            width=95,
            fg_color="transparent",
            border_width=1,
            border_color=self.p["border_strong"],
            text_color=self.p["text"],
            hover_color=self.p["surface"],
            command=self.destroy,
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="Choose Destination & Save",
            width=190,
            fg_color=self.p["accent"],
            hover_color=self.p["accent_hover"],
            text_color="#FFFFFF",
            font=ctk.CTkFont(weight="bold"),
            command=self._choose_and_export,
        ).pack(side="left")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.client_entry.focus_set()

    def _choose_and_export(self) -> None:
        fmt = self.format_var.get()
        ext_map = {
            "PDF": (".pdf", [("PDF Executive Report", "*.pdf")]),
            "HTML": (".html", [("Interactive HTML Report", "*.html")]),
            "CSV": (".csv", [("CSV Inventory", "*.csv")]),
            "JSON": (".netbaseline.json", [("NetBaseline Snapshot", "*.json")]),
        }
        ext, filetypes = ext_map[fmt]

        client_raw = self.client_entry.get().strip() or "Network"
        slug = re.sub(r"[^0-9A-Za-z._-]+", "_", client_raw).strip("_") or "Network"
        date_str = datetime.now().strftime("%Y-%m-%d")
        default_name = f"NetBaseline_{slug}_{date_str}{ext}"

        filepath = filedialog.asksaveasfilename(
            parent=self,
            defaultextension=ext,
            initialfile=default_name,
            filetypes=filetypes,
        )
        if not filepath:
            return

        options = {
            "format": fmt,
            "client_name": self.client_entry.get().strip() or "Client Network Assessment",
            "site_name": self.site_entry.get().strip() or "Primary Local Subnet",
            "auditor": self.auditor_entry.get().strip() or "NetBaseline Auditor",
            "notes": self.notes_entry.get("1.0", "end").strip(),
            "include_layman": bool(self.layman_var.get()),
            "include_diff": bool(self.include_diff_var.get()),
            "open_after": bool(self.open_after_var.get()),
        }
        if self.on_export:
            self.on_export(options, filepath)
        self.destroy()
