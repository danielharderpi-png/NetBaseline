"""Theme palettes and semantic badge colors for NetBaseline."""

from __future__ import annotations

from translator import CRITICAL, HIGH, LOW, MEDIUM, SECURE

PALETTES = {
    "dark": {
        "bg": "#09090B",
        "sidebar": "#111114",
        "card": "#18181B",
        "card_alt": "#141417",
        "surface": "#1F1F23",
        "input": "#09090B",
        "border": "#27272A",
        "border_strong": "#3F3F46",
        "text": "#FAFAFA",
        "text_muted": "#A1A1AA",
        "text_dim": "#71717A",
        "accent": "#3B82F6",
        "accent_hover": "#2563EB",
        "primary_btn_bg": "#FAFAFA",
        "primary_btn_fg": "#09090B",
        "primary_btn_hover": "#E4E4E7",
        "danger": "#EF4444",
        "warning": "#FBBF24",
        "success": "#34D399",
    },
    "light": {
        "bg": "#F1F5F9",
        "sidebar": "#FFFFFF",
        "card": "#FFFFFF",
        "card_alt": "#F8FAFC",
        "surface": "#F1F5F9",
        "input": "#FFFFFF",
        "border": "#CBD5E1",
        "border_strong": "#94A3B8",
        "text": "#0F172A",
        "text_muted": "#475569",
        "text_dim": "#64748B",
        "accent": "#2563EB",
        "accent_hover": "#1D4ED8",
        "primary_btn_bg": "#0F172A",
        "primary_btn_fg": "#FFFFFF",
        "primary_btn_hover": "#1E293B",
        "danger": "#DC2626",
        "warning": "#D97706",
        "success": "#059669",
    },
}

SEVERITY_PILL = {
    CRITICAL: ("#DC2626", "#FFFFFF"),
    HIGH: ("#EA580C", "#FFFFFF"),
    MEDIUM: ("#D97706", "#FFFFFF"),
    LOW: ("#2563EB", "#FFFFFF"),
    SECURE: ("#059669", "#FFFFFF"),
}


def get_palette(theme_name: str = "dark") -> dict[str, str]:
    return PALETTES.get((theme_name or "dark").lower(), PALETTES["dark"])
