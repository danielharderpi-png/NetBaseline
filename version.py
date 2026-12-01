"""Application version, asset resolution, and local data directory helpers."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "NetBaseline"
APP_VERSION = "2.0.0"
APP_TAG = f"v{APP_VERSION}"
APP_SUBTITLE = "Enterprise Security & Baseline Auditor"
APP_AUTHOR = "Daniel Harder"

GITHUB_OWNER = "danielharderpi-png"
GITHUB_REPO = "NetBaseline"
GITHUB_REPO_URL = f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}"
GITHUB_RELEASES_API = f"https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASES_URL = f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases"


def get_asset(relative_path: str) -> str | None:
    """Resolve an asset path cleanly in both dev mode and PyInstaller _MEIPASS bundles."""
    base_dir = getattr(sys, "_MEIPASS", None)
    candidates = []
    if base_dir:
        candidates.extend([
            os.path.join(base_dir, relative_path),
            os.path.join(base_dir, "NetBaseline", relative_path),
        ])
    project_root = os.path.dirname(os.path.abspath(__file__))
    candidates.extend([
        os.path.join(project_root, relative_path),
        os.path.join(project_root, "NetBaseline", relative_path),
        relative_path,
        os.path.join("NetBaseline", relative_path),
    ])
    for cand in candidates:
        if cand and os.path.exists(cand):
            return cand
    return None


def get_data_dir() -> Path:
    """Return and initialize the persistent per-user NetBaseline data directory."""
    import tempfile

    candidates: list[Path] = []
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / APP_NAME)
    candidates.append(Path.home() / ".netbaseline")
    candidates.append(Path(tempfile.gettempdir()) / APP_NAME)

    for root in candidates:
        try:
            (root / "baselines").mkdir(parents=True, exist_ok=True)
            (root / "logs").mkdir(parents=True, exist_ok=True)
            return root
        except OSError:
            continue

    fallback = Path.cwd() / ".netbaseline_data"
    (fallback / "baselines").mkdir(parents=True, exist_ok=True)
    (fallback / "logs").mkdir(parents=True, exist_ok=True)
    return fallback
