"""Resolve the writable data root for one run.

By default artifacts live under the project root, exactly as before. A web
worker for a registered user overrides ``ADAPTIX_DATA_ROOT`` so every artifact
(scan, checkpoint, code audit, approval) lands in that user's isolated folder
instead of the shared project ``artifacts/``.

``provider_keys`` reads ``ADAPTIX_PROVIDER_STORE`` the same way so a run only
ever sees the API tokens of the account that started it.
"""
from __future__ import annotations

import os
from pathlib import Path

from src.adaptix.config import ROOT


def data_root() -> Path:
    """Base folder for artifacts. Defaults to the project root."""
    raw = str(os.getenv('ADAPTIX_DATA_ROOT') or '').strip()
    return Path(raw) if raw else ROOT


def scans_dir() -> Path:
    """Folder holding every ``<run_id>`` scan directory."""
    return data_root() / 'artifacts' / 'scans'


def provider_store() -> Path:
    """JSON file holding this run's provider tokens."""
    raw = str(os.getenv('ADAPTIX_PROVIDER_STORE') or '').strip()
    if raw:
        return Path(raw)
    return ROOT / 'work' / 'web_data' / 'provider_tokens.json'
