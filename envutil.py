"""Stdlib .env loader. Never logs secret values."""

from __future__ import annotations

import os
from pathlib import Path

_TRUE = {"1", "true", "yes", "on"}


def load_dotenv(path: Path) -> None:
    """Parse KEY=value lines into os.environ.

    Fills a key when it is missing or empty so a blank shell variable does not
    hide a real value in `.env`. Never logs values.
    """
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.lower().startswith("export "):
            line = line[7:].strip()
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if not key:
            continue
        existing = os.environ.get(key)
        if existing is None or str(existing).strip() == "":
            os.environ[key] = value


def live_mode_enabled() -> bool:
    return os.environ.get("LIVE_MODE", "").strip().lower() in _TRUE


def nvd_api_key() -> str:
    return os.environ.get("NVD_API_KEY", "").strip()


def nvd_key_configured() -> bool:
    return bool(nvd_api_key())


def gemini_api_key() -> str:
    return os.environ.get("GEMINI_API_KEY", "").strip()


def gemini_key_configured() -> bool:
    return bool(gemini_api_key())


def redact(text: str) -> str:
    """Strip API keys from any string that might be shown or logged."""
    if not text:
        return text
    out = text
    for key in (nvd_api_key(), gemini_api_key()):
        if key:
            out = out.replace(key, "[redacted]")
    return out
