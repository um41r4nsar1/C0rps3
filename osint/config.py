"""Centralized config / secret loader.

Reads .env at import time (and supports reloading) and exposes typed accessors.
Each accessor returns None when the key is missing or left as a placeholder so
command handlers can skip gracefully or inform the user.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Tuple

_REPO_ENV = Path(__file__).resolve().parent.parent / ".env"

try:
    from dotenv import load_dotenv
    if _REPO_ENV.is_file():
        load_dotenv(dotenv_path=_REPO_ENV, override=False)
    load_dotenv(override=False)  # also allow CWD .env if present
except Exception:
    # python-dotenv missing — fall back to raw env vars.
    pass

_PLACEHOLDERS = {
    "",
    "YOUR-API-KEY",
    "your_hibp_api_key_here",
    "your_api_key_here",
}


def _clean_env(name: str) -> str | None:
    val = (os.getenv(name) or "").strip()
    if val in _PLACEHOLDERS:
        return None
    return val


def reload_env() -> bool:
    """Reload .env from disk, overriding current process environment."""
    try:
        from dotenv import load_dotenv
        loaded = False
        if _REPO_ENV.is_file():
            loaded = bool(load_dotenv(dotenv_path=_REPO_ENV, override=True))
        return bool(load_dotenv(override=True)) or loaded
    except Exception:
        return False


def get_shodan_key() -> str | None:
    return _clean_env("SHODAN_API_KEY")


def get_hibp_key() -> str | None:
    return _clean_env("HIBP_API_KEY")


def get_twitter_bearer() -> str | None:
    return _clean_env("TWITTER_BEARER")


def get_vt_key() -> str | None:
    return _clean_env("VT_API_KEY")


def get_key_status() -> Dict[str, Tuple[str, bool, str]]:
    """Return status map: key_label -> (env_var, is_configured, scope)."""
    return {
        "Shodan":     ("SHODAN_API_KEY", bool(get_shodan_key()),    "shodan host/search (internetdb is free)"),
        "HIBP":       ("HIBP_API_KEY",   bool(get_hibp_key()),      "email breach history"),
        "Twitter/X":  ("TWITTER_BEARER", bool(get_twitter_bearer()),"twitter <handle>"),
        "VirusTotal": ("VT_API_KEY",     bool(get_vt_key()),        "hash/IOC VT lookup (MalwareBazaar is free)"),
    }
