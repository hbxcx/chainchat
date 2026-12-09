"""Update checking and version comparison.

Security boundaries:
- Only the administrator-signed on-chain update address is used; nodes exchange version numbers only, never trusting
  a peer-supplied download address.
- Download addresses allow http/https only; javascript/file/data and similar protocols are refused."""
from __future__ import annotations

import time
from urllib.parse import urlsplit

from .version import APP_VERSION, max_version, normalize_version, version_key


def safe_download_url(value: str) -> str:
    raw = str(value or "").strip()
    if not raw or len(raw) > 1024:
        return ""
    if any(ord(ch) < 0x20 for ch in raw):
        return ""
    try:
        parts = urlsplit(raw)
    except Exception:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return raw


def safe_direct_base(value: str) -> str:
    """Direct-link download directory: only http/https directory addresses; anchors and trailing slashes removed."""
    raw = safe_download_url(value)
    if not raw:
        return ""
    return raw.split("#")[0].rstrip("/")


def safe_direct_links(value) -> dict:
    """Per-file direct-link mapping: each entry checked for http/https, invalid entries dropped."""
    if not isinstance(value, dict):
        return {}
    out = {}
    for k, v in list(value.items())[:20]:
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        name = k.strip()[:128]
        url = safe_download_url(v)
        if name and url:
            out[name] = url.split("#")[0]
    return out


def update_status(*, current: str = APP_VERSION, enabled: bool = True,
                  official_version: str = "", download_url: str = "",
                  notes: str = "", peer_version: str = "",
                  peer_count: int = 0, peer_editions=None) -> dict:
    current = normalize_version(current) or APP_VERSION
    official = normalize_version(official_version)
    peer = normalize_version(peer_version)
    latest = max_version(official, peer)
    url = safe_download_url(download_url) if official and (
        not peer or version_key(official) >= version_key(peer)) else ""
    source = "none"
    if latest:
        if official and version_key(official) >= version_key(peer or "0.0.0"):
            source = "chain"
        elif peer:
            source = "peer"
    available = bool(enabled and latest and version_key(latest) > version_key(current))
    if not enabled:
        source = "disabled"
    # Status values: disabled when checking is off; update when a higher version exists; latest when known and not higher;
    # offline when neither the on-chain announced version nor a neighbour version is known (isolated or not connected
    # to the rendezvous), which must not be treated as "already latest".
    if not enabled:
        state = "disabled"
    elif available:
        state = "update"
    elif latest:
        state = "latest"
    else:
        state = "offline"
    return {
        "enabled": bool(enabled),
        "current": current,
        "latest": latest if enabled else "",
        "available": available,
        "state": state,
        "source": source,
        "official_version": official,
        "peer_version": peer,
        "peer_count": int(peer_count or 0),
        "peer_editions": list(peer_editions or [])[:8],
        "download_url": url,
        "notes": str(notes or "")[:2000] if source == "chain" else "",
        "checked_at": int(time.time()),
    }
