"""Version numbers and semantic version comparison.

Build scripts write `version.txt` into the installer; running from source reads the same file."""
from __future__ import annotations

import os
import re

DEFAULT_APP_VERSION = "0.0.2"
VERSION_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "version.txt")
_VERSION_RE = re.compile(r"^(\d{1,6})(?:\.(\d{1,6}))?(?:\.(\d{1,6}))?(?:\.(\d{1,6}))?")


def normalize_version(value) -> str:
    """Accepts only 1-4 numeric segments, ignoring a leading v/V."""
    raw = str(value or "").strip().lower()
    if raw.startswith("v"):
        raw = raw[1:].strip()
    if not raw or len(raw) > 40 or not _VERSION_RE.match(raw):
        return ""
    # Keep only the version core; a suffix like -beta may be displayed but takes no part in comparison.
    m = _VERSION_RE.match(raw)
    parts = [m.group(i) or "0" for i in range(1, 5)]
    # At least two segments, so "2" is not taken as a major version
    if "." not in raw:
        return ""
    return ".".join(str(int(p)) if p else "0" for p in parts[:3]) + (
        raw[m.end():] if m.end() < len(raw) else "")


def version_key(value) -> tuple:
    raw = normalize_version(value)
    if not raw:
        return ()
    core = raw.split("-", 1)[0].split(".")
    nums = []
    for item in core[:3]:
        try:
            nums.append(int(item))
        except Exception:
            nums.append(0)
    while len(nums) < 3:
        nums.append(0)
    # A release outranks a pre-release with the same number
    return tuple(nums) + (1 if "-" not in raw else 0,)


def is_newer(candidate, current) -> bool:
    a, b = version_key(candidate), version_key(current)
    return bool(a and a > b)


def max_version(*values) -> str:
    best = ""
    for value in values:
        v = normalize_version(value)
        if v and (not best or version_key(v) > version_key(best)):
            best = v
    return best


def _read_version() -> str:
    env = normalize_version(os.environ.get("CHAINCHAT_VERSION", ""))
    if env:
        return env
    try:
        with open(VERSION_FILE, "r", encoding="utf-8") as f:
            value = normalize_version(f.read())
        if value:
            return value
    except Exception:
        pass
    return DEFAULT_APP_VERSION


APP_VERSION = _read_version()
