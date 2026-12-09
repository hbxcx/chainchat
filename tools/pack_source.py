#!/usr/bin/env python3
"""Collect sources and build the ChainChat-Source archive (UTF-8 entries, fixed timestamps for reproducibility).

Excludes build artefacts, third-party dependencies, local data and legacy docs; the file set follows the historical delivery package.
Usage: python3 tools/pack_source.py [version] [out.zip]"""
from __future__ import annotations

import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Directories included at the top level
INCLUDE_DIRS = ["chainchat", "android", "desktop", "mobile", "tests", "tools"]
# Loose files included at the top level
INCLUDE_FILES = [
    "README.md", "_pak_loader.py", "android_boot.py", "desktop_entry.py",
    "run.py", "mainnet.json", "notarize.sh", "Start.command",
    "build_android.sh", "build_android_edition.sh", "build_app.sh",
    "build_macos_edition.sh", "build_windows.sh", "build_windows_edition.sh",
]
# Excluded directory names (any depth)
EXCLUDE_DIRS = {
    "__pycache__", "node_modules", ".gradle", ".idea", ".vscode",
    ".git", "dist", "data", "screenshots", "build",
}
EXCLUDE_EXT = {".pyc", ".pyo", ".DS_Store"}
FIXED_DATE = (1980, 1, 1, 0, 0, 0)


def _included(rel: str, name: str) -> bool:
    if name in EXCLUDE_DIRS:
        return False
    if os.path.splitext(name)[1] in EXCLUDE_EXT:
        return False
    return True


def collect() -> list[str]:
    files: list[str] = []
    for name in INCLUDE_FILES:
        p = os.path.join(ROOT, name)
        if os.path.isfile(p):
            files.append(name)
    for d in INCLUDE_DIRS:
        base = os.path.join(ROOT, d)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [x for x in dirnames if _included(os.path.join(dirpath, x), x)]
            for fn in filenames:
                if _included(os.path.join(dirpath, fn), fn):
                    rel = os.path.relpath(os.path.join(dirpath, fn), ROOT)
                    files.append(rel)
    return sorted(files)


def main() -> None:
    version = sys.argv[1] if len(sys.argv) > 1 else "1.12.27"
    out = sys.argv[2] if len(sys.argv) > 2 else \
        os.path.join(ROOT, "dist", f"ChainChat-Source-{version}.zip")
    files = collect()
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in files:
            zi = zipfile.ZipInfo(rel, date_time=FIXED_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if rel.endswith((".sh", ".py")) else 0o644
            zi.external_attr = mode << 16
            with open(os.path.join(ROOT, rel), "rb") as f:
                z.writestr(zi, f.read())
    print(f"source: {out}  files={len(files)}")


if __name__ == "__main__":
    main()
