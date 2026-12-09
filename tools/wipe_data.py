#!/usr/bin/env python3
"""Local data cleanup tool: completely removes ChainChat local data before uninstall / device change.

Usage:
    python3 tools/wipe_data.py                 # clean the default data directories of both editions
    python3 tools/wipe_data.py --dry-run       # only list the paths to delete
    python3 tools/wipe_data.py --data-dir DIR  # clean only the given directory

Removes exactly what \"third passphrase self-destruct\" does: chain, network code, mainnet description, node identity,
chat state, certificates, address book, offline mailbox, shards, reputation, node stats/preferences, installers, logs,
and the master key held in the system keychain / DPAPI."""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from chainchat import atrest  # noqa: E402


def default_dirs() -> list:
    home = os.path.expanduser("~")
    out = []
    if sys.platform == "darwin":
        base = os.path.join(home, "Library", "Application Support")
        out = [os.path.join(base, "ChainChat", "data"),
               os.path.join(base, "ChainChat-Public", "data")]
    elif sys.platform == "win32":
        base = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        out = [os.path.join(base, "ChainChat", "data"),
               os.path.join(base, "ChainChat-Public", "data")]
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
        out = [os.path.join(base, "ChainChat", "data"),
               os.path.join(base, "ChainChat-Public", "data")]
    return out


def wipe_one(path: str, dry: bool) -> int:
    if not os.path.exists(path):
        return 0
    if dry:
        print(f"[dry-run] would wipe: {path}")
        return 0
    removed = atrest.wipe(path, "all")
    print(f"wiped {path}: {len(removed)} paths")
    return len(removed)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="", help="Clean only the given data directory")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    targets = [args.data_dir] if args.data_dir else default_dirs()
    total = 0
    for path in targets:
        total += wipe_one(path, args.dry_run)
    if not args.dry_run:
        # Safety net: remove the whole application support directory (nothing needs to be kept at this point)
        for path in targets:
            parent = os.path.dirname(os.path.abspath(path))
            if os.path.basename(parent) in ("ChainChat", "ChainChat-Public") \
                    and os.path.isdir(parent):
                import shutil
                shutil.rmtree(parent, ignore_errors=True)
                print(f"removed dir: {parent}")
    print("done" if total or not args.dry_run else "nothing to clean")


if __name__ == "__main__":
    main()
