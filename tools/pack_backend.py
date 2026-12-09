#!/usr/bin/env python3
"""Pack the chainchat backend sources into an obfuscated pak for in-memory import.

Usage:
    python3 tools/pack_backend.py <chainchat source dir> <output pak path>

Contents: every ``*.py`` under the directory (including ``__init__.py``); data files
(``web/``, ``*.txt``, ``*.json``) are not in the pak and stay on disk.
Obfuscation format matches the runtime ``_pak_loader.py``."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import zlib

PAK_MAGIC = b"CCPAK1"
PREFIX = "chainchat"
OBFUSCATION_SEED = b"chainchat-pak-v1:local-obfuscation"


def _derive_key() -> bytes:
    return hashlib.sha256(OBFUSCATION_SEED).digest()


def _scramble(data: bytes) -> bytes:
    key = _derive_key()
    out = bytearray(len(data))
    for i, b in enumerate(data):
        k = key[i % len(key)]
        out[i] = b ^ k ^ ((i & 0x0F) << 2 & 0xFF)
    return bytes(out)


def collect_sources(src_dir: str) -> dict:
    sources: dict[str, str] = {}
    for root, _dirs, files in os.walk(src_dir):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            if "__pycache__" in root:
                continue
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, src_dir)
            if rel == "__init__.py":
                dotted = PREFIX
            else:
                dotted = PREFIX + "." + rel[:-3].replace(os.sep, ".")
            with open(path, "r", encoding="utf-8") as f:
                sources[dotted] = f.read()
    if PREFIX not in sources:
        raise SystemExit(f"!! {PREFIX}/__init__.py not found in {src_dir}")
    return sources


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src_dir, out_pak = sys.argv[1], sys.argv[2]
    if not os.path.isdir(src_dir):
        print(f"!! Source directory does not exist: {src_dir}")
        return 2
    sources = collect_sources(src_dir)
    body = zlib.compress(json.dumps(sources, ensure_ascii=False).encode("utf-8"), 9)
    payload = _scramble(body)
    tmp = out_pak + ".tmp"
    with open(tmp, "wb") as f:
        f.write(PAK_MAGIC)
        f.write(payload)
    os.replace(tmp, out_pak)
    size = os.path.getsize(out_pak)
    print(f"pak: {out_pak}  modules={len(sources)}  size={size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
