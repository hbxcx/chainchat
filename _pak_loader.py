"""Backend source package (pak) in-memory importer.

At build time ``tools/pack_backend.py`` compresses and locally obfuscates every ``.py`` under
``chainchat/`` into a single ``chainchat.pak``; at run time this module registers the pak sources in
``sys.meta_path`` and compiles them in memory, so the installer no longer ships plaintext backend sources.

Notes:
- This is **static obfuscation hardening**: the key ships with the package and does not replace real secrecy;
  private keys/passphrases are derived only in memory and chain/disk data is AEAD ciphertext (see crypto/identity).
- When the pak is missing or damaged ``install`` returns ``False`` and the caller falls back to normal
  ``sys.path`` source import, handy for running from source and debugging.
- Data files (``web/``, ``edition.txt``, ``version.txt``, ``mainnet.json``) stay on disk; imported
  modules locate them through ``__file__``."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import zlib
from importlib.abc import MetaPathFinder
from importlib.util import spec_from_loader

PAK_MAGIC = b"CCPAK1"
PAK_PREFIX = "chainchat"
# Local obfuscation key (static, non-secret); kept in sync with tools/pack_backend.py.
_OBFUSCATION_SEED = b"chainchat-pak-v1:local-obfuscation"


def _derive_key() -> bytes:
    return hashlib.sha256(_OBFUSCATION_SEED).digest()


def _scramble(data: bytes) -> bytes:
    """ Repeated XOR plus rolling shift, combined with outer zlib compression for static obfuscation."""
    key = _derive_key()
    out = bytearray(len(data))
    for i, b in enumerate(data):
        k = key[i % len(key)]
        out[i] = b ^ k ^ ((i & 0x0F) << 2 & 0xFF)
    return bytes(out)


# Compatible alias: the packer uses scramble, the runtime the same logic.
_unscramble = _scramble


def _read_pak(pak_path: str) -> dict:
    raw = open(pak_path, "rb").read()
    if not raw.startswith(PAK_MAGIC):
        raise ValueError("bad pak magic")
    body = _unscramble(raw[len(PAK_MAGIC):])
    body = zlib.decompress(body)
    sources = json.loads(body.decode("utf-8"))
    if not isinstance(sources, dict):
        raise ValueError("bad pak payload")
    return sources


class _PakLoader:
    """Provides ``create_module`` / ``exec_module`` for a single pak module."""

    def __init__(self, fullname: str, source: str, pkg_dir: str, is_package: bool):
        self.fullname = fullname
        self.source = source
        self.pkg_dir = pkg_dir
        self._is_package = is_package

    def create_module(self, spec):
        return None

    def exec_module(self, module) -> None:
        leaf = self.fullname.split(".")[-1]
        module.__file__ = os.path.join(self.pkg_dir, leaf + ".py")
        if self._is_package:
            module.__path__ = [self.pkg_dir]
        code = compile(self.source, "<pak:" + self.fullname + ">", "exec")
        exec(code, module.__dict__)


class _PakFinder(MetaPathFinder):
    def __init__(self, sources: dict, pkg_dir: str, prefix: str):
        self.sources = sources
        self.pkg_dir = pkg_dir
        self.prefix = prefix

    def find_spec(self, fullname, path=None, target=None):
        if fullname != self.prefix and not fullname.startswith(self.prefix + "."):
            return None
        source = self.sources.get(fullname)
        if source is None:
            return None
        is_package = fullname == self.prefix
        loader = _PakLoader(fullname, source, self.pkg_dir, is_package)
        spec = spec_from_loader(fullname, loader)
        if is_package:
            spec.submodule_search_locations = [self.pkg_dir]
        return spec


def install(pak_path: str, pkg_dir: str, prefix: str = PAK_PREFIX) -> bool:
    """Register the pak importer. Returns ``True`` on success, ``False`` when the pak is missing/damaged."""
    if not pak_path or not os.path.isfile(pak_path):
        return False
    try:
        sources = _read_pak(pak_path)
    except Exception:
        return False
    finder = _PakFinder(sources, pkg_dir, prefix)
    sys.meta_path.insert(0, finder)
    return True
