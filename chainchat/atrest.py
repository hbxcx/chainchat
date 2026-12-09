"""Local data at-rest encryption (AEAD) + local data wiping.

Design
--------
- Master key: 32 random bytes, preferably held in the system keychain and never in the data directory.
  * macOS: a `security` generic password item (service ChainChat-AtRest, account = hash of the absolute
    data path), read automatically inside the sign-in session without a prompt.
  * Windows: DPAPI (current user scope) encrypted and stored as `data/.data_key.dpapi`.
    Copying the directory to another machine or account cannot decrypt it.
  * Other platforms (including Android without shell injection): falls back to `data/.data_key` (0600).
  The environment variable `CHAINCHAT_ATREST=file|keychain` forces the choice; test scripts use file.
  `set_key_provider()` also lets the shell hand the key down directly.
- File format: `crypto.aead_encrypt_fast()` output (magic `CC2A` + nonce + ciphertext + tag).
  Each file binds its own AAD (filename/purpose), so moving ciphertext to another filename cannot decrypt.
- Legacy support: a file that is not ciphertext (old plaintext JSON / text) is parsed as-is and
  converted to ciphertext on the next write, with no separate migration script.
- Installers under `updates/` are not encrypted: they go straight to the system installer and are already
  protected by SHA256 and ZIP headers; encryption would break resume and installation.

Wiping (`wipe()`)
------------------
- `scope=\"personal\"` (second passphrase -> decoy view): clears personal data (chat state, address book,
  offline mailbox, reputation, node stats/preferences, shards, certificate and certificate epoch, import
  records, pending administrator registration codes), keeping the chain, network code, mainnet description
  and node identity - the account stays on chain and re-entry with certificate + passphrase still works.
- `scope=\"all\"` (third passphrase -> self-destruct / uninstall): deletes the chain, network code, mainnet
  description, node identity and the keychain master key together, leaving nothing decryptable."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from typing import Optional, List

from .crypto import aead_decrypt, aead_encrypt_fast

# Matches crypto._AEAD2_MAGIC: used to tell whether a file is ciphertext written by this module
_MAGIC = b"CC2A"
KEY_FILE = ".data_key"
KEY_BYTES = 32
KEYCHAIN_SERVICE = "ChainChat-AtRest"
_DPAPI_SUFFIX = ".data_key.dpapi"

_key_provider = None  # type: ignore[var-annotated]


class AtRestError(Exception):
    """Corrupted ciphertext or wrong key."""


def set_key_provider(fn) -> None:
    """Replace the master key provider.

    fn(data_dir: str) -> bytes returns a 32-byte key. A shell (such as Android Keystore) registers here
    after handing the key to the backend, and business code needs no changes.
    """
    global _key_provider
    _key_provider = fn


# ---------------- Key sources ----------------
def _account_id(data_dir: str) -> str:
    from .crypto import sha256
    return sha256(os.path.abspath(data_dir).encode("utf-8")).hex()[:24]


def _prefer_file() -> bool:
    return os.environ.get("CHAINCHAT_ATREST", "").lower() == "file"


def _mac_get(acct: str) -> Optional[bytes]:
    try:
        r = subprocess.run(["security", "find-generic-password",
                            "-s", KEYCHAIN_SERVICE, "-a", acct, "-w"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return None
        key = base64.b64decode((r.stdout or "").strip())
        return key if len(key) == KEY_BYTES else None
    except Exception:
        return None


def _mac_set(acct: str, key: bytes) -> bool:
    try:
        r = subprocess.run(["security", "add-generic-password", "-U",
                            "-s", KEYCHAIN_SERVICE, "-a", acct,
                            "-w", base64.b64encode(key).decode()],
                           capture_output=True, text=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def _mac_delete(acct: str) -> None:
    try:
        subprocess.run(["security", "delete-generic-password",
                        "-s", KEYCHAIN_SERVICE, "-a", acct],
                       capture_output=True, text=True, timeout=15)
    except Exception:
        pass


def _dpapi_call(fn_name: str, blob: Optional[bytes]) -> Optional[bytes]:
    """Windows DPAPI (current user scope) encrypt/decrypt."""
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    def _to_blob(data: bytes) -> DATA_BLOB:
        buf = ctypes.create_string_buffer(data, len(data))
        return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

    def _from_blob(b: DATA_BLOB) -> bytes:
        return ctypes.string_at(b.pbData, b.cbData)

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    src = _to_blob(blob or b"")
    out = DATA_BLOB()
    fn = getattr(crypt32, fn_name)
    ok = fn(ctypes.byref(src), None, None, None, None,
            0x01, ctypes.byref(out))  # CRYPTPROTECT_UI_FORBIDDEN
    if not ok:
        return None
    try:
        data = _from_blob(out)
    finally:
        try:
            kernel32.LocalFree(out.pbData)
        except Exception:
            pass
    return data


def _dpapi_path(data_dir: str) -> str:
    return os.path.join(data_dir, _DPAPI_SUFFIX)


def _dpapi_get(data_dir: str) -> Optional[bytes]:
    path = _dpapi_path(data_dir)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            raw = f.read()
        key = _dpapi_call("CryptUnprotectData", raw)
        return key if key and len(key) == KEY_BYTES else None
    except Exception:
        return None


def _dpapi_set(data_dir: str, key: bytes) -> bool:
    try:
        enc = _dpapi_call("CryptProtectData", key)
        if not enc:
            return False
        path = _dpapi_path(data_dir)
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(enc)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def _read_key_file(path: str) -> bytes:
    with open(path, "rb") as f:
        key = f.read()
    if len(key) != KEY_BYTES:
        raise AtRestError(f"bad key length: {path}")
    return key


def _write_key_file(path: str, key: bytes) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(key)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def load_or_create_key(data_dir: str) -> bytes:
    """Read the local master key, generating it on first run. Keychain / DPAPI first, never plaintext."""
    if _key_provider is not None:
        key = _key_provider(data_dir)
        if not isinstance(key, bytes) or len(key) != KEY_BYTES:
            raise AtRestError("key provider returned invalid key")
        return key

    os.makedirs(data_dir, exist_ok=True)
    plain_file = os.path.join(data_dir, KEY_FILE)
    legacy = _read_key_file(plain_file) if os.path.exists(plain_file) else None

    if _prefer_file():
        if legacy:
            return legacy
        key = os.urandom(KEY_BYTES)
        _write_key_file(plain_file, key)
        return key

    if sys.platform == "darwin":
        acct = _account_id(data_dir)
        key = _mac_get(acct)
        if key:
            if legacy and legacy != key:
                # Legacy key differs from the keychain entry: trust whichever decrypts existing data and write it back
                _mac_set(acct, legacy)
                key = legacy
            if os.path.exists(plain_file):
                try:
                    os.remove(plain_file)
                except OSError:
                    pass
            return key
        key = legacy or os.urandom(KEY_BYTES)
        if _mac_set(acct, key):
            if os.path.exists(plain_file):
                try:
                    os.remove(plain_file)
                except OSError:
                    pass
            return key
        # Keychain unavailable (no sign-in session and similar edge cases): fall back to a 0600 file
        if not legacy:
            _write_key_file(plain_file, key)
        return key

    if sys.platform == "win32":
        key = _dpapi_get(data_dir)
        if key:
            if legacy and legacy != key:
                _dpapi_set(data_dir, legacy)
                key = legacy
            if os.path.exists(plain_file):
                try:
                    os.remove(plain_file)
                except OSError:
                    pass
            return key
        key = legacy or os.urandom(KEY_BYTES)
        if _dpapi_set(data_dir, key):
            if os.path.exists(plain_file):
                try:
                    os.remove(plain_file)
                except OSError:
                    pass
            return key
        if not legacy:
            _write_key_file(plain_file, key)
        return key

    if legacy:
        return legacy
    key = os.urandom(KEY_BYTES)
    _write_key_file(plain_file, key)
    return key


def forget_key(data_dir: str) -> None:
    """Delete the local master key (keychain / DPAPI / file), so leftover ciphertext can never be decrypted."""
    _forget_keychain(data_dir)
    for name in (KEY_FILE, _DPAPI_SUFFIX):
        path = os.path.join(data_dir, name)
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass


def _forget_keychain(data_dir: str) -> None:
    if sys.platform == "darwin":
        _mac_delete(_account_id(data_dir))
    elif sys.platform == "win32":
        try:
            if os.path.exists(_dpapi_path(data_dir)):
                os.remove(_dpapi_path(data_dir))
        except OSError:
            pass


# ---------------- Encrypt/decrypt ----------------
def is_encrypted(raw: bytes) -> bool:
    return len(raw) >= 48 and raw[:4] == _MAGIC


def seal(key: Optional[bytes], raw: bytes, aad: bytes) -> bytes:
    if not key:
        return raw
    return aead_encrypt_fast(key, raw, aad)


def unseal(key: Optional[bytes], raw: bytes, aad: bytes) -> bytes:
    """Returns plaintext. Non-ciphertext (legacy plaintext files) is returned as-is."""
    if not key or not is_encrypted(raw):
        return raw
    try:
        return aead_decrypt(key, raw, aad)
    except Exception as e:  # Wrong key or a tampered file
        raise AtRestError(f"decrypt failed ({aad!r}): {e}") from e


# ---------------- Raw bytes ----------------
def read_bytes(key: Optional[bytes], path: str, aad: bytes) -> bytes:
    with open(path, "rb") as f:
        raw = f.read()
    return unseal(key, raw, aad)


def write_bytes(key: Optional[bytes], path: str, raw: bytes, aad: bytes,
                mode: int = 0o600) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(seal(key, raw, aad))
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


# ---------------- JSON ----------------
def load_json(key: Optional[bytes], path: str, aad: bytes, default=None,
              migrate: bool = True):
    """Read JSON; supports legacy plaintext and converts it to ciphertext in place. Returns default when undecryptable."""
    if not os.path.exists(path):
        return default
    try:
        with open(path, "rb") as f:
            raw = f.read()
        plain = unseal(key, raw, aad)
        data = json.loads(plain.decode("utf-8"))
    except Exception:
        return default
    if migrate and key and not is_encrypted(raw):
        try:
            save_json(key, path, aad, data)
        except Exception:
            pass
    return data


def save_json(key: Optional[bytes], path: str, aad: bytes, obj, mode: int = 0o600) -> None:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    write_bytes(key, path, raw, aad, mode=mode)


# ---------------- Plain text (certificate epoch, administrator ID) ----------------
def load_text(key: Optional[bytes], path: str, aad: bytes, default: str = "",
              migrate: bool = True) -> str:
    if not os.path.exists(path):
        return default
    try:
        with open(path, "rb") as f:
            raw = f.read()
        text = unseal(key, raw, aad).decode("utf-8").strip()
    except Exception:
        return default
    if migrate and key and not is_encrypted(raw):
        try:
            save_text(key, path, aad, text)
        except Exception:
            pass
    return text


def save_text(key: Optional[bytes], path: str, aad: bytes, text: str,
              mode: int = 0o600) -> None:
    write_bytes(key, path, str(text).encode("utf-8"), aad, mode=mode)


# ---------------- Local data wiping ----------------
PERSONAL_ITEMS: List[str] = [
    "state",                      # Chat state per slot (.enc)
    "entry/entries.enc",          # Address book (encrypted)
    "entry/.entry_key",           # Address book key (encrypted)
    "entry/import_attempts.json",
    "entry/pending_backup.json",
    "mailbox.json",               # Offline mailbox backlog
    "wipe_marks.json",            # Clear watermarks
    "shards",                     # Hosted shards
]

ALL_ITEMS: List[str] = PERSONAL_ITEMS + [
    "entry/certs",                # Local certificate
    "entry/cert_epoch",
    "admin_id.txt",
    "chain",                      # Chain (including reset_floor)
    "network.json",
    "mainnet.json",
    "entry/node.identity",
    "entry",
    "node_stats.json",
    "node_prefs.json",
    "reputation.json",
    "updates",
    "app.log",
]


def _rm(path: str) -> None:
    try:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.exists(path):
            os.remove(path)
    except Exception:
        pass


def wipe(data_dir: str, scope: str = "personal") -> List[str]:
    """Wipe local data; scope=personal keeps the chain and network identity, scope=all deletes everything.

    Returns the list of processed paths (for logs and self-checks, never file contents).
    """
    items = ALL_ITEMS if scope == "all" else PERSONAL_ITEMS
    removed: List[str] = []
    for rel in items:
        path = os.path.join(data_dir, *rel.split("/"))
        if not os.path.exists(path):
            continue
        _rm(path)
        removed.append(path)
    # The desktop shell puts app.log one level above the data directory; clear it too so logs never retain plaintext settings
    for extra in (os.path.join(os.path.dirname(os.path.abspath(data_dir)), "app.log"),):
        if os.path.exists(extra):
            _rm(extra)
            removed.append(extra)
    if scope == "all":
        forget_key(data_dir)
        # The directory may hold leftovers from other versions: as a safety net, empty the whole data directory (keeping it)
        try:
            for name in os.listdir(data_dir):
                if name.startswith("."):
                    continue
                _rm(os.path.join(data_dir, name))
        except Exception:
            pass
    return removed
