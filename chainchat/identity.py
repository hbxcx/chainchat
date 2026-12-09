"""Identity, certificates, multiple passphrase slots, encrypted state storage, entry management"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import threading
import time
from typing import Dict, List, Optional

from . import atrest as AR
from .chain import b64d, b64e, make_tx
from .crypto import (aead_decrypt, aead_encrypt, derive_identity, derive_master,
                     master_candidates,
                     rand_bytes, sha256)

CERT_AAD = "chainchat-cert|{}|{}"
# User-level AAD template for the chain-snapshot backup key/snapshot embedded in the certificate (bound to user_id + cert_epoch).
# Note: do not confuse it with the fixed AAD constant BACKUP_AAD(bytes) for the whole-bundle state backup below,
# or it gets shadowed and _backup_aad() calls .format() on bytes, raising and silently breaking snapshot restore.
BACKUP_KEY_AAD_TEMPLATE = "chainchat-backup|{}"
# Export certificate bundle: whole-bundle ChaCha20-Poly1305 encrypted binary ciphertext, password always from slot 1.
BUNDLE_MAGIC = b"CCRT1"
BUNDLE_AAD = b"chainchat-cert-bundle|v1"
BUNDLE_SALT_LEN = 16
# State backup bundle: whole-bundle password-encrypted binary ciphertext (certificate + chain snapshot + local chat state)
BACKUP_MAGIC = b"CCBK1"
BACKUP_AAD = b"chainchat-state-backup|v1"
BACKUP_SALT_LEN = 16
# After too many consecutive wrong import passphrases, destroy the locally saved certificate and chat state to stop brute force
IMPORT_MAX_FAILS = 5
# Sign-in failure throttling: lock after too many failures in the window; lock duration backs off exponentially per repeat
LOGIN_MAX_FAILS = 5
LOGIN_FAIL_WINDOW = 300          # Failure counting window (seconds)
LOGIN_LOCK_BASE = 60             # First lock duration (seconds)
LOGIN_LOCK_MAX = 300            # Maximum lock duration (seconds)
PW_MIN_LEN = 8
PW_MAX_LEN = 256


def validate_passphrase_strength(pw: str) -> None:
    """Sign-in passphrase strength: at least 8 and at most 256 characters, containing both letters and digits."""
    if not isinstance(pw, str) or len(pw.strip()) < PW_MIN_LEN:
        raise IdentityError(f"Passphrase must be at least {PW_MIN_LEN} characters")
    if len(pw) > PW_MAX_LEN:
        raise IdentityError(f"Passphrase must be at most {PW_MAX_LEN} characters")
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        raise IdentityError("Passphrase must contain at least one letter and one digit")


def _bundle_key(password: str, salt: bytes) -> bytes:
    from .crypto import pbkdf2_master
    return pbkdf2_master(password, salt, 32)


def encrypt_cert_bundle(cert: dict, slot1_password: str) -> bytes:
    """Encrypt the full certificate object into a binary certificate bundle (ciphertext + random salt + AEAD tag)."""
    salt = rand_bytes(BUNDLE_SALT_LEN)
    key = _bundle_key(str(slot1_password), salt)
    raw = json.dumps(cert, ensure_ascii=False).encode("utf-8")
    blob = aead_encrypt(key, raw, BUNDLE_AAD)
    return BUNDLE_MAGIC + salt + blob


def decrypt_cert_bundle(data: bytes, password: str) -> dict:
    """Decrypt a binary certificate bundle; the passphrase is slot 1\'s passphrase."""
    if not data or not data.startswith(BUNDLE_MAGIC):
        raise IdentityError("Invalid certificate bundle")
    rest = data[len(BUNDLE_MAGIC):]
    salt, blob = rest[:BUNDLE_SALT_LEN], rest[BUNDLE_SALT_LEN:]
    if len(salt) != BUNDLE_SALT_LEN or not blob:
        raise IdentityError("Invalid certificate bundle")
    key = _bundle_key(str(password or ""), salt)
    try:
        raw = aead_decrypt(key, blob, BUNDLE_AAD)
    except Exception:
        raise IdentityError("Wrong passphrase for slot 1, or the certificate "
                            "bundle is corrupted")
    try:
        cert = json.loads(raw.decode("utf-8"))
    except Exception:
        raise IdentityError("Certificate content is incomplete")
    if not isinstance(cert, dict):
        raise IdentityError("Certificate must be an object")
    return cert


def encrypt_state_bundle(payload: dict, password: str) -> bytes:
    """Encrypt the whole state backup object into a binary backup bundle (random salt + AEAD tag)."""
    from .crypto import pbkdf2_master
    salt = rand_bytes(BACKUP_SALT_LEN)
    key = pbkdf2_master(str(password or ""), salt, 32)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    blob = aead_encrypt(key, raw, BACKUP_AAD)
    return BACKUP_MAGIC + salt + blob


def decrypt_state_bundle(data: bytes, password: str) -> dict:
    """Decrypt a binary state backup bundle; the passphrase is the backup passphrase set at export time."""
    from .crypto import pbkdf2_master
    if not data or not data.startswith(BACKUP_MAGIC):
        raise IdentityError("Invalid state backup file")
    rest = data[len(BACKUP_MAGIC):]
    salt, blob = rest[:BACKUP_SALT_LEN], rest[BACKUP_SALT_LEN:]
    if len(salt) != BACKUP_SALT_LEN or not blob:
        raise IdentityError("Invalid state backup file")
    key = pbkdf2_master(str(password or ""), salt, 32)
    try:
        raw = aead_decrypt(key, blob, BACKUP_AAD)
    except Exception:
        raise IdentityError("Wrong backup passphrase, or the backup bundle "
                            "is corrupted")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        raise IdentityError("Backup content is incomplete")
    if not isinstance(payload, dict):
        raise IdentityError("Backup must be an object")
    return payload


def _aad(user_id: str, slot: int) -> bytes:
    return CERT_AAD.format(user_id, slot).encode()


def _backup_aad(user_id: str, cert_epoch: str = "") -> bytes:
    """Bind the certificate epoch into the backup key/snapshot AAD, so tampering with the epoch makes old snapshots undecryptable."""
    base = BACKUP_KEY_AAD_TEMPLATE.format(user_id)
    epoch = str(cert_epoch or "").strip()
    if epoch:
        base += f"|epoch|{epoch}"
    return base.encode()


def level_from_exp(exp: float, base: int, growth: float) -> int:
    lv, need, total = 1, float(base), float(base)
    while exp >= total and lv < 200:
        lv += 1
        need *= growth
        total += need
    return lv


def level_progress(exp: float, base: int, growth: float) -> dict:
    lv, need, total = 1, float(base), float(base)
    prev_total = 0.0
    while exp >= total and lv < 200:
        lv += 1
        prev_total = total
        need *= growth
        total += need
    cur = exp - prev_total
    return {"level": lv, "cur": round(cur, 1), "need": round(total - prev_total, 1),
            "percent": round(min(100.0, cur / max(1.0, total - prev_total) * 100), 1)}


class IdentityError(Exception):
    def __init__(self, message="", expired: bool = False):
        super().__init__(message)
        self.expired = expired


def default_state(user_id: str, slot: int, nickname: str = "") -> dict:
    return {
        "user_id": user_id,
        "slot": slot,
        "profile": {
            "nickname": nickname or user_id,
            "signature": "No bio yet.",
            "avatar": "◈",
            "region": "",
            "gender": "Private",
        },
        "friends": {},          # uid -> {alias, since}
        "blocked": [],
        "requests": {},         # uid -> ts
        "messages": {},         # peer/group -> [msg]
        "groups": {},
        "files": {},            # fid -> {name,size,chunks,key_meta}
        "coins": 0.0,
        "exp": 0.0,
        "online_seconds": 0,
        "last_seen": int(time.time()),
        "revoked": False,
        # Sign-out clears the current passphrase slot's chat/session state by default; users can keep it in settings
        "prefs": {"clear_on_logout": True},
    }


class EntryManager:
    """Entry (node address) stored strictly encrypted, refreshed periodically and expired entries cleaned"""

    def __init__(self, data_dir: str, p2p_port: int,
                 key: Optional[bytes] = None):
        self.dir = os.path.join(data_dir, "entry")
        os.makedirs(self.dir, exist_ok=True)
        self.p2p_port = p2p_port
        self.entry_file = os.path.join(self.dir, "entries.enc")
        self.key_file = os.path.join(self.dir, ".entry_key")
        self._env_key = key
        self.key = self._load_key()

    def _load_key(self) -> bytes:
        if os.path.exists(self.key_file):
            try:
                with open(self.key_file, "rb") as f:
                    raw = f.read()
                if AR.is_encrypted(raw):
                    k = AR.unseal(self._env_key, raw, b"entry_key")
                    if len(k) == 32:
                        return k
                elif len(raw) == 32:
                    # Legacy plaintext key: convert to ciphertext at once
                    AR.write_bytes(self._env_key, self.key_file, raw, b"entry_key")
                    return raw
            except Exception:
                pass
        k = rand_bytes(32)
        AR.write_bytes(self._env_key, self.key_file, k, b"entry_key")
        return k

    def save_entries(self, entries: List[dict], ttl: int) -> None:
        now = int(time.time())
        cleaned = []
        for e in entries:
            ts = int(e.get("ts", now))
            if now - ts <= ttl:
                cleaned.append({"addr": e["addr"], "ts": ts, "ttl": ttl})
        blob = aead_encrypt(self.key, json.dumps(cleaned).encode(), b"entry-v1")
        with open(self.entry_file, "wb") as f:
            f.write(blob)

    def load_entries(self, ttl: int) -> List[dict]:
        if not os.path.exists(self.entry_file):
            return []
        try:
            with open(self.entry_file, "rb") as f:
                blob = f.read()
            data = json.loads(aead_decrypt(self.key, blob, b"entry-v1"))
            now = int(time.time())
            return [e for e in data if now - int(e.get("ts", 0)) <= ttl]
        except Exception:
            return []

    def add_peer_entry(self, addr: str, ttl: int) -> None:
        entries = self.load_entries(ttl)
        if not any(e["addr"] == addr for e in entries):
            entries.append({"addr": addr, "ts": int(time.time())})
        self.save_entries(entries[-64:], ttl)


class AccountManager:
    """Account and multi-passphrase slot management"""

    SESSION_IDLE_TTL = 30 * 60   # Sessions expire after 30 minutes idle by default; the effective value comes from the backend parameter session_idle_sec
    SESSION_MAX = 200            # Hard in-process session cap; beyond it the least recently active session is evicted

    def __init__(self, data_dir: str, chain, get_settings, node=None,
                 key: Optional[bytes] = None):
        self.data_dir = data_dir
        self._key = key
        self.entry_dir = os.path.join(data_dir, "entry")
        self.state_dir = os.path.join(data_dir, "state")
        self.cert_dir = os.path.join(self.entry_dir, "certs")
        self.cert_epoch_file = os.path.join(self.entry_dir, "cert_epoch")
        self.import_attempts_file = os.path.join(self.entry_dir, "import_attempts.json")
        self.pending_backup_file = os.path.join(self.entry_dir, "pending_backup.json")
        os.makedirs(self.state_dir, exist_ok=True)
        os.makedirs(self.cert_dir, exist_ok=True)
        self.cert_epoch = self._load_cert_epoch()
        self._import_attempts = self._load_import_attempts()
        self.pending_states: Dict[str, dict] = self._load_pending_backup()
        self.chain = chain
        self.get_settings = get_settings
        self.node = node
        self.sessions: Dict[str, dict] = {}
        # Idle exemption hook, injected by Core: returning True means this device is serving as a node/relay,
        # so the session is never destroyed for idleness and only a manual sign-out ends it.
        self.idle_guard = None
        self.lock = threading.RLock()
        # Sign-in failure throttling (in memory: counts reset on restart, existing accounts unaffected)
        self._login_fails: Dict[str, list] = {}
        self._login_locked_until: Dict[str, float] = {}
        self._login_lock_streak: Dict[str, int] = {}

    def _warn(self, *args) -> None:
        """Fallback logging for critical-path exceptions: the node log ring first, console when no node exists."""
        msg = " ".join(str(a) for a in args)
        try:
            if self.node is not None and hasattr(self.node, "log"):
                self.node.log(msg)
            else:
                print(f"[identity] {msg}", flush=True)
        except Exception:
            pass

    # ---------------- Sign-in throttling ----------------
    def _throttle_check(self, user_id: str) -> None:
        until = self._login_locked_until.get(user_id, 0.0)
        now = time.time()
        if until > now:
            secs = int(until - now) + 1
            raise IdentityError(
                f"Too many failed attempts. Please try again in {secs}s.")

    def _throttle_fail(self, user_id: str) -> None:
        now = time.time()
        fails = [t for t in self._login_fails.get(user_id, [])
                 if now - t < LOGIN_FAIL_WINDOW]
        fails.append(now)
        self._login_fails[user_id] = fails
        if len(fails) >= LOGIN_MAX_FAILS:
            streak = self._login_lock_streak.get(user_id, 0) + 1
            self._login_lock_streak[user_id] = streak
            lock = min(LOGIN_LOCK_MAX, LOGIN_LOCK_BASE * (2 ** (streak - 1)))
            self._login_locked_until[user_id] = now + lock
            self._login_fails[user_id] = []

    def _throttle_reset(self, user_id: str) -> None:
        self._login_fails.pop(user_id, None)
        self._login_locked_until.pop(user_id, None)
        self._login_lock_streak.pop(user_id, None)

    # ---------------- Certificates ----------------
    def _load_cert_epoch(self) -> str:
        """Local certificate epoch. Only an administrator \"data initialisation\" rotates it.

        No such file = local data was never initialised, so an old certificate may restore the chain after reinstall;
        once rotated, old certificates (including external .ccert copies) are all invalid.
        """
        return AR.load_text(self._key, self.cert_epoch_file, b"cert_epoch", "")

    def _load_import_attempts(self) -> dict:
        data = AR.load_json(self._key, self.import_attempts_file,
                            b"import_attempts", None)
        return data if isinstance(data, dict) else {}

    def _save_import_attempts(self) -> None:
        AR.save_json(self._key, self.import_attempts_file, b"import_attempts",
                     self._import_attempts)

    # ---------------- State backup bundle (state waiting to be restored) ----------------
    def _load_pending_backup(self) -> dict:
        data = AR.load_json(self._key, self.pending_backup_file,
                            b"pending_backup", None)
        return data if isinstance(data, dict) else {}

    def _save_pending_backup(self) -> None:
        try:
            AR.save_json(self._key, self.pending_backup_file, b"pending_backup",
                         self.pending_states)
        except Exception:
            pass

    def _take_pending_state(self, user_id: str, slot: int) -> Optional[dict]:
        with self.lock:
            buckets = self.pending_states.get(user_id)
            if not isinstance(buckets, dict):
                return None
            state = buckets.pop(str(slot), None)
            if not buckets:
                self.pending_states.pop(user_id, None)
            self._save_pending_backup()
            return state if isinstance(state, dict) else None

    def _discard_pending(self, user_id: str, slot: int) -> None:
        with self.lock:
            buckets = self.pending_states.get(user_id)
            if not isinstance(buckets, dict):
                return
            buckets.pop(str(slot), None)
            if not buckets:
                self.pending_states.pop(user_id, None)
            self._save_pending_backup()

    def export_state_bundle(self, sess: dict, password: str,
                            network_id: str = "") -> bytes:
        """Whole-bundle encrypted export: certificate + chain snapshot + current slot\'s chat state."""
        pw = str(password or "")
        if len(pw) < 6 or len(pw) > 256:
            raise IdentityError("Backup passphrase must be 6-256 characters")
        user_id = sess["user_id"]
        cert = self.load_cert(user_id)
        payload = {
            "v": 1,
            "user_id": user_id,
            "slot": int(sess.get("slot", 1)),
            "role": self.chain.registry.get(user_id, {}).get("role", "user"),
            "cert": cert,
            "chain": self.chain.snapshot(),
            "state": sess.get("state") or {},
            "network_id": str(network_id or ""),
            "ts": int(time.time()),
        }
        return encrypt_state_bundle(payload, pw)

    def import_state_bundle(self, data: bytes, password: str) -> dict:
        """Decrypt a backup bundle and land it locally: certificate (when the epoch is valid), empty chain snapshot; chat state held until sign-in."""
        payload = decrypt_state_bundle(data, password)
        user_id = str(payload.get("user_id") or "")
        if not user_id:
            raise IdentityError("Backup content is incomplete")
        state = payload.get("state")
        if not isinstance(state, dict):
            raise IdentityError("Backup contains no local state")
        cert = payload.get("cert")
        if isinstance(cert, dict) and cert.get("slots") and self.cert_epoch_valid(cert):
            try:
                self.guard_stale_cert(cert)
            except IdentityError:
                cert = None
            if cert is not None:
                self.save_cert(cert)
        snap = payload.get("chain")
        if isinstance(snap, dict) and self.chain.height <= 1:
            try:
                self.chain.restore_snapshot(snap)
            except Exception as e:
                self._warn("state bundle snapshot restore failed", str(e))
                pass
        slot = int(payload.get("slot", 1) or 1)
        # When this device already has state for that slot, the backup's chat state does not overwrite it (including the decoy view after an active clear)
        if not os.path.exists(self.state_path(user_id, slot)):
            with self.lock:
                self.pending_states.setdefault(user_id, {})[str(slot)] = state
                self._save_pending_backup()
        return {"user_id": user_id, "slot": slot,
                "messages": len(state.get("messages") or {}),
                "height": int((payload.get("chain") or {}).get("height", 0) or 0)}

    def _wipe_local_on_lockout(self) -> None:
        """Passphrase limit exceeded: clear all local encrypted state and saved certificates, and drop local sessions."""
        for name in os.listdir(self.state_dir):
            if name.endswith(".enc"):
                try:
                    os.remove(os.path.join(self.state_dir, name))
                except OSError:
                    pass
        for name in os.listdir(self.cert_dir):
            if name.endswith(".ccert"):
                try:
                    os.remove(os.path.join(self.cert_dir, name))
                except OSError:
                    pass
        self.pending_states = {}
        try:
            os.remove(self.pending_backup_file)
        except OSError:
            pass
        self.sessions.clear()

    def rotate_cert_epoch(self) -> str:
        """Called on data initialisation: invalidate every certificate this device issued before."""
        os.makedirs(self.entry_dir, exist_ok=True)
        os.makedirs(self.entry_dir, exist_ok=True)
        epoch = rand_bytes(16).hex()
        AR.save_text(self._key, self.cert_epoch_file, b"cert_epoch", epoch)
        self.cert_epoch = epoch
        return epoch

    def cert_epoch_valid(self, cert: dict) -> bool:
        """After local initialisation, neither old certificates nor old external copies can sign in."""
        if not self.cert_epoch:
            return True
        return str((cert or {}).get("cert_epoch") or "") == self.cert_epoch

    def cert_path(self, user_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_\-]", "_", user_id)
        return os.path.join(self.cert_dir, f"{safe}.ccert")

    def build_cert(self, user_id: str, salt: bytes, slots: List[dict],
                   entries: List[dict], role: str = "user") -> dict:
        ttl = int(self.get_settings()["entry_ttl_sec"])
        now = int(time.time())
        cert = {"v": 1, "user_id": user_id, "salt": b64e(salt), "node": self.node.node_id
                if self.node else "", "issued": now, "ttl": ttl, "slots": [],
                "entries": entries, "role": role}
        if self.cert_epoch:
            cert["cert_epoch"] = self.cert_epoch
        for s in slots:
            ident = s["identity"]
            payload = {
                "user_id": user_id,
                "salt": b64e(salt),
                "slot": s["slot"],
                "label": s["label"],
                "entries": entries,
                "issued": now,
                "ttl": ttl,
                "cert_epoch": self.cert_epoch,
            }
            env = aead_encrypt(ident["auth_key"],
                              json.dumps(payload, ensure_ascii=False).encode(),
                              _aad(user_id, s["slot"]))
            cert["slots"].append({"slot": s["slot"], "label": s["label"], "env": b64e(env)})
        # Encrypt the current full chain into the certificate: after reinstall/device change, only the old certificate and passphrase restore identity and management chain
        try:
            snapshot = self.chain.snapshot()
            raw = json.dumps(snapshot, ensure_ascii=False).encode()
            if raw and len(raw) <= 4_000_000:
                backup_key = rand_bytes(32)
                blob = aead_encrypt(backup_key, raw,
                                    _backup_aad(user_id, self.cert_epoch))
                keys = {}
                for s in slots:
                    key_env = aead_encrypt(
                        s["identity"]["auth_key"], backup_key,
                        _backup_aad(user_id, self.cert_epoch) + f"|key|{s['slot']}".encode())
                    keys[str(s["slot"])] = b64e(key_env)
                cert["backup"] = {"v": 1, "blob": b64e(blob), "keys": keys,
                                  "height": int(snapshot.get("height", 0)),
                                  "ts": int(time.time())}
        except Exception as e:
            self._warn("cert backup enrichment failed", str(e))
            pass
        cert["fingerprint"] = sha256(json.dumps(cert, sort_keys=True).encode()).hex()[:32]
        return cert

    def save_cert(self, cert: dict) -> str:
        """Certificates saved locally are always written encrypted (export/migration uses the CCRT1 bundle and is unaffected)."""
        path = self.cert_path(cert["user_id"])
        AR.save_json(self._key, path, b"cert", cert)
        return path

    def load_cert(self, user_id: str) -> Optional[dict]:
        path = self.cert_path(user_id)
        if not os.path.exists(path):
            return None
        cert = AR.load_json(self._key, path, b"cert", None)
        return cert if isinstance(cert, dict) else None

    @staticmethod
    def _pw_rev(cert: Optional[dict]) -> int:
        """Passphrase revision of the certificate: +1 on every passphrase change / slot add.
        Used to refuse importing a bundle exported before the passphrase change, which would
        roll the passphrase back to the old one."""
        try:
            return int((cert or {}).get("pw_rev") or 0)
        except (TypeError, ValueError):
            return 0

    def guard_stale_cert(self, cert: dict) -> None:
        """Stale bundle guard: when the local certificate revision is higher than the incoming
        bundle's, the bundle predates a passphrase change; landing it would revive the old
        passphrase, so refuse. No local certificate for that user (reinstall / new machine) is not blocked."""
        if not isinstance(cert, dict):
            return
        uid = str(cert.get("user_id") or "")
        if not uid:
            return
        local = self.load_cert(uid)
        if not local:
            return
        local_rev = self._pw_rev(local)
        incoming_rev = self._pw_rev(cert)
        if local_rev > incoming_rev:
            raise IdentityError(
                "This certificate bundle predates a passphrase change on this machine; "
                "importing it would roll your passphrase back to the old one (refused). "
                "Export a fresh certificate with the current passphrase instead")

    # ---------------- Asset lead embedded in the certificate ----------------
    def read_cert_asset_leads(self, user_id: str, slot: int) -> list:
        """Read the asset shard lead carried in the certificate; returns an empty list when absent."""
        cert = self.load_cert(user_id)
        if not isinstance(cert, dict):
            return []
        leads = cert.get("asset_leads")
        if not isinstance(leads, dict):
            return []
        rows = leads.get(str(slot))
        if rows is None:
            rows = leads.get(int(slot))
        return rows if isinstance(rows, list) else []

    def write_cert_asset_leads(self, user_id: str, slot: int, rows: list) -> None:
        """Write this slot\'s lead into the local certificate; silently skipped when no certificate exists (before registration)."""
        cert = self.load_cert(user_id)
        if not isinstance(cert, dict):
            return
        leads = cert.get("asset_leads")
        if not isinstance(leads, dict):
            leads = {}
        leads[str(slot)] = rows
        cert["asset_leads"] = leads
        self.save_cert(cert)

    def drop_cert_asset_leads(self, user_id: str, slot: int) -> None:
        """Remove that slot\'s lead from the certificate; silently skipped when the certificate or lead is absent."""
        cert = self.load_cert(user_id)
        if not isinstance(cert, dict):
            return
        leads = cert.get("asset_leads")
        if not isinstance(leads, dict):
            return
        removed = leads.pop(str(slot), None)
        if removed is None:
            leads.pop(int(slot), None)
        if leads:
            cert["asset_leads"] = leads
        else:
            cert.pop("asset_leads", None)
        self.save_cert(cert)

    def has_admin_cert(self) -> bool:
        for name in os.listdir(self.cert_dir):
            if not name.endswith(".ccert"):
                continue
            try:
                c = AR.load_json(self._key, os.path.join(self.cert_dir, name),
                                 b"cert", None)
                if isinstance(c, dict) and c.get("role") == "admin":
                    return True
            except Exception:
                continue
        return False

    def list_certs(self) -> List[dict]:
        out = []
        for name in os.listdir(self.cert_dir):
            if name.endswith(".ccert"):
                try:
                    c = AR.load_json(self._key, os.path.join(self.cert_dir, name),
                                     b"cert", None)
                    if not isinstance(c, dict) or not c.get("user_id"):
                        continue
                    out.append({"user_id": c["user_id"], "slots": len(c.get("slots", [])),
                                "issued": c.get("issued"), "role": c.get("role", "user")})
                except Exception:
                    continue
        return out

    def unlock_cert(self, cert: dict, password: str) -> Optional[dict]:
        """Unlock one slot inside the certificate with a passphrase"""
        try:
            salt = b64d(cert["salt"])
            for s in cert["slots"]:
                slot = int(s["slot"])
                for _kdf, master in master_candidates(password, salt):
                    ident = derive_identity(master, slot)
                    try:
                        plain = aead_decrypt(ident["auth_key"], b64d(s["env"]),
                                             _aad(cert["user_id"], slot))
                    except Exception:
                        continue
                    payload = json.loads(plain)
                    return {"slot": slot, "label": s["label"], "identity": ident,
                            "payload": payload}
        except Exception:
            return None
        return None

    def _password_used_by_other_slot(self, cert: dict, password: str,
                                     exclude_slot: Optional[int] = None) -> bool:
        """Whether the passphrase already belongs to another slot in the certificate (two slots may not share one passphrase)"""
        try:
            salt = b64d(cert["salt"])
            for s in cert.get("slots", []):
                slot = int(s["slot"])
                if exclude_slot is not None and slot == exclude_slot:
                    continue
                for _kdf, master in master_candidates(password, salt):
                    ident = derive_identity(master, slot)
                    try:
                        aead_decrypt(ident["auth_key"], b64d(s["env"]),
                                     _aad(cert["user_id"], slot))
                        return True
                    except Exception:
                        continue
        except Exception:
            return False
        return False

    # ---------------- Registration ----------------
    def register(self, user_id: str, passwords: List[dict], profile: dict,
                 role: str = "user", created_by_admin: bool = False) -> dict:
        st = self.get_settings()
        max_pw = int(st["max_passwords"])

        # ---- Input type narrowing: malformed JSON returns a clear error before writing the chain ----
        if not isinstance(user_id, str):
            raise IdentityError("User ID must be a string")
        user_id = user_id.strip()
        if not isinstance(passwords, list) or not passwords:
            raise IdentityError("At least one passphrase is required")
        if len(passwords) > max_pw:
            raise IdentityError(f"This system allows at most {max_pw} passphrases")
        if not isinstance(profile, dict):
            profile = {}

        _id_low = user_id.lower()
        if any(str(w).lower() in _id_low
               for w in (st.get("register_filter_keywords") or []) if str(w).strip()):
            raise IdentityError("The user ID contains a filtered keyword")
        if role == "user" and not re.fullmatch(st["user_id_regex"], user_id):
            raise IdentityError("User ID may contain only letters, digits, underscores and hyphens, 3-24 characters")
        if role == "admin":
            if user_id != st["admin_id"]:
                raise IdentityError(f"The administrator ID must be {st['admin_id']} and unique across the system")
            admin_users = [u for u in self.chain.registry.values() if u.get("role") == "admin"]
            if admin_users:
                raise IdentityError("An administrator is already initialized; only one administrator ID is allowed")

        # ---- Passphrase slot and strength validation ----
        slots: List[dict] = []
        seen_pw = set()
        seen_slot = set()
        for item in passwords:
            if not isinstance(item, dict):
                raise IdentityError("Passphrase slot must be an object")
            pw = item.get("password", "")
            if not isinstance(pw, str):
                raise IdentityError("Passphrase must be a string")
            validate_passphrase_strength(pw)
            if pw in seen_pw:
                raise IdentityError("Passphrases must be unique; each slot needs a different passphrase")
            seen_pw.add(pw)
            try:
                slot = int(item.get("slot", len(slots) + 1))
            except (TypeError, ValueError):
                raise IdentityError("Passphrase slot must be a number")
            if not (1 <= slot <= max_pw):
                raise IdentityError(f"Passphrase slot must be between 1 and {max_pw}")
            if slot in seen_slot:
                raise IdentityError("Passphrase slots must not repeat")
            seen_slot.add(slot)
            slots.append({"slot": slot, "label": str(item.get("label", f"Slot {slot}")),
                          "password": pw})
        slots.sort(key=lambda x: x["slot"])

        # ---- Re-check under the lock, so concurrent requests cannot both pass and write the chain twice ----
        with self.lock:
            if user_id in self.chain.registry and not created_by_admin:
                raise IdentityError("That user ID already exists")

            salt = rand_bytes(16)
            slot_defs: List[dict] = []
            for s in slots:
                ident = derive_identity(derive_master(s["password"], salt), s["slot"])
                slot_defs.append({"slot": s["slot"], "label": s["label"], "identity": ident})

            primary = slot_defs[0]["identity"]
            register_tx = make_tx(
                "register", user_id,
                {"user_id": user_id, "ed_pub": b64e(primary["ed_pub"]),
                 "x_pub": b64e(primary["x_pub"]), "slot_count": len(slot_defs),
                 "slot_keys": [{"slot": s["slot"], "ed_pub": b64e(s["identity"]["ed_pub"]),
                                "x_pub": b64e(s["identity"]["x_pub"])} for s in slot_defs],
                 "profile": profile, "role": role},
                primary["ed_seed"], slot=slot_defs[0]["slot"])
            if not self.chain.add_tx(register_tx):
                raise IdentityError("The registration transaction could not be written to the local chain")
            self.chain.mine()
            if self.node:
                self.node.broadcast_tx(register_tx)
            # Generate the certificate after writing the chain; the certificate carries the latest chain snapshot
            cert = self.build_cert(user_id, salt, slot_defs, [], role=role)
            self.save_cert(cert)

            state = default_state(user_id, slot_defs[0]["slot"], profile.get("nickname", ""))
            state["profile"].update(profile)
            self.write_state(user_id, slot_defs[0]["slot"], state, primary["data_key"])
            return {"cert": cert, "slot": slot_defs[0]["slot"], "state": state,
                    "identity": primary}

    def _cert_backup_key(self, cert: dict, unlocked: dict) -> Optional[bytes]:
        """Unlock the certificate\'s chain-snapshot backup key with the current slot"""
        try:
            b = cert.get("backup") or {}
            env = (b.get("keys") or {}).get(str(unlocked["slot"]))
            if not env:
                return None
            aad = (_backup_aad(cert["user_id"], cert.get("cert_epoch"))
                   + f"|key|{unlocked['slot']}".encode())
            return aead_decrypt(unlocked["identity"]["auth_key"], b64d(env), aad)
        except Exception:
            return None

    def restore_chain_from_cert(self, cert: dict, unlocked: dict) -> bool:
        """When the certificate carries a chain snapshot, restore the chain after reinstall/device change; only handles an empty local chain"""
        if self.chain.height > 1:
            return False
        key = self._cert_backup_key(cert, unlocked)
        if not key:
            return False
        try:
            blob = b64d((cert.get("backup") or {}).get("blob", ""))
            raw = aead_decrypt(key, blob,
                               _backup_aad(cert["user_id"], cert.get("cert_epoch")))
            snap = json.loads(raw)
        except Exception:
            return False
        return self.chain.restore_snapshot(snap)

    def revive_account_from_cert(self, cert: dict, unlocked: dict) -> bool:
        """Fallback for old certificates without a snapshot: rebuild the account on an empty chain with the certificate-derived identity, so the certificate stays valid"""
        user_id = cert.get("user_id", "")
        if not user_id or user_id in self.chain.registry:
            return False
        st = self.get_settings()
        role = cert.get("role") if cert.get("role") in ("admin", "user") else "user"
        if role == "admin" and user_id != st["admin_id"]:
            role = "user"
        if role == "user" and not re.fullmatch(st["user_id_regex"], user_id):
            return False
        ident = unlocked["identity"]
        slot = int(unlocked["slot"])
        profile = {"nickname": cert.get("nickname") or user_id, "avatar": "◈"}
        tx = make_tx("register", user_id,
                     {"user_id": user_id, "ed_pub": b64e(ident["ed_pub"]),
                      "x_pub": b64e(ident["x_pub"]),
                      "slot_count": max(1, len(cert.get("slots", []))),
                      "slot_keys": [{"slot": slot, "ed_pub": b64e(ident["ed_pub"]),
                                     "x_pub": b64e(ident["x_pub"])}],
                      "profile": profile, "role": role},
                     ident["ed_seed"], slot=slot)
        if not self.chain.add_tx(tx):
            return False
        self.chain.mine()
        if self.node:
            try:
                self.node.broadcast_tx(tx)
            except Exception:
                pass
        return user_id in self.chain.registry

    # ---------------- Sign-in ----------------
    def login(self, user_id: str, password: str, cert: Optional[dict] = None) -> dict:
        cert = cert or self.load_cert(user_id)
        if not cert:
            raise IdentityError("No certificate found; import a certificate first")
        if not self.cert_epoch_valid(cert):
            raise IdentityError("This certificate was revoked by a local data reset; use a certificate generated after the reset")
        self._throttle_check(user_id)
        unlocked = self.unlock_cert(cert, password)
        if not unlocked:
            self._throttle_fail(user_id)
            raise IdentityError("Incorrect passphrase, or it does not match any slot")
        self._throttle_reset(user_id)
        if self.cert_epoch:
            # The epoch lives in both the certificate plaintext and the encrypted slot: editing only the outer epoch cannot bypass invalidation
            if str(unlocked.get("payload", {}).get("cert_epoch") or "") != \
                    str(cert.get("cert_epoch") or ""):
                raise IdentityError("Certificate integrity check failed: generation mismatch; the file may have been tampered with")
        slot = unlocked["slot"]
        ident = unlocked["identity"]
        st = self.get_settings()
        user = self.chain.registry.get(user_id)
        restored_chain = False
        if not user:
            # Try the chain snapshot inside the certificate first (restores administrator and friendships after reinstall/device change)
            restored_chain = self.restore_chain_from_cert(cert, unlocked)
            user = self.chain.registry.get(user_id)
            if not user:
                # Old certificates without a snapshot: rebuild the account on an empty chain with the certificate identity, so old certificates stay valid
                self.revive_account_from_cert(cert, unlocked)
                user = self.chain.registry.get(user_id)
        if not user:
            raise IdentityError("The user is not on-chain and the certificate cannot rebuild the account")
        if user.get("revoked"):
            raise IdentityError("That account has been revoked")
        if slot > int(st["max_passwords"]):
            raise IdentityError("This passphrase slot is not allowed on this system")

        # Third passphrase: self-destruct
        if slot >= 3 and st["slot3_self_destruct"]:
            try:
                tx = make_tx("revoke", user_id, {"reason": "self-destruct"},
                             ident["ed_seed"], slot=slot)
                if self.chain.add_tx(tx):
                    self.chain.mine()
                    if self.node:
                        self.node.broadcast_tx(tx)
            except Exception:
                pass
            self.self_destruct(user_id)
            return {"self_destructed": True, "slot": slot}

        # Second passphrase: decoy view. Clears every local record of the first passphrase (state files, shards,
        # offline mailbox backlog and online sessions); the decoy slot keeps no history either and starts as a fresh empty view.
        fresh_decoy = bool(slot == 2 and st["slot2_wipes_slot1"])
        if fresh_decoy:
            self.purge_slot(user_id, 1)
            self.purge_slot(user_id, 2)
            self._discard_pending(user_id, 1)
            self._discard_pending(user_id, 2)
            self._clear_mailbox(user_id)
            self._mark_wipe(user_id)
            # Wipe all local personal data: chat state, address book, mailbox backlog, shards, clear watermarks,
            # import records and pending backups. Certificates and the certificate epoch are kept, otherwise the decoy view
            # could never return to the primary view with the original certificate and passphrase; chain, network code and node identity stay too.
            self._wipe_personal_files()
            for t, s in list(self.sessions.items()):
                if s["user_id"] == user_id and s["slot"] in (1, 2):
                    self.sessions.pop(t, None)

        # Chat state held after importing a state backup bundle: written back only when this device has no state for that slot,
        # and existing local state (including the decoy view after an active clear) is never overwritten by the backup.
        if fresh_decoy:
            local_state = None
        else:
            local_state = self.read_state(user_id, slot, ident["data_key"])
            if local_state is None:
                pending = self._take_pending_state(user_id, slot)
                if pending is not None:
                    self.write_state(user_id, slot, pending, ident["data_key"])
                    local_state = pending
            else:
                self._discard_pending(user_id, slot)
        state = local_state
        recovered = False
        if state is None:
            recovered_state = None
            if not fresh_decoy and getattr(self, "recover_fn", None):
                recovered_state = self.recover_fn(user_id, slot, ident["data_key"])
            if recovered_state:
                state = recovered_state
                recovered = True
            else:
                state = default_state(user_id, slot, user.get("profile", {}).get("nickname", ""))
                state["profile"].update(user.get("profile", {}))
        # EXP ledger: even when local state still exists (for example an empty shell written back after a clear),
        # the higher EXP can be restored from on-chain asset shards; chat history and coins are untouched.
        if not fresh_decoy and getattr(self, "asset_merge_fn", None):
            try:
                state = self.asset_merge_fn(user_id, slot, state,
                                            ident["data_key"]) or state
            except Exception as e:
                self._warn("asset merge failed", user_id, str(e))
                pass
        # Backfill friends/blocklist from the chain (distributed relations); the decoy slot keeps an independent empty view
        if slot == 1:
            self.sync_from_chain(state)

        # Balance lower bound: older versions could write negative coins into local state (the on-chain ledger only records
        # transfer flows), so sign-in clamps it to at least 0 and writes it back, keeping the UI consistent.
        try:
            bal = float(state.get("coins") or 0)
        except (TypeError, ValueError):
            bal = 0.0
        if bal < 0:
            state["coins"] = 0.0
            try:
                self.write_state(user_id, slot, state, ident["data_key"])
            except Exception as e:
                self._warn("coin clamp state persist failed", user_id, str(e))
                pass

        token = secrets.token_urlsafe(24)
        with self.lock:
            # Keep multi-device/multi-slot sessions of the same account; memory is bounded by the idle TTL and the hard cap.
            # Hard cap: beyond it the least recently active session is evicted
            if len(self.sessions) >= self.SESSION_MAX:
                oldest = sorted(self.sessions.items(),
                                key=lambda kv: int(kv[1].get("last_active") or 0))
                for t, _ in oldest[:len(self.sessions) - self.SESSION_MAX + 1]:
                    self.sessions.pop(t, None)
            self.sessions[token] = {
                "user_id": user_id, "slot": slot, "label": unlocked["label"],
                "identity": ident, "state": state, "token": token,
                "login_ts": int(time.time()), "last_active": int(time.time()),
                "alive_ts": int(time.time()),
                "recovered": recovered,
            }
        state["last_seen"] = int(time.time())
        return {"token": token, "state": state, "slot": slot,
                "label": unlocked["label"], "user": user, "recovered": recovered,
                "chain_restored": restored_chain}

    def logout(self, token: str) -> dict:
        with self.lock:
            sess = self.sessions.pop(token, None)
        if not sess:
            return {"cleared": False}
        state = sess["state"]
        prefs = state.setdefault("prefs", {})
        clear = bool(prefs.get("clear_on_logout", True))
        if clear:
            # Clear on sign-out: besides deleting the local state files, also destroy neighbour/local hosted shards of that slot,
            # purge the offline mailbox backlog, drop pending import backups and record the clear watermark;
            # otherwise the next sign-in without local state restores full state from shards, old chat history included,
            # or the mailbox re-delivers old envelopes - "old messages come back after sign-out".
            self.purge_slot(sess["user_id"], sess["slot"], drop_remote=True)
            self._clear_mailbox(sess["user_id"])
            self._discard_pending(sess["user_id"], sess["slot"])
            self._mark_wipe(sess["user_id"])
            # Also delete the local identity certificate: the next sign-in must import a certificate (or backup bundle),
            # never entering with just ID + passphrase using a leftover local certificate.
            self._clear_cert(sess["user_id"])
        else:
            self.write_state(sess["user_id"], sess["slot"], state,
                             sess["identity"]["data_key"])
        return {"cleared": clear}

    def clear_all_on_close(self) -> int:
        """Cleanup on app close: every active session is cleared as with \"sign out\".

        The desktop shell closing its window only sends a termination signal to the backend, without logout, so state files
        and certificates survive and old messages reappear on reopen. Clear them all here and return the number cleared.
        """
        cleared = 0
        for token in list(self.sessions.keys()):
            try:
                if self.logout(token).get("cleared"):
                    cleared += 1
            except Exception:
                continue
        return cleared

    def session_idle_ttl(self) -> int:
        """Session idle expiry seconds: backend-adjustable (session_idle_sec), default 1800, clamped to 300-86400."""
        try:
            v = int(self.get_settings().get("session_idle_sec") or self.SESSION_IDLE_TTL)
        except (TypeError, ValueError, AttributeError):
            return self.SESSION_IDLE_TTL
        return max(300, min(86400, v))

    def _idle_exempt(self) -> bool:
        """Exempt from idle destruction while this device serves as node/relay (hook injected by Core)."""
        fn = getattr(self, "idle_guard", None)
        if not fn:
            return False
        try:
            return bool(fn())
        except Exception:
            return False

    def session(self, token: str, touch_active: bool = True) -> Optional[dict]:
        now = int(time.time())
        with self.lock:
            sess = self.sessions.get(token)
            if not sess:
                return None
            if now - int(sess.get("last_active") or 0) > self.session_idle_ttl():
                if self._idle_exempt():
                    # Devices that turned on node/relay serve continuously and are not kicked for idling: activity renewal still applies.
                    sess["last_active"] = now
                    sess["alive_ts"] = now
                    return sess
                # Idle expiry = "sign out" with the same rules as manual sign-out: the session is destroyed and the account's
                # clear_on_logout rule deletes the local certificate, so the next entry must import a certificate again,
                # never using just ID + passphrase with a leftover local certificate. Chat state files are kept (like a lock screen:
                # re-import the same certificate + passphrase to decrypt and restore), without purge_slot style destruction.
                uid = sess.get("user_id")
                clear = bool((sess.get("state") or {}).get("prefs", {})
                             .get("clear_on_logout", True))
                self.sessions.pop(token, None)
                if clear and uid:
                    for t, other in list(self.sessions.items()):
                        if other.get("user_id") == uid:
                            self.sessions.pop(t, None)
                    self._clear_cert(uid)
                return None
            # Light read-only polling (profile/messages/online list) only renews the alive_ts liveness signal,
            # not last_active; otherwise background polling while the UI is open keeps sessions alive forever and idle TTL never fires.
            if touch_active:
                sess["last_active"] = now
            sess["alive_ts"] = now
            return sess

    # ---------------- State access ----------------
    def state_path(self, user_id: str, slot: int) -> str:
        safe = re.sub(r"[^A-Za-z0-9_\-]", "_", user_id)
        return os.path.join(self.state_dir, f"{safe}.{slot}.enc")

    def write_state(self, user_id: str, slot: int, state: dict, data_key: bytes) -> None:
        if not self.get_settings().get("test_mode", True):
            return  # Production mode: never persist any user data
        plain = json.dumps(state, ensure_ascii=False).encode()
        blob = aead_encrypt(data_key, plain, f"state|{user_id}|{slot}".encode())
        path = self.state_path(user_id, slot)
        os.makedirs(self.state_dir, exist_ok=True)
        with open(path, "wb") as f:
            f.write(blob)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def read_state(self, user_id: str, slot: int, data_key: bytes) -> Optional[dict]:
        path = self.state_path(user_id, slot)
        if not os.path.exists(path):
            return None
        try:
            with open(path, "rb") as f:
                blob = f.read()
            return json.loads(aead_decrypt(data_key, blob, f"state|{user_id}|{slot}".encode()))
        except Exception:
            return None

    def purge_slot(self, user_id: str, slot: int,
                   drop_remote: bool = True) -> None:
        path = self.state_path(user_id, slot)
        if os.path.exists(path):
            os.remove(path)
        # With drop_remote=False (normal sign-out) only local plaintext is cleared; neighbour-hosted encrypted shards
        # are the backup for reinstall/device change and must be kept, or state cannot be restored across nodes after sign-out.
        # Only active destruction such as self-destruct or decoy slot clear broadcasts deletion of neighbour copies.
        if drop_remote and self.node:
            self.node.drop_shard_prefix(f"{user_id}:{slot}:")

    def _wipe_personal_files(self) -> None:
        """Clear local personal data (keeping chain, network code, mainnet description and node identity).

        Called on decoy slot (second passphrase) sign-in: delete every personal trace left locally and clear the
        matching in-memory structures too, so the next write does not recreate the files.
        """
        try:
            AR.wipe(self.data_dir, "personal")
        except Exception:
            pass
        self._import_attempts = {}
        self.pending_states = {}
        node = self.node
        if not node:
            return
        for name in ("mailbox", "shards", "shard_meta", "rep_archive"):
            try:
                cur = getattr(node, name, None)
                if isinstance(cur, dict):
                    cur.clear()
            except Exception:
                pass
        # The address book key file was deleted; recreate EntryManager and write the new encrypted key file
        core = getattr(node, "core", None)
        try:
            entries = EntryManager(self.data_dir, node.p2p_port, key=self._key)
            if core is not None:
                core.entries = entries
            node.entry_manager = entries
        except Exception:
            pass

    def _clear_mailbox(self, user_id: str) -> None:
        """Clear queued envelopes for that user in the local offline mailbox, so decoy slot messages never flow back through the mailbox."""
        if not self.node:
            return
        box = getattr(self.node, "mailbox", None)
        if not isinstance(box, dict):
            return
        for key in [k for k in box if k == user_id or
                    str(k).startswith(user_id + "@")]:
            box.pop(key, None)
        try:
            self.node.save_mailbox()
        except Exception:
            pass

    def _mark_wipe(self, user_id: str) -> None:
        """Record an account-level clear watermark: older envelopes are dropped after restart/re-sign-in."""
        if self.node:
            try:
                self.node.mark_wipe("u", user_id)
            except Exception:
                pass

    def _clear_cert(self, user_id: str) -> None:
        """Delete the persisted local identity certificate; failures are silent and never block sign-out."""
        try:
            cert = self.cert_path(user_id)
            if os.path.exists(cert):
                os.remove(cert)
        except Exception:
            pass

    def self_destruct(self, user_id: str) -> None:
        """Self-destruct: delete all local slot data and certificates, and announce revocation on the chain"""
        for slot in (1, 2, 3):
            self.purge_slot(user_id, slot)
        cert = self.cert_path(user_id)
        if os.path.exists(cert):
            os.remove(cert)
        for token, sess in list(self.sessions.items()):
            if sess["user_id"] == user_id:
                self.sessions.pop(token, None)
        self._mark_wipe(user_id)
        if self.node:
            self.node.announce_revoke(user_id)
        # Third passphrase: delete the chain, network code, mainnet description, node identity and local master key together,
        # letting Core rebuild an empty chain and empty network, so nothing decryptable remains on this device.
        core = getattr(self.node, "core", None)
        if core is not None and hasattr(core, "erase_local_data"):
            try:
                core.erase_local_data()
                return
            except Exception as e:
                self._warn("erase local data failed", str(e))
                pass
        try:
            AR.wipe(self.data_dir, "all")
        except Exception as e:
            self._warn("local wipe failed", str(e))
            pass

    def sync_from_chain(self, state: dict) -> None:
        uid = state["user_id"]
        st = self.chain.state
        friends = st.get("friends", {}).get(uid, {})
        # Same-network friends follow on-chain state: once a peer deletes/accepts, the local poll removes or adds them at once.
        # Cross-network friends (uid@networkcode) live only in the local encrypted session state and must not be pruned by same-network chain sync.
        for f in list(state.get("friends", {})):
            if "@" not in f and f not in friends:
                state["friends"].pop(f, None)
        for f, meta in friends.items():
            if f not in state["friends"] and f not in state.get("blocked", []):
                state["friends"][f] = {"since": meta.get("since", int(time.time()))}
        blocked = st.get("blocked", {}).get(uid, [])
        state["blocked"] = list(sorted(set(blocked)))
        for f in state["blocked"]:
            state["friends"].pop(f, None)
        chain_requests = st.get("requests", {}).get(uid, {})
        for req in list(state.get("requests", {})):
            if "@" not in req and req not in chain_requests and req in state.get("friends", {}):
                state["requests"].pop(req, None)
        for req_from in chain_requests:
            state.setdefault("requests", {}).setdefault(req_from, int(time.time()))
        for out in list(state.get("outgoing_requests", {})):
            if out in state.get("friends", {}):
                state["outgoing_requests"].pop(out, None)
        groups = st.get("groups", {})
        hidden = set(state.get("groups_hidden") or [])
        for g in groups.values():
            # Owner disband (on-chain group_disband) applies to everyone: removed on the local sync too,
            # and recorded in groups_hidden so the old group_create record does not bring it back.
            if g.get("disbanded"):
                gid = g["gid"]
                state.setdefault("groups", {}).pop(gid, None)
                state.setdefault("messages", {}).pop(gid, None)
                state.setdefault("unread", {}).pop(gid, None)
                if gid not in hidden:
                    hidden.add(gid)
                    state.setdefault("groups_hidden", []).append(gid)
                continue
            # Groups deleted locally are recorded in groups_hidden: the on-chain group_create record remains,
            # but sync no longer restores them, so "deleted then back after re-sign-in" cannot happen.
            if g["gid"] in hidden:
                continue
            if uid in g["members"]:
                state["groups"].setdefault(g["gid"], {
                    "name": g["name"], "members": g["members"],
                    "owner": g["owner"], "topic": g.get("topic", ""),
                })

    def change_password(self, user_id: str, old_password: str, new_password: str,
                        slot: Optional[int] = None) -> dict:
        cert = self.load_cert(user_id)
        if not cert:
            raise IdentityError("Certificate does not exist")
        unlocked = self.unlock_cert(cert, old_password)
        if not unlocked:
            raise IdentityError("Current passphrase is incorrect")
        target_slot = slot or unlocked["slot"]
        if target_slot != unlocked["slot"]:
            raise IdentityError("You can only change the passphrase of the current slot")
        validate_passphrase_strength(new_password)
        if self._password_used_by_other_slot(cert, new_password,
                                             exclude_slot=target_slot):
            raise IdentityError("The new passphrase cannot match another slot")
        salt = b64d(cert["salt"])
        new_ident = derive_identity(derive_master(new_password, salt), target_slot)
        # Read state with the old key, write back with the new key
        old_state = self.read_state(user_id, target_slot, unlocked["identity"]["data_key"])
        if old_state is None:
            sess = next((s for s in self.sessions.values()
                         if s["user_id"] == user_id and s["slot"] == target_slot), None)
            old_state = sess["state"] if sess else None
        payload = dict(unlocked["payload"])
        env = aead_encrypt(new_ident["auth_key"],
                           json.dumps(payload, ensure_ascii=False).encode(),
                           _aad(user_id, target_slot))
        for s in cert["slots"]:
            if int(s["slot"]) == target_slot:
                s["env"] = b64e(env)
        if cert.get("backup"):
            try:
                key = self._cert_backup_key(cert, unlocked)
                if key:
                    aad = (_backup_aad(user_id, cert.get("cert_epoch"))
                           + f"|key|{target_slot}".encode())
                    cert["backup"].setdefault("keys", {})[str(target_slot)] = b64e(
                        aead_encrypt(new_ident["auth_key"], key, aad))
            except Exception as e:
                self._warn("backup key re-encrypt failed", str(e))
                pass
        cert["pw_rev"] = self._pw_rev(cert) + 1
        self.save_cert(cert)
        if old_state is not None:
            self.write_state(user_id, target_slot, old_state, new_ident["data_key"])
            # Update the session currently in use
            for s in self.sessions.values():
                if s["user_id"] == user_id and s["slot"] == target_slot:
                    s["identity"] = new_ident
        # Force a re-login after a passphrase change: drop every local session of this
        # account at once so the old token stops working and the client must go back to
        # the sign-in page and log in with the new passphrase.
        for tok in [t for t, s in self.sessions.items()
                    if s.get("user_id") == user_id]:
            self.sessions.pop(tok, None)
        return {"ok": True, "slot": target_slot, "relogin": True}

    def add_password_slot(self, user_id: str, current_password: str,
                          new_password: str, label: str = "") -> dict:
        st = self.get_settings()
        cert = self.load_cert(user_id)
        if not cert:
            raise IdentityError("Certificate does not exist")
        unlocked = self.unlock_cert(cert, current_password)
        if not unlocked:
            raise IdentityError("Current passphrase is incorrect")
        if len(cert["slots"]) >= int(st["max_passwords"]):
            raise IdentityError(f"The system limit is {st['max_passwords']} passphrases; no more can be added")
        used = {int(s["slot"]) for s in cert["slots"]}
        slot = next((i for i in range(1, int(st["max_passwords"]) + 1) if i not in used), None)
        if slot is None:
            raise IdentityError("No free passphrase slot")
        validate_passphrase_strength(new_password)
        if self._password_used_by_other_slot(cert, new_password):
            raise IdentityError("The new passphrase cannot match an existing slot")
        salt = b64d(cert["salt"])
        ident = derive_identity(derive_master(new_password, salt), slot)
        payload = dict(unlocked["payload"], slot=slot, label=label or f"Slot {slot}")
        env = aead_encrypt(ident["auth_key"],
                           json.dumps(payload, ensure_ascii=False).encode(),
                           _aad(user_id, slot))
        cert["slots"].append({"slot": slot, "label": payload["label"], "env": b64e(env)})
        if cert.get("backup"):
            try:
                key = self._cert_backup_key(cert, unlocked)
                if key:
                    aad = (_backup_aad(user_id, cert.get("cert_epoch"))
                           + f"|key|{slot}".encode())
                    cert["backup"].setdefault("keys", {})[str(slot)] = b64e(
                        aead_encrypt(ident["auth_key"], key, aad))
            except Exception as e:
                self._warn("backup key slot encrypt failed", str(e))
                pass
        cert["pw_rev"] = self._pw_rev(cert) + 1
        self.save_cert(cert)
        return {"ok": True, "slot": slot}

    def refresh_cert_backup(self, user_id: str, identity: dict, slot: int) -> None:
        """Export certificate: refresh the chain snapshot inside with the current slot first; old certificates gain a snapshot too"""
        cert = self.load_cert(user_id)
        if not cert:
            return
        try:
            unlocked = {"slot": slot, "identity": identity}
            if cert.get("backup"):
                key = self._cert_backup_key(cert, unlocked)
            else:
                # Old certificate without a backup key: create one for the current slot, usable for reinstall restore after export
                key = rand_bytes(32)
                cert["backup"] = {"v": 1, "blob": "", "keys": {}, "height": 0, "ts": 0}
            if not key:
                return
            aad = (_backup_aad(user_id, cert.get("cert_epoch"))
                   + f"|key|{slot}".encode())
            cert["backup"].setdefault("keys", {})[str(slot)] = b64e(
                aead_encrypt(identity["auth_key"], key, aad))
            snap = self.chain.snapshot()
            raw = json.dumps(snap, ensure_ascii=False).encode()
            if len(raw) > 4_000_000:
                return
            blob = aead_encrypt(key, raw,
                                _backup_aad(user_id, cert.get("cert_epoch")))
            cert["backup"]["blob"] = b64e(blob)
            cert["backup"]["height"] = int(snap.get("height", 0))
            cert["backup"]["ts"] = int(time.time())
            cert["fingerprint"] = sha256(json.dumps(cert, sort_keys=True).encode()).hex()[:32]
            self.save_cert(cert)
        except Exception as e:
            self._warn("cert backup refresh failed", str(e))
            pass

    def _verify_slot1(self, cert: dict, password: str) -> bool:
        """Verify the passphrase unlocks slot 1 of the certificate; certificate bundle export/import always uses slot 1\'s passphrase."""
        unlocked = self.unlock_cert(cert, password)
        return bool(unlocked and int(unlocked.get("slot") or 0) == 1)

    def export_cert_bundle(self, user_id: str, slot1_password: str) -> Optional[bytes]:
        cert = self.load_cert(user_id)
        if not cert:
            return None
        if not self._verify_slot1(cert, slot1_password or ""):
            raise IdentityError("Wrong passphrase for slot 1")
        return encrypt_cert_bundle(cert, slot1_password)

    def import_cert_bundle(self, data: bytes, password: str) -> dict:
        fp = sha256(data or b"").hex()[:16]
        with self.lock:
            entry = dict(self._import_attempts.get(fp) or {})
            if entry.get("locked"):
                raise IdentityError("Too many incorrect certificate passphrase attempts; "
                                    "the locally saved certificate and chat data have "
                                    "been wiped. Please obtain the certificate bundle again")
            # Legacy plaintext JSON certificates: parse the old format when the binary magic does not match.
            if not data.startswith(BUNDLE_MAGIC):
                try:
                    cert = json.loads(data.decode("utf-8"))
                except Exception:
                    raise IdentityError("Invalid certificate format")
            else:
                try:
                    cert = decrypt_cert_bundle(data, password)
                except IdentityError:
                    fails = int(entry.get("fails", 0)) + 1
                    entry["fails"] = fails
                    if fails >= IMPORT_MAX_FAILS:
                        entry["locked"] = True
                        entry["ts"] = int(time.time())
                        self._import_attempts[fp] = entry
                        self._save_import_attempts()
                        self._wipe_local_on_lockout()
                        raise IdentityError(
                            f"Passphrase entered incorrectly {fails} times in a row; "
                            "local certificate and chat data have been wiped")
                    self._import_attempts[fp] = entry
                    self._save_import_attempts()
                    raise IdentityError(
                        f"Wrong passphrase for slot 1 "
                        f"({fails}/{IMPORT_MAX_FAILS} attempts)")
            if not cert.get("user_id") or not cert.get("slots"):
                raise IdentityError("Certificate content is incomplete")
            if not self.cert_epoch_valid(cert):
                raise IdentityError("This certificate was revoked by a local data reset; use a certificate generated after the reset")
            self.guard_stale_cert(cert)
            cert["entries"] = self._refresh_entries(cert.get("entries", []))
            self.save_cert(cert)
            self._import_attempts.pop(fp, None)
            self._save_import_attempts()
            return {"user_id": cert["user_id"], "slots": len(cert["slots"])}

    def _refresh_entries(self, entries: List[dict]) -> List[dict]:
        ttl = int(self.get_settings()["entry_ttl_sec"])
        now = int(time.time())
        live = [{"addr": e["addr"], "ts": now, "ttl": ttl}
                for e in entries if now - int(e.get("ts", 0)) <= ttl]
        if self.node:
            for addr in self.node.peer_addrs():
                if not any(e["addr"] == addr for e in live):
                    live.append({"addr": addr, "ts": now, "ttl": ttl})
        return live[-32:]

    def refresh_all_entries(self) -> int:
        """Refresh entries periodically, clearing expired addresses"""
        count = 0
        for name in os.listdir(self.cert_dir):
            if not name.endswith(".ccert"):
                continue
            path = os.path.join(self.cert_dir, name)
            try:
                cert = AR.load_json(self._key, path, b"cert", None)
                if not isinstance(cert, dict):
                    continue
                cert["entries"] = self._refresh_entries(cert.get("entries", []))
                AR.save_json(self._key, path, b"cert", cert)
                count += 1
            except Exception:
                continue
        return count

    # ---------------- EXP / coins ----------------
    def accrue(self, seconds: int = 60) -> None:
        st = self.get_settings()
        with self.lock:
            for sess in self.sessions.values():
                state = sess["state"]
                if state.get("revoked"):
                    continue
                minutes = seconds / 60.0
                if st["allow_exp"]:
                    state["exp"] = float(state.get("exp", 0)) + \
                        float(st["exp_per_min_online"]) * minutes
                if st["allow_coins"]:
                    delta = float(st["coins_per_min_online"]) * minutes
                    state["coins"] = float(state.get("coins", 0)) + delta
                    if st.get("coin_reward_onchain", True):
                        # Pending settlement earnings: restorable only after they reach the chain
                        state["_unsettled_coins"] = float(
                            state.get("_unsettled_coins", 0) or 0) + delta
                state["online_seconds"] = int(state.get("online_seconds", 0)) + seconds
        # EXP to coins conversion: settled on the full EXP difference
        with self.lock:
            for sess in self.sessions.values():
                state = sess["state"]
                if not st["allow_coins"]:
                    continue
                credited = float(state.get("_exp_credited", 0))
                target = float(state.get("exp", 0)) * float(st["coins_per_exp"])
                if target > credited:
                    diff = target - credited
                    state["coins"] = float(state.get("coins", 0)) + diff
                    state["_exp_credited"] = target
                    if st.get("coin_reward_onchain", True):
                        state["_unsettled_coins"] = float(
                            state.get("_unsettled_coins", 0) or 0) + diff

    def node_uptime_accrue(self, seconds: int = 60) -> None:
        st = self.get_settings()
        if not st["allow_exp"]:
            return
        with self.lock:
            for sess in self.sessions.values():
                sess["state"]["exp"] = float(sess["state"].get("exp", 0)) + \
                    float(st["exp_per_min_node"]) * (seconds / 60.0)

    def wipe_local_user_data(self) -> None:
        """Clear all local non-entry information when signing out in production mode"""
        for d in (self.state_dir,):
            if os.path.isdir(d):
                shutil.rmtree(d, ignore_errors=True)
        os.makedirs(self.state_dir, exist_ok=True)
        if not self.get_settings().get("keep_chain_local", True):
            cf = self.chain.chain_file
            if os.path.exists(cf):
                os.remove(cf)
