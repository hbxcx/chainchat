"""P2P network layer: LAN/internet auto-discovery, encrypted handshake, block sync, message relay,
Shamir shard hosting, file chunk transfer and malicious-node reputation.

Built on plain standard-library sockets: no address ever has to be entered to find peers on the same subnet."""
from __future__ import annotations

import json
import os
import random
import socket
import struct
import tempfile
import threading
import time
import urllib.request
from typing import Callable, Dict, List, Optional

from .crypto import (aead_decrypt, aead_encrypt, aead_encrypt_fast, ed25519_public,
                     ed25519_sign, ed25519_verify, hkdf, rand_bytes, sha256, x25519,
                     x25519_shared)
from .chain import b64d, b64e
from .publicnet import PublicRelay, envelope_fresh
from .version import APP_VERSION, max_version, normalize_version
from . import atrest as AR
from . import edition as ED
from . import settings as S

MAGIC = b"CCP1"
MAX_FRAME = 8 * 1024 * 1024
# When a direct handshake backfills the whole chain, any single application frame above this size is sent as block frames instead,
# so 4G/carrier middleboxes do not drop an oversized frame and reset the peer (the relay side already has prefixing/batching).
CHAIN_CATCHUP_SAFE = 180_000
# Session write timeout: with a half-open or stalled peer, sendall must not block forever, or sign-in, presence broadcasts
# and message sends are all dragged down by one dead connection (on phones this looks like minutes to enter chat).
# The read loop stays blocking (SO_RCVTIMEO is unaffected); the timeout only applies to sends.
SESSION_SEND_TIMEOUT = 8.0


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def _send_frame(sock: socket.socket, obj: dict) -> None:
    raw = json.dumps(obj, ensure_ascii=False).encode()
    if len(raw) > MAX_FRAME:
        raise ValueError("frame too large")
    sock.sendall(MAGIC + struct.pack(">I", len(raw)) + raw)


def _recv_frame(sock: socket.socket) -> dict:
    magic = _recv_exact(sock, 4)
    if magic != MAGIC:
        raise ConnectionError("bad magic")
    size = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if size > MAX_FRAME:
        raise ConnectionError("oversize frame")
    return json.loads(_recv_exact(sock, size).decode())


class Session:
    """Encrypted session on one connection"""

    def __init__(self, sock: socket.socket, key: bytes, remote_id: str, remote_pub: bytes):
        self.sock = sock
        self._apply_send_timeout()
        self.key = key
        self.remote_id = remote_id
        self.remote_pub = remote_pub
        self.send_seq = 0
        self.recv_seq = 0
        self.lock = threading.Lock()
        self.last_seen = time.time()
        self.reputation = 0
        self.frames_in_window = 0
        self.window_start = time.time()
        self.remote_has_admin = False
        self.remote_store_ok = True
        self.remote_free_mb = 0
        self.alive = True
        # Last error reason before disconnecting, for the session-end log to locate churn root causes.
        self.last_error = ""
        # The fast AEAD (v2) is used once the handshake negotiates it; peers on older versions keep v1.
        self.fast_aead = False
        # The peer's known chain height (updated on handshake/block receive/backfill). None means unknown,
        # in which case the whole chain is never pushed; wait for the peer to send get_chain. This prevents
        # pushing the entire chain back to every neighbour on each merge when several LAN clients are online (the peer re-verifies every signature).
        self.remote_height = None

    def _apply_send_timeout(self) -> None:
        """Set a timeout on the send direction only (SO_SNDTIMEO); the read loop keeps blocking recv.

        Note: any later sock.settimeout(None) clears that option, so both places that call
        settimeout(None) after the handshake must call this method again.
        """
        try:
            sec = int(SESSION_SEND_TIMEOUT)
            usec = int((SESSION_SEND_TIMEOUT - sec) * 1_000_000)
            self.sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", sec, usec))
        except Exception:
            pass

    def send(self, obj: dict, block: bool = True) -> bool:
        # With block=False, if another thread is sending on this session (background catch-up holding the lock), return
        # False at once and skip this round, so sign-in/presence broadcasts never queue on the lock and stall HTTP requests.
        if not self.lock.acquire(blocking=block):
            return False
        try:
            try:
                aad = b"frame"
                raw = json.dumps(obj).encode()
                blob = (aead_encrypt_fast(self.key, raw, aad) if self.fast_aead
                        else aead_encrypt(self.key, raw, aad))
                _send_frame(self.sock, {"n": self.send_seq, "ct": b64e(blob)})
                self.send_seq += 1
                return True
            except Exception:
                # Write timeout / connection reset: mark the session dead and wake the read loop blocked in recv,
                # so one dead connection cannot drag down broadcasts, sign-in and sends.
                self.alive = False
                try:
                    self.sock.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                return False
        finally:
            self.lock.release()

    def recv(self) -> Optional[dict]:
        try:
            frame = _recv_frame(self.sock)
            blob = b64d(frame["ct"])
            if frame["n"] != self.recv_seq:
                raise ValueError("sequence mismatch")
            self.recv_seq += 1
            plain = aead_decrypt(self.key, blob, b"frame")
            self.last_seen = time.time()
            # Rate limit: at most 400 frames per minute
            self.frames_in_window += 1
            if time.time() - self.window_start > 60:
                self.frames_in_window = 1
                self.window_start = time.time()
            if self.frames_in_window > 400:
                raise ValueError("rate limit")
            return json.loads(plain.decode())
        except Exception as e:
            self.alive = False
            self.last_error = f"{type(e).__name__}: {e}"
            return None

    def close(self) -> None:
        self.alive = False
        with self.lock:
            try:
                self.sock.close()
            except Exception:
                pass


def _is_private_ipv4(host: str) -> bool:
    """Whether the address is a private/CGNAT/loopback IPv4 unreachable from outside; hostnames and IPv6 return False."""
    h = str(host or "").strip()
    if not h or ":" in h:
        return False
    try:
        octs = [int(x) for x in h.split(".")]
    except ValueError:
        return False  # Hostnames (such as DDNS) are not treated as private
    if len(octs) != 4:
        return False
    a, b = octs[0], octs[1]
    if a in (10, 127) or (a == 169 and b == 254):
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 100 and 64 <= b <= 127:  # Carrier CGNAT ranges
        return True
    return False


class Node:
    def __init__(self, data_dir: str, p2p_port: int, discovery_port: int,
                 get_settings: Callable[[], dict], chain,
                 on_message: Optional[Callable] = None,
                 on_chain: Optional[Callable] = None,
                 on_presence: Optional[Callable] = None,
                 on_control: Optional[Callable] = None,
                 log: Optional[Callable] = None,
                 key: Optional[bytes] = None):
        self.data_dir = data_dir
        # Local data at-rest key (None = plaintext, unit tests only)
        self._key = key
        self.local_only = os.environ.get("CHAINCHAT_LOCAL_ONLY") == "1"
        # Diagnostics: use only the public relay, never loopback/LAN direct, to simulate a cross-NAT network.
        self.relay_only = os.environ.get("CHAINCHAT_RELAY_ONLY") == "1"
        self.local_peer_dir = os.path.join(tempfile.gettempdir(), "chainchat-local-nodes")
        try:
            os.makedirs(self.local_peer_dir, exist_ok=True)
        except Exception:
            pass
        self.entry_dir = os.path.join(data_dir, "entry")
        os.makedirs(self.entry_dir, exist_ok=True)
        self.p2p_port = p2p_port
        self.discovery_port = discovery_port
        self.get_settings = get_settings
        self.chain = chain
        self.on_message = on_message        # Message envelope received
        self.on_chain = on_chain            # Chain changed
        self.on_presence = on_presence      # Peer online list
        self.on_control = on_control        # Control frames such as the network-wide user directory
        self.on_file_reject = None          # Receiver rejected a file (handled by the sender)
        self.on_file_receipt = None         # Receiver saved/received a file receipt (handled by the sender)
        self.log = log or (lambda *a, **k: None)
        self.core = None                    # Injected by Core so the public relay can read local state
        self.public_relay = None
        self.relay_addrs: Dict[str, str] = {}   # Relay node node_id -> host:port
        # Last time an endpoint was announced/confirmed by a neighbour; endpoints that stop appearing are no longer dialled.
        self._relay_addr_seen: Dict[str, float] = {}
        self._relay_lock = threading.Lock()
        # Dial failure backoff: addr -> (next allowed retry time, consecutive failures).
        # A neighbour that has gone offline or closed its port would otherwise redial every 6 seconds, flooding timeout logs.
        self._dial_fail: Dict[str, tuple] = {}
        self._dial_lock = threading.Lock()
        # Short-term resend of outbound envelopes: the public broker is QoS0 without session persistence, so a packet lost
        # in a subscribe gap or jitter is never received. Recent envelopes are kept for 120 seconds and resent via relay after 6 seconds,
        # with receivers de-duplicating by envelope ID so bubbles never repeat.
        self._outbox: Dict[str, tuple] = {}
        self._outbox_lock = threading.Lock()

        # Node identity
        self.key_file = os.path.join(self.entry_dir, "node.identity")
        data = AR.load_json(self._key, self.key_file, b"node_identity", None)
        if isinstance(data, dict) and data.get("ed") and data.get("x"):
            self.ed_seed = b64d(data["ed"])
            self.x_priv = b64d(data["x"])
        else:
            self.ed_seed = rand_bytes(32)
            self.x_priv = rand_bytes(32)
            self._save_identity()
        self.ed_pub = ed25519_public(self.ed_seed)
        self.x_pub = x25519(self.x_priv, b"\x09" + b"\x00" * 31)
        self.node_id = sha256(self.ed_pub).hex()[:16]
        self.sessions: Dict[str, Session] = {}
        self.sessions_lock = threading.RLock()
        self.seen_envelopes: Dict[str, float] = {}
        self.mailbox: Dict[str, List[dict]] = {}
        self.mailbox_file = os.path.join(data_dir, "mailbox.json")
        self._load_mailbox()
        # Clear watermark: timestamp of sign-out wipe / screen clear. Any envelope older than that moment
        # is dropped, so even after a restart with a lost seen table old messages never come back.
        self.wipe_marks: Dict[str, float] = {}
        self.wipe_file = os.path.join(data_dir, "wipe_marks.json")
        self._load_wipe()
        self.shards: Dict[str, bytes] = {}
        self.shard_meta: Dict[str, dict] = {}
        self.shard_dir = os.path.join(data_dir, "shards")
        os.makedirs(self.shard_dir, exist_ok=True)
        self._load_shards()
        self.served_bytes = 0
        self.shard_puts = 0
        self.shard_gets = 0
        self.challenges_passed = 0
        self.challenges_failed = 0
        self.file_store: Dict[str, List[bytes]] = {}
        self.started_at = time.time()
        self.running = False
        self._tcp_sock: Optional[socket.socket] = None
        self._disc_sock: Optional[socket.socket] = None
        self._threads: List[threading.Thread] = []
        self._pend: Dict[str, list] = {}
        self._pend_lock = threading.Lock()
        self.ban_list: Dict[str, float] = {}
        self.bootstrap_extra: List[str] = []
        self.entry_manager = None
        self.peer_admin_seen = False
        self.peer_admin_seen_at = 0.0
        self.peer_versions: Dict[str, dict] = {}
        self._peer_versions_lock = threading.RLock()
        self.network_id_fn = None
        self.network_info_fn = None
        self.catalog_fn = None
        self.on_catalog = None
        self._local_peer_file = os.path.join(self.local_peer_dir, self.node_id + ".json")
        # Persisted reputation profiles: stored per node ID, keeping history and service counts across restarts
        self.rep_file = os.path.join(data_dir, "reputation.json")
        self.rep_archive: Dict[str, dict] = {}
        self._rep_lock = threading.RLock()
        self._rep_dirty = False
        self._rep_last_save = 0.0
        self._load_rep()

    # ---------------- Lifecycle ----------------
    def _network_id(self) -> str:
        fn = getattr(self, "network_id_fn", None)
        try:
            return str(fn() or "") if fn else ""
        except Exception:
            return ""

    def _network_info(self) -> dict:
        fn = getattr(self, "network_info_fn", None)
        try:
            return dict(fn() or {}) if fn else {}
        except Exception:
            return {}

    def _save_identity(self) -> None:
        AR.save_json(self._key, self.key_file, b"node_identity",
                     {"ed": b64e(self.ed_seed), "x": b64e(self.x_priv)})

    # ---------------- Offline mailbox / shard persistence ----------------
    def _load_mailbox(self) -> None:
        data = AR.load_json(self._key, self.mailbox_file, b"mailbox", None)
        if isinstance(data, dict):
            for uid, items in data.items():
                if isinstance(items, list):
                    self.mailbox[str(uid)] = items[-200:]

    def save_mailbox(self) -> None:
        try:
            AR.save_json(self._key, self.mailbox_file, b"mailbox",
                         {k: v[-200:] for k, v in self.mailbox.items()})
        except Exception as e:
            self.log("mailbox persist failed", str(e))
            pass

    def _load_wipe(self) -> None:
        data = AR.load_json(self._key, self.wipe_file, b"wipe_marks", None)
        if isinstance(data, dict):
            self.wipe_marks = {str(k): float(v) for k, v in data.items()
                               if isinstance(v, (int, float))}

    def save_wipe(self) -> None:
        try:
            AR.save_json(self._key, self.wipe_file, b"wipe_marks", self.wipe_marks)
        except Exception as e:
            self.log("wipe marks persist failed", str(e))
            pass

    def mark_wipe(self, scope: str, user: str, peer: Optional[str] = None) -> None:
        """Record a clear watermark. scope=\"u\" is account level (sign-out wipe / self-destruct),
        scope=\"c\" is conversation level (clearing one peer)."""
        if not user:
            return
        key = f"u:{user}" if scope == "u" else f"c:{user}:{peer or ''}"
        self.wipe_marks[key] = time.time()
        self.save_wipe()

    def is_wiped(self, user: str, peer: Optional[str], ts: Optional[float]) -> bool:
        """If the envelope\'s ts is older than the account or conversation clear watermark, treat it as stale and drop it."""
        if ts is None or not user:
            return False
        try:
            ts = float(ts)
        except (TypeError, ValueError):
            return False
        cutoff = self.wipe_marks.get(f"u:{user}")
        if cutoff and ts < cutoff:
            return True
        if peer:
            cutoff = self.wipe_marks.get(f"c:{user}:{peer}")
            if cutoff and ts < cutoff:
                return True
        return False

    def _shard_path(self, sid: str) -> str:
        return os.path.join(self.shard_dir, sha256(sid.encode()).hexdigest() + ".json")

    def _load_shards(self) -> None:
        try:
            for name in os.listdir(self.shard_dir):
                if not name.endswith(".json"):
                    continue
                try:
                    item = AR.load_json(self._key,
                                        os.path.join(self.shard_dir, name),
                                        b"shard", None)
                    if not isinstance(item, dict):
                        continue
                    sid = str(item.get("sid") or "")
                    if not sid or not item.get("blob"):
                        continue
                    self.shards[sid] = b64d(item["blob"])
                    self.shard_meta[sid] = dict(item.get("meta") or {})
                except Exception as e:
                    self.log("shard load failed", name, str(e))
                    continue
        except Exception:
            pass

    def _persist_shard(self, sid: str) -> None:
        try:
            path = self._shard_path(sid)
            AR.save_json(self._key, path, b"shard",
                         {"sid": sid, "blob": b64e(self.shards[sid]),
                          "meta": self.shard_meta.get(sid, {})})
        except Exception as e:
            self.log("shard persist failed", sid, str(e))
            pass

    def _remove_shard_file(self, sid: str) -> None:
        try:
            path = self._shard_path(sid)
            if os.path.exists(path):
                os.remove(path)
        except Exception:
            pass

    def storage_limit_bytes(self) -> int:
        st = self.get_settings()
        if not st.get("node_storage_enabled", True):
            return 0
        try:
            return max(0, int(float(st.get("node_max_storage_mb", 512)) * 1024 * 1024))
        except Exception:
            return 512 * 1024 * 1024

    def storage_bytes(self) -> int:
        return sum(len(x) for x in self.shards.values())

    def _store_capability(self) -> dict:
        """Hosting capability announced to peers: whether hosting is on and the free capacity (MB)."""
        limit = self.storage_limit_bytes()
        free = max(0, limit - self.storage_bytes())
        return {"store_ok": limit > 0, "free_mb": free // 1048576}

    def _update_manifest(self) -> list:
        """Installer manifest published by this device (exchanged in the handshake and upd_sync; the entry count is small).

        Besides hosted shard packages in updates/, carry the administrator\'s public direct-link entries:
        no node holds their bytes, so only the manifest can tell clients \"this package exists, fetch it from
        this direct link\"; otherwise relay-only clients would never see the Android package.
        """
        try:
            core = self.core
            if core is not None:
                files, seen = [], set()
                for f in (core.upd_manifest() or []):
                    n = str(f.get("name") or "")
                    if n and n not in seen:
                        seen.add(n)
                        files.append(f)
                for f in (core.upd_direct_files() or []):
                    n = str(f.get("name") or "")
                    if n and n not in seen:
                        seen.add(n)
                        files.append(f)
                return files[:20]
        except Exception:
            pass
        return []

    def broadcast_upd_sync(self) -> int:
        """Push the local installer manifest to every online neighbour.

        The manifest is exchanged only once at handshake; packages uploaded after coming online are not
        automatically refreshed for established sessions. Push once right after upload and again on the
        maintenance cycle, so neighbours\' update dialogs can show downloadable packages.
        """
        payload = {"t": "upd_sync", "node": self.node_id,
                   "app_version": APP_VERSION, "edition": ED.EDITION,
                   "relay_ep": self._relay_endpoint(),
                   "upd_files": self._update_manifest()}
        n = self._broadcast(payload)
        try:
            if self.public_relay:
                self.public_relay.publish_upd_sync(payload)
        except Exception:
            pass
        return n

    def storage_stats(self) -> dict:
        return {
            "shards_stored": len(self.shards),
            "stored_bytes": self.storage_bytes(),
            "storage_limit_bytes": self.storage_limit_bytes(),
            "served_bytes": int(self.served_bytes),
            "shard_puts": int(self.shard_puts),
            "shard_gets": int(self.shard_gets),
            "challenges_passed": int(self.challenges_passed),
            "challenges_failed": int(self.challenges_failed),
            "storage_enabled": bool(self.get_settings().get("node_storage_enabled", True)),
        }

    def _network_mismatch(self, remote: str) -> bool:
        mine = self._network_id()
        theirs = str(remote or "")
        # When this device has a network code, older nodes without one must still be refused; otherwise the older
        # node sends no network_id and merges the old chain/users straight into the new network.
        return bool(mine and (not theirs or mine != theirs))

    def _mark_peer_admin(self) -> None:
        self.peer_admin_seen = True
        self.peer_admin_seen_at = time.time()

    def network_has_admin(self) -> bool:
        """Whether an administrator exists per this device\'s chain or connected/discovered nodes; the administrator ID is never transmitted."""
        if self.peer_admin_seen:
            return True
        with self.sessions_lock:
            return any(s.alive and getattr(s, "remote_has_admin", False)
                       for s in self.sessions.values())

    def wait_for_initial_discovery(self, timeout: float = 2.0) -> bool:
        """Give LAN discovery/chain sync a brief window at startup, so the initialization entry does not flash up first."""
        deadline = time.time() + max(0.0, timeout)
        first_peer_at = None
        while time.time() < deadline:
            if self.chain.has_admin() or self.network_has_admin():
                return True
            with self.sessions_lock:
                if self.sessions:
                    if first_peer_at is None:
                        first_peer_at = time.time()
                    # Already connected to peers, wait a little longer for chain sync/the administrator marker
                    if time.time() - first_peer_at > 0.7:
                        return self.network_has_admin()
            time.sleep(0.1)
        return self.network_has_admin()

    def start(self) -> None:
        """Bind the port synchronously; a bind failure raises OSError so the UI never comes up without P2P."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", self.p2p_port))
            srv.listen(64)
            srv.settimeout(1.0)
        except Exception:
            srv.close()
            raise
        disc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            disc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                disc.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except Exception:
                pass
            disc.bind(("0.0.0.0", self.discovery_port))
            disc.settimeout(1.0)
        except Exception:
            disc.close()
            srv.close()
            raise
        self._tcp_sock = srv
        self._disc_sock = disc
        self.running = True
        for target in (self._tcp_loop, self._discovery_loop, self._maintenance_loop,
                       self._session_watch_loop, self._bootstrap_connect_once):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)
        # Public rendezvous layer: only a public MQTT broker exchanges ciphertext/public chain, no self-hosted server
        if not self.local_only:
            try:
                self.public_relay = PublicRelay(self)
                self.public_relay.start()
            except Exception as e:
                self.log("Public discovery failed to start", e)

    def stop(self) -> None:
        self.running = False
        self._unpublish_local_presence()
        try:
            if self.public_relay:
                self.public_relay.stop()
        except Exception:
            pass
        self.public_relay = None
        self.save_mailbox()
        self._save_rep()
        with self.sessions_lock:
            for s in self.sessions.values():
                s.close()
            self.sessions.clear()
        for sock in (self._tcp_sock, self._disc_sock):
            try:
                if sock:
                    sock.close()
            except Exception:
                pass
        self._tcp_sock = None
        self._disc_sock = None

    # ---------------- TCP service ----------------
    def _tcp_loop(self) -> None:
        srv = self._tcp_sock
        if srv is None:
            return
        while self.running:
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except Exception:
                continue
            threading.Thread(target=self._server_conn, args=(conn, addr), daemon=True).start()

    def _server_conn(self, conn: socket.socket, addr) -> None:
        def _drop(reason: str) -> None:
            self.log("handshake drop", f"{reason} from {addr}")
            try:
                conn.close()
            except Exception:
                pass

        try:
            conn.settimeout(15)
            hello = _recv_frame(conn)
            if hello.get("t") != "hello":
                _drop("not hello"); return
            if str(hello.get("node") or "") == self.node_id:
                _drop("self connection"); return
            if self._network_mismatch(hello.get("network_id")):
                _drop("network mismatch"); return
            peer_pub = b64d(hello["pub"])
            peer_x = b64d(hello["x"])
            self._record_peer_version(hello.get("node"), hello.get("app_version"),
                                      hello.get("edition"), hello.get("upd_files"))
            self._note_relay(hello.get("node"), hello.get("relay_ep"))
            nonce_b = rand_bytes(16)
            proof = ed25519_sign(self.ed_seed, b64d(hello["nonce"]) + self.ed_pub)
            if bool(hello.get("admin")):
                self._mark_peer_admin()
            _send_frame(conn, {"t": "hello", "node": self.node_id, "pub": b64e(self.ed_pub),
                               "x": b64e(self.x_pub), "nonce": b64e(nonce_b),
                               "proof": b64e(proof), "height": self.chain.height,
                               "admin": self.chain.has_admin(),
                               "network_id": self._network_id(),
                               "relay_ep": self._relay_endpoint(),
                               "app_version": APP_VERSION,
                               "edition": ED.EDITION, "aead2": 1,
                               **self._store_capability(), "upd_files": self._update_manifest()})
            auth = _recv_frame(conn)
            if auth.get("t") != "auth":
                _drop("no auth"); return
            if not ed25519_verify(peer_pub, nonce_b + peer_pub, b64d(auth["proof"])):
                _drop("auth verify failed"); return
            shared = x25519_shared(self.x_priv, peer_x)
            key = hkdf(shared, salt=b64d(hello["nonce"]) + nonce_b, info=b"chainchat-session")
            sess = Session(conn, key, hello["node"], peer_pub)
            sess.fast_aead = bool(hello.get("aead2"))
            sess.remote_has_admin = bool(hello.get("admin"))
            sess.remote_store_ok = bool(hello.get("store_ok", True))
            try:
                sess.remote_free_mb = max(0, int(hello.get("free_mb", 0) or 0))
            except (TypeError, ValueError):
                sess.remote_free_mb = 0
            if not self._register_session(sess, addr):
                return
            conn.settimeout(None)
            # settimeout(None) clears SO_SNDTIMEO, so re-apply the write timeout.
            sess._apply_send_timeout()
            sess.send({"t": "hello_ack", "height": self.chain.height,
                       "tip": self.chain.tip().hash,
                       "genesis": self.chain.blocks[0].hash,
                       "online": len(self.chain.registry),
                       "admin": self.chain.has_admin(),
                       "network_id": self._network_id(),
                       "network_info": self._network_info(),
                       "relay_ep": self._relay_endpoint(),
                       "app_version": APP_VERSION, "edition": ED.EDITION, "aead2": 1,
                       "upd_files": self._update_manifest()})
            self._send_catalog(sess)
            self._flush_mailbox(sess)
            self._session_loop(sess)
        except Exception as e:
            self.log("handshake exception", f"{type(e).__name__}: {e} from {addr}")
            try:
                conn.close()
            except Exception:
                pass

    _DIAL_BACKOFF = (15, 30, 60, 120, 300)

    def _dial_cooling(self, host: str, port: int) -> bool:
        """Whether that endpoint is still in dial failure cooldown (no dialling during cooldown)."""
        key = f"{host}:{port}"
        with self._dial_lock:
            until, _n = self._dial_fail.get(key, (0.0, 0))
        return time.time() < until

    def _dial_failed(self, host: str, port: int) -> int:
        """Record one dial failure, escalate the backoff and return the delay; three failures prune the dead directory endpoint."""
        key = f"{host}:{port}"
        with self._dial_lock:
            until, n = self._dial_fail.get(key, (0.0, 0))
            n += 1
            step = self._DIAL_BACKOFF[min(n, len(self._DIAL_BACKOFF)) - 1]
            self._dial_fail[key] = (time.time() + step, n)
        if n >= 3:
            self._drop_relay_endpoint(host, port)
        return step

    def _dial_ok(self, host: str, port: int) -> None:
        """Dial succeeded; clear that endpoint\'s backoff state."""
        key = f"{host}:{port}"
        with self._dial_lock:
            self._dial_fail.pop(key, None)

    def _local_hosts(self) -> set:
        """All local inbound addresses (loopback / NIC IPv4 / NIC IPv6 / resolved hostname), used to filter self-connections."""
        hosts = {"127.0.0.1", "::1", "0.0.0.0", "localhost"}
        try:
            lan, lan6 = self._lan_addrs()
            if lan:
                hosts.add(lan)
            if lan6:
                hosts.add(lan6)
        except Exception:
            pass
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                hosts.add(info[4][0])
        except Exception:
            pass
        return hosts

    def _dial_reject_reason(self, host: str, port: int, lan_ok: bool) -> Optional[str]:
        """Static pre-dial filter. lan_ok=True is for same-subnet UDP discovery/local multi-instance, allowing private and loopback addresses.

        Returns a rejection reason; None means dialling may be attempted.
        """
        host = str(host or "").strip()
        if not host:
            return "empty"
        try:
            port = int(port)
        except (TypeError, ValueError):
            return "bad-port"
        if host in ("127.0.0.1", "::1", "0.0.0.0", "localhost"):
            # On loopback only other ports of a local multi-instance node may dial; the same port is this device, so skip it.
            if port == self.p2p_port:
                return "self-loopback"
            return None
        if not lan_ok and _is_private_ipv4(host):
            # Private addresses in cross-network entries (directory/relay announcements/bootstrap nodes) are undialable; do not waste a handshake.
            return "private"
        if host in self._local_hosts() and port == self.p2p_port:
            return "self"
        if ":" in host and not S.valid_advertise_host(host):
            return "bad-ipv6"
        return None

    def _drop_relay_endpoint(self, host: str, port: int) -> None:
        """Prune dead directory endpoints after repeated failures, so the maintenance cycle does not redial them forever."""
        ep = f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"
        with self._relay_lock:
            for k, addr in list(self.relay_addrs.items()):
                if addr == ep:
                    self.relay_addrs.pop(k, None)
                    self._relay_addr_seen.pop(k, None)

    def connect(self, host: str, port: int, lan_ok: bool = False) -> Optional[Session]:
        if self.relay_only and host in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
            return None
        reason = self._dial_reject_reason(host, port, lan_ok)
        if reason:
            return None
        if self._dial_cooling(host, port):
            return None
        node_id = f"{host}:{port}"
        with self.sessions_lock:
            existing = self.sessions.get(node_id)
            if existing and existing.alive:
                return existing
        try:
            sock = socket.create_connection((host, port), timeout=5)
            sock.settimeout(12)
            nonce_a = rand_bytes(16)
            _send_frame(sock, {"t": "hello", "node": self.node_id, "pub": b64e(self.ed_pub),
                               "x": b64e(self.x_pub), "nonce": b64e(nonce_a),
                               "admin": self.chain.has_admin(),
                               "network_id": self._network_id(),
                               "relay_ep": self._relay_endpoint(),
                               "app_version": APP_VERSION,
                               "edition": ED.EDITION, "aead2": 1,
                               **self._store_capability(), "upd_files": self._update_manifest()})
            reply = _recv_frame(sock)
            if reply.get("t") != "hello":
                self.log("connect drop", f"not hello {host}:{port}")
                sock.close(); return None
            if str(reply.get("node") or "") == self.node_id:
                self.log("connect drop", f"self connection {host}:{port}")
                sock.close(); return None
            if self._network_mismatch(reply.get("network_id")):
                self.log("connect drop", f"network mismatch {host}:{port}")
                sock.close(); return None
            peer_pub = b64d(reply["pub"])
            peer_x = b64d(reply["x"])
            nonce_b = b64d(reply["nonce"])
            self._record_peer_version(reply.get("node"), reply.get("app_version"),
                                      reply.get("edition"), reply.get("upd_files"))
            self._note_relay(reply.get("node"), reply.get("relay_ep"))
            for ep in (reply.get("relays") or []):
                self._note_relay_addr(ep)
            if not ed25519_verify(peer_pub, nonce_a + peer_pub, b64d(reply["proof"])):
                self.log("connect drop", f"auth verify failed {host}:{port}")
                sock.close(); return None
            proof = ed25519_sign(self.ed_seed, nonce_b + self.ed_pub)
            _send_frame(sock, {"t": "auth", "proof": b64e(proof)})
            shared = x25519_shared(self.x_priv, peer_x)
            key = hkdf(shared, salt=nonce_a + nonce_b, info=b"chainchat-session")
            sess = Session(sock, key, reply["node"], peer_pub)
            sess.fast_aead = bool(reply.get("aead2"))
            sess.remote_has_admin = bool(reply.get("admin"))
            sess.remote_store_ok = bool(reply.get("store_ok", True))
            try:
                sess.remote_free_mb = max(0, int(reply.get("free_mb", 0) or 0))
            except (TypeError, ValueError):
                sess.remote_free_mb = 0
            if sess.remote_has_admin:
                self._mark_peer_admin()
            if not self._register_session(sess, (host, port)):
                return None
            self._dial_ok(host, port)
            sock.settimeout(None)
            # settimeout(None) clears SO_SNDTIMEO, so re-apply the write timeout.
            sess._apply_send_timeout()
            threading.Thread(target=self._session_loop, args=(sess,), daemon=True).start()
            # Exchange chain height after the handshake
            sess.send({"t": "hello_ack", "height": self.chain.height,
                       "tip": self.chain.tip().hash,
                       "genesis": self.chain.blocks[0].hash,
                       "online": len(self.chain.registry),
                       "admin": self.chain.has_admin(),
                       "network_id": self._network_id(),
                       "network_info": self._network_info(),
                       "relay_ep": self._relay_endpoint(),
                       "app_version": APP_VERSION, "edition": ED.EDITION, "aead2": 1,
                       "upd_files": self._update_manifest()})
            self._send_catalog(sess)
            self._flush_mailbox(sess)
            return sess
        except Exception as e:
            step = self._dial_failed(host, port)
            self.log("connect exception",
                     f"{type(e).__name__}: {e} {host}:{port} (unreachable, retry in {step}s)")
            return None

    def _register_session(self, sess: Session, addr) -> bool:
        key = f"{addr[0]}:{addr[1]}"
        with self.sessions_lock:
            # The same node is often discovered from several addresses (LAN IP and 127.0.0.1),
            # so de-duplicate by node ID and avoid several duplicate sessions per broadcast.
            for old_key, old in list(self.sessions.items()):
                if old is not sess and old.alive and old.remote_id == sess.remote_id:
                    sess.close()
                    return False
            old = self.sessions.get(key)
            if old and old is not sess:
                old.close()
            self.sessions[key] = sess
        with self._rep_lock:
            sess.reputation = int(self.rep_archive.get(sess.remote_id, {})
                                   .get("rep", 0) or 0)
        if self.entry_manager:
            if addr[0] not in ("127.0.0.1", "::1"):
                self.entry_manager.add_peer_entry(key,
                                                  int(self.get_settings()["entry_ttl_sec"]))
        self.log(f"peer connected {key} id={sess.remote_id}")
        return True

    def _session_loop(self, sess: Session) -> None:
        while self.running and sess.alive:
            msg = sess.recv()
            if msg is None:
                break
            try:
                self._handle(sess, msg)
            except Exception as e:
                sess.reputation -= 2
                self.log("handle error", e)
        sess.close()
        self._flush_session_rep(sess)
        with self.sessions_lock:
            for k, v in list(self.sessions.items()):
                if v is sess:
                    self.sessions.pop(k, None)
        reason = sess.last_error or "closed by peer"
        self.log(f"peer disconnected {sess.remote_id}: {reason}")

    def _session_watch_loop(self) -> None:
        """Direct-session keepalive and half-open cleanup.

        The read loop blocks in recv with no read timeout: when a link is silently dropped by a middlebox after
        a NAT change or network switch, recv never returns and the session stays alive=True, so the peer
        shows as online forever (worse to detect than a half-open relay link).
        Reconcile by last_seen (refreshed on every frame): after 60s silence send one keepalive;
        after 120s the peer is really gone and the session is dropped.
        """
        while self.running:
            time.sleep(20)
            now = time.time()
            try:
                with self.sessions_lock:
                    rows = [(k, v) for k, v in self.sessions.items() if v.alive]
            except Exception:
                continue
            for _key, sess in rows:
                try:
                    quiet = now - float(sess.last_seen or 0)
                except Exception:
                    continue
                if quiet > 120:
                    sess.last_error = "keepalive timeout"
                    sess.close()
                    continue
                if quiet > 60:
                    sess.send({"t": "keepalive"})

    def _send_catalog(self, sess: Session) -> None:
        try:
            networks: List[dict] = []
            fn = getattr(self, "catalog_fn", None)
            if fn:
                networks = list(fn() or [])
            if not networks:
                info = self._network_info()
                if info:
                    networks = [info]
            if networks:
                sess.send({"t": "catalog", "networks": networks,
                           "relays": self._relay_list()})
        except Exception:
            pass

    def _flush_mailbox(self, sess: Session) -> None:
        """After the handshake, backfill the offline envelopes this device was holding to the new neighbour.
        The envelopes are already end-to-end encrypted; delivery is confirmed only after the recipient decrypts."""
        try:
            envs, seen = [], set()
            for items in self.mailbox.values():
                for env in list(items)[-20:]:
                    eid = env.get("id")
                    if eid and eid not in seen:
                        seen.add(eid)
                        envs.append(env)
            for env in envs[-200:]:
                sess.send({"t": "envelope", "envelope": env})
        except Exception:
            pass

    # ---------------- Protocol handling ----------------
    def _note_peer_height(self, sess: Session, height) -> None:
        """Record the peer\'s known chain height; None means unknown (do not push the whole chain then)."""
        if height is None:
            return
        try:
            h = int(height)
        except (TypeError, ValueError):
            return
        if h < 0:
            return
        cur = getattr(sess, "remote_height", None)
        if cur is None or h > cur:
            sess.remote_height = h

    def _send_chain_catchup(self, sess: Session, start_index: int = 0) -> bool:
        """Backfill this device\'s chain to the peer.

        Small chains (<= CHAIN_CATCHUP_SAFE) keep the single chain frame, unchanged;
        large chains send ordered block frames instead (the peer appends strictly in order),
        so one oversized application frame is not dropped/reset by a middlebox. start_index is the peer\'s
        current height, and blocks with idx <= start_index are skipped to avoid duplicate frames.

        Note: small chains are also sliced by start_index. They used to ignore it and push the whole chain
        every time, so with several LAN clients the peer re-verified all Ed25519 signatures - exactly why
        multiple LAN clients made things stall and sign-in took minutes.
        """
        try:
            blocks = [b.to_dict() if hasattr(b, "to_dict") else b
                      for b in self.chain.blocks]
        except Exception:
            return False
        if not blocks:
            return False
        start = -1
        try:
            start = int(start_index)
        except (TypeError, ValueError):
            start = -1
        send_blocks = blocks[(start + 1):] if start >= 0 else blocks
        if not send_blocks:
            # The peer already reached this chain's height; no backfill needed.
            self._note_peer_height(sess, len(blocks) - 1)
            return True
        full = {"t": "chain", "blocks": send_blocks}
        try:
            size = len(json.dumps(full, ensure_ascii=False,
                                  separators=(",", ":")).encode("utf-8"))
        except Exception:
            size = 0
        if size <= CHAIN_CATCHUP_SAFE:
            ok = bool(sess.send(full))
            if ok:
                self._note_peer_height(sess, len(blocks) - 1)
            return ok
        sent = 0
        for idx, b in enumerate(blocks):
            if idx <= start:
                continue
            if not sess.alive:
                break
            if not sess.send({"t": "block", "block": b}):
                break
            sent += 1
            if sent % 5 == 0:
                time.sleep(0.01)
        if sent:
            self._note_peer_height(sess, len(blocks) - 1)
        return sent > 0

    def _handle(self, sess: Session, msg: dict) -> None:
        t = msg.get("t")
        if t == "hello_ack":
            if self._network_mismatch(msg.get("network_id")):
                sess.close()
                return
            if msg.get("aead2"):
                sess.fast_aead = True
            self._record_peer_version(sess.remote_id, msg.get("app_version"),
                                      msg.get("edition"), msg.get("upd_files"))
            sess.remote_has_admin = bool(msg.get("admin"))
            self._note_relay(sess.remote_id, msg.get("relay_ep"))
            for ep in (msg.get("relays") or []):
                self._note_relay_addr(ep)
            if sess.remote_has_admin:
                self._mark_peer_admin()
            info = msg.get("network_info")
            if isinstance(info, dict) and self.on_catalog:
                self.on_catalog([info])
            peer_h = int(msg.get("height", 0))
            self._note_peer_height(sess, peer_h)
            peer_tip = msg.get("tip")
            if peer_h > self.chain.height:
                sess.send({"t": "get_chain", "height": self.chain.height})
            elif peer_h < self.chain.height:
                # Backfill only when the peer's tip really differs; equal tips mean the ledgers already match,
                # so a reconnect does not push the whole chain and trigger full verification/reminting.
                if not peer_tip or peer_tip != self.chain.tip().hash:
                    # Same chain, only behind -> send just the missing blocks; a fork (peer's block at that height
                    # differs) falls back to the whole chain so the merge cannot fail.
                    same_line = False
                    try:
                        if peer_tip and 0 <= peer_h < len(self.chain.blocks):
                            same_line = peer_tip == self.chain.blocks[peer_h].hash
                    except Exception:
                        same_line = False
                    self._send_chain_catchup(
                        sess, start_index=(peer_h if same_line else -1))
            elif peer_tip and peer_tip != self.chain.tip().hash:
                # Same height but different genesis/block: request the peer's chain and merge, instead of both looking at their own.
                sess.send({"t": "get_chain", "height": self.chain.height})
        elif t == "upd_sync":
            # Manifest refresh triggered periodically or by events when a neighbour publishes/deletes installers after the handshake.
            self._record_peer_version(sess.remote_id, msg.get("app_version"),
                                      msg.get("edition"), msg.get("upd_files"))
        elif t == "catalog":
            if self.on_catalog:
                self.on_catalog(msg.get("networks", []))
            for ep in (msg.get("relays") or []):
                self._note_relay_addr(ep)
        elif t == "get_chain":
            # New peers send height and get an incremental push; older peers without it get the whole chain (-1),
            # matching the historical behaviour of "get_chain returns the entire chain".
            try:
                req_h = int(msg.get("height"))
            except (TypeError, ValueError):
                req_h = -1
            self._note_peer_height(sess, req_h)
            self._send_chain_catchup(sess, start_index=req_h)
        elif t == "chain":
            rblocks = msg.get("blocks")
            if not isinstance(rblocks, list) or not rblocks:
                return
            last_block = rblocks[-1]
            if not isinstance(last_block, dict):
                return
            rtip = last_block.get("hash")
            self._note_peer_height(sess, len(rblocks) - 1)
            same_tip = bool(rtip) and str(rtip) == str(self.chain.tip().hash)
            # Tips equal: both ledgers are in sync, so skip the full merge and avoid re-verifying and re-mining PoW.
            #(CPU hot spot).
            if not same_tip and self.chain.merge_chain({"blocks": rblocks}):
                if self.on_chain:
                    self.on_chain()
                # After merging, send back the chain containing both parties' users, so the peer sees the new users too.
                # Large chains also go block-by-block, so broadcasting an oversized frame to other neighbours is not dropped by middleboxes.
                self._broadcast_chain(exclude=sess)

        elif t == "block":
            block = msg.get("block")
            if isinstance(block, dict) and self.chain.offer_block(block):
                # A peer that can send this block already has this height, so record it and stop full pushes.
                self._note_peer_height(sess, self.chain.height)
                if self.on_chain:
                    self.on_chain()
                self._broadcast({"t": "block", "block": block}, exclude=sess)

        elif t == "tx":
            if self.chain.add_tx(msg["tx"]):
                if self.on_chain:
                    self.on_chain()
                self._broadcast({"t": "tx", "tx": msg["tx"]}, exclude=sess)

        elif t == "envelope":
            env = msg["envelope"]
            eid = env.get("id", "")
            if eid in self.seen_envelopes:
                sess.reputation += 1
                return
            if not envelope_fresh(env):
                # Clearly stale or future replay frames: not processed, not forwarded, so old envelopes cannot replay after a restart.
                self.log("envelope stale dropped", str(eid)[:16])
                return
            self.seen_envelopes[eid] = time.time()
            self._prune_seen()
            if self.on_message:
                self.on_message(env)
            self._broadcast({"t": "envelope", "envelope": env}, exclude=sess)

        elif t == "shard_put":
            sid = msg["sid"]
            blob = b64d(msg["blob"])
            limit = self.storage_limit_bytes()
            if limit <= 0 or self.storage_bytes() + len(blob) > limit:
                self._rep_bump(sess.remote_id, -1)
                sess.send({"t": "shard_ack", "sid": sid, "ok": False,
                           "req": msg.get("req"),
                           "reason": "storage full or disabled"})
                return
            self.shards[sid] = blob
            self.shard_meta[sid] = {"owner": msg.get("owner", ""), "ts": time.time(),
                                    "k": msg.get("k"), "n": msg.get("n")}
            self._persist_shard(sid)
            self.shard_puts += 1
            self._rep_record_stat(sess.remote_id, "puts")
            sess.send({"t": "shard_ack", "sid": sid, "ok": True,
                       "req": msg.get("req")})

        elif t == "shard_get":
            sid = msg["sid"]
            to_node = msg.get("to_node")
            if to_node and to_node != self.node_id:
                self._broadcast({"t": "shard_get", "sid": sid, "req": msg.get("req"),
                                 "to_node": to_node}, exclude=sess)
                return
            blob = self.shards.get(sid)
            if blob:
                self.shard_gets += 1
                self.served_bytes += len(blob)
                self._rep_record_stat(sess.remote_id, "gets")
            sess.send({"t": "shard_data", "sid": sid,
                       "blob": b64e(blob) if blob else None, "req": msg.get("req")})

        elif t == "shard_challenge":
            sid = msg["sid"]
            blob = self.shards.get(sid)
            nonce = str(msg.get("nonce", ""))
            if blob:
                self.challenges_passed += 1
                sess.send({"t": "shard_challenge_reply", "sid": sid,
                           "req": msg.get("req"), "nonce": nonce,
                           "hash": sha256(blob + nonce.encode()).hex()})
            else:
                self.challenges_failed += 1
                self._rep_record_stat(sess.remote_id, "fails")
                self._rep_bump(sess.remote_id, -1)
                sess.send({"t": "shard_challenge_reply", "sid": sid,
                           "req": msg.get("req"), "nonce": nonce, "hash": None})

        elif t == "shard_challenge_reply":
            self._resolve_pending(msg.get("req"), msg)

        elif t == "shard_ack":
            self._resolve_pending(msg.get("req"), msg)

        elif t == "shard_data":
            self._resolve_pending(msg.get("req"), msg)

        elif t == "shard_drop":
            self.shards.pop(msg["sid"], None)
            self.shard_meta.pop(msg["sid"], None)
            self._remove_shard_file(msg["sid"])

        elif t == "shard_drop_prefix":
            prefix = msg.get("prefix", "")
            for sid in list(self.shards.keys()):
                if sid.startswith(prefix):
                    self.shards.pop(sid, None)
                    self.shard_meta.pop(sid, None)
                    self._remove_shard_file(sid)
            self._broadcast({"t": "shard_drop_prefix", "prefix": prefix}, exclude=sess)

        elif t == "upd_req":
            # Installer chunk request: read locally when present; otherwise with ttl>0 fetch one hop via another
            # neighbour and return it (same idea as the file_get to_node forwarding).
            name = str(msg.get("name") or "")[:200]
            try:
                off = max(0, int(msg.get("off", 0)))
                ln = min(max(0, int(msg.get("len", 0))), 512 * 1024)
            except (TypeError, ValueError):
                off, ln = 0, 0
            ttl = int(msg.get("ttl", 0) or 0)
            data, total, err = None, 0, ""
            core = self.core
            if core is not None:
                try:
                    data, total = core.upd_chunk(name, off, ln)
                except Exception as e:
                    err = str(e)[:120]
            if data is None and ttl > 0:
                got = self.fetch_update_chunk(name, off, ln, timeout=20,
                                              exclude=sess.remote_id,
                                              ttl=ttl - 1)
                if got is not None:
                    data, total = got
            sess.send({"t": "upd_data", "name": name, "off": off,
                       "req": msg.get("req"),
                       "data": b64e(data) if data else None,
                       "total": total, "err": err})

        elif t == "upd_data":
            self._resolve_pending(msg.get("req"), msg)

        elif t == "file_get":
            to_node = msg.get("to_node")
            if to_node and to_node != self.node_id:
                self._broadcast({"t": "file_get", "fid": msg["fid"], "idx": msg["idx"],
                                 "req": msg.get("req"), "to_node": to_node}, exclude=sess)
                return
            chunks = self.file_store.get(msg["fid"])
            idx = int(msg["idx"])
            data = chunks[idx] if chunks and 0 <= idx < len(chunks) else None
            if not data:
                data = self.load_file_chunk(msg["fid"], idx)
            if not data:
                # Never answer empty when no shard exists, so an empty reply does not win; the requester times out and moves on.
                return
            self.served_bytes += len(data)
            sess.send({"t": "file_data", "fid": msg["fid"], "idx": idx,
                       "data": b64e(data), "req": msg.get("req")})

        elif t == "file_get_many":
            # Bulk chunk fetch: at most 32 chunks per request, cutting round trips and per-chunk waits on large files.
            to_node = msg.get("to_node")
            if to_node and to_node != self.node_id:
                self._broadcast({"t": "file_get_many", "fid": msg["fid"],
                                 "idxs": msg.get("idxs"), "req": msg.get("req"),
                                 "to_node": to_node}, exclude=sess)
                return
            chunks = self.file_store.get(msg["fid"])
            items = []
            hit = 0
            for raw in (msg.get("idxs") or [])[:32]:
                try:
                    idx = int(raw)
                except (TypeError, ValueError):
                    continue
                data = chunks[idx] if chunks and 0 <= idx < len(chunks) else None
                if not data:
                    data = self.load_file_chunk(msg["fid"], idx)
                if data:
                    self.served_bytes += len(data)
                    hit += 1
                items.append({"idx": idx, "data": b64e(data) if data else None})
            # With no local shard and forwarding allowed, forward one hop to other neighbours (like upd_req),
            # covering the case where the sender node and the requester have no direct session and shards live two hops away.
            if hit == 0 and int(msg.get("ttl", 0) or 0) > 0:
                relayed = self._relay_file_many(
                    msg["fid"], [it["idx"] for it in items],
                    exclude=sess.remote_id, ttl=int(msg.get("ttl", 1)))
                for it in items:
                    if it["data"] is None and it["idx"] in relayed:
                        it["data"] = b64e(relayed[it["idx"]])
                        hit += 1
            self.log("file_get_many served", msg["fid"], len(items), hit)
            if hit == 0:
                # Neither local nor forwarded shards exist: never answer empty, so an empty reply cannot wake the requester
                # and overwrite the holder's real shards that arrive later; the requester falls back to single chunks on timeout.
                return
            items = [it for it in items if it["data"]]
            sess.send({"t": "file_data_many", "fid": msg["fid"],
                       "items": items, "req": msg.get("req")})

        elif t == "file_data_many":
            self._resolve_pending(msg.get("req"), msg)

        elif t == "file_reject":
            # Receiver rejection: the sender marks the file "rejected" and cleans local shards,
            # no longer serving downloads for it (saving disk and bandwidth).
            if self.on_file_reject:
                self.on_file_reject(str(msg.get("fid") or ""),
                                    str(msg.get("from") or ""))

        elif t == "file_receipt":
            # Receiver saved/received receipt: the sender marks the file "received/saved by peer".
            if self.on_file_receipt:
                self.on_file_receipt(str(msg.get("fid") or ""),
                                     str(msg.get("from") or ""),
                                     str(msg.get("status") or "saved"))

        elif t == "presence_users":
            # New protocol only: must carry the sending node ID, and the list is that node's local signed-in users.
            # Older nodes re-broadcast received remote online lists, turning one user into a network-wide
            # online entry; packets without a node field are dropped so online status is not polluted.
            if self.on_presence and msg.get("node"):
                self.on_presence(msg.get("users", []), msg.get("node"))

        elif t in ("userdir", "userdir_req"):
            # Network-wide user directory: forwards self-verifiable registration transactions so nodes missing the block can reach the user.
            if self.on_control:
                self.on_control(msg)

        elif t == "file_data":
            self._resolve_pending(msg.get("req"), msg)

        elif t == "ping":
            sess.send({"t": "pong"})
        elif t == "pong":
            sess.reputation += 1
        elif t == "keepalive":
            # Session keepalive reconciliation: reply only, no reputation credit, so heartbeats never inflate reputation.
            sess.send({"t": "keepalive_ack"})

    def _resolve_pending(self, req_id: Optional[str], payload: dict) -> None:
        if not req_id:
            return
        with self._pend_lock:
            waiter = self._pend.get(req_id)
        if not waiter:
            return
        # Aggregating pending: several neighbours may return different shards, so merge all replies and
        # wake only when the wanted shards are complete; an empty reply cannot overwrite real shards.
        if isinstance(waiter, dict) and waiter.get("agg"):
            items = payload.get("items")
            if items is None and payload.get("data") is not None:
                items = [{"idx": payload.get("idx"), "data": payload.get("data")}]
            for it in (items or []):
                try:
                    i = int(it.get("idx"))
                except (TypeError, ValueError):
                    continue
                if it.get("data"):
                    waiter["items"][i] = it["data"]
            if waiter["want"].issubset(set(waiter["items"].keys())):
                waiter["event"].set()
            return
        waiter[0] = payload
        waiter[1].set()

    def _prune_seen(self) -> None:
        if len(self.seen_envelopes) > 5000:
            now = time.time()
            self.seen_envelopes = {k: v for k, v in self.seen_envelopes.items()
                                   if now - v < 3600}

    def broadcast_file_reject(self, fid: str, by: str) -> int:
        """Tell the network that a user rejected a file (the sender updates state and cleans shards)."""
        if not fid or not by:
            return 0
        return self._broadcast({"t": "file_reject", "fid": fid, "from": by})

    def broadcast_file_receipt(self, fid: str, by: str, status: str = "saved") -> int:
        """Tell the network that a user received/saved a file (the sender updates the file state)."""
        if not fid or not by:
            return 0
        if status not in ("received", "saved"):
            status = "saved"
        return self._broadcast({"t": "file_receipt", "fid": fid,
                                "from": by, "status": status})

    def drop_file(self, fid: str) -> None:
        """Delete every shard stored locally for one file (memory + disk)."""
        try:
            self.file_store.pop(fid, None)
        except Exception:
            pass
        try:
            import shutil as _sh
            p = os.path.dirname(self._file_chunk_path(fid, 0))
            if os.path.isdir(p):
                _sh.rmtree(p, ignore_errors=True)
        except Exception:
            pass

    def _broadcast(self, obj: dict, exclude: Optional[Session] = None,
                  nonblocking: bool = False) -> int:
        sent = 0
        with self.sessions_lock:
            sessions = list(self.sessions.values())
        for s in sessions:
            if s is exclude or not s.alive:
                continue
            if self.ban_list.get(s.remote_id, 0) > time.time():
                continue
            if s.send(obj, block=not nonblocking):
                sent += 1
        return sent

    def _broadcast_chain(self, exclude: Optional[Session] = None) -> int:
        """After a merge, backfill missing blocks to other neighbours incrementally, sending only what they lack.

        Never push everything with start_index=-1: with three LAN clients online, one message\'s merge
        would resend the whole chain to each neighbour, which re-verifies every signature and saturates the
        LAN and freezes the UI. When a peer\'s height is unknown, skip it (it asks with get_chain when needed).
        """
        sent = 0
        with self.sessions_lock:
            sessions = list(self.sessions.values())
        for s in sessions:
            if s is exclude or not s.alive:
                continue
            if self.ban_list.get(s.remote_id, 0) > time.time():
                continue
            h = getattr(s, "remote_height", None)
            if h is None:
                continue
            if self._send_chain_catchup(s, start_index=h):
                sent += 1
        return sent

    # ---------------- Persisted reputation profiles ----------------
    def _load_rep(self) -> None:
        data = AR.load_json(self._key, self.rep_file, b"reputation", None)
        if isinstance(data, dict):
            self.rep_archive = {str(k): v for k, v in data.items()
                                if isinstance(v, dict)}
        else:
            self.rep_archive = {}

    def _save_rep(self) -> None:
        try:
            AR.save_json(self._key, self.rep_file, b"reputation", self.rep_archive)
            self._rep_dirty = False
        except Exception:
            pass

    def _rep_entry(self, node_id: str) -> dict:
        return self.rep_archive.setdefault(node_id, {
            "rep": 0, "ts": 0.0, "addr": "",
            "puts": 0, "gets": 0, "fails": 0})

    def rep_for(self, node_id: str) -> int:
        with self._rep_lock:
            return int(self._rep_entry(node_id).get("rep", 0) or 0)

    def _rep_bump(self, node_id: str, delta: int, addr: str = "") -> None:
        node_id = str(node_id or "")
        if not node_id or not delta:
            return
        with self._rep_lock:
            e = self._rep_entry(node_id)
            e["rep"] = max(-100, min(100, int(e.get("rep", 0)) + int(delta)))
            e["ts"] = time.time()
            if addr:
                e["addr"] = addr
            self._rep_dirty = True

    def _rep_record_stat(self, node_id: str, key: str, addr: str = "") -> None:
        node_id = str(node_id or "")
        if not node_id:
            return
        with self._rep_lock:
            e = self._rep_entry(node_id)
            e[key] = int(e.get(key, 0)) + 1
            e["ts"] = time.time()
            if addr:
                e["addr"] = addr
            self._rep_dirty = True

    def _flush_session_rep(self, sess: Session) -> None:
        with self._rep_lock:
            e = self._rep_entry(sess.remote_id)
            e["rep"] = max(-100, min(100, int(sess.reputation)))
            e["ts"] = time.time()
            self._rep_dirty = True

    # ---------------- Outward interface ----------------
    def _record_peer_version(self, node_id, version, edition="",
                             upd_files=None) -> None:
        """Record neighbour-reported versions and their installer manifests; download addresses never come from here."""
        node = str(node_id or "")[:40]
        ver = normalize_version(version)
        if not node or not ver:
            return
        now = time.time()
        files = upd_files if isinstance(upd_files, list) else None
        with self._peer_versions_lock:
            if files is None:
                # Entries without a manifest such as UDP beacons: keep the manifest from the last handshake broadcast
                old = self.peer_versions.get(node) or {}
                files = old.get("upd_files") or []
            self.peer_versions[node] = {
                "version": ver,
                "edition": str(edition or "")[:12],
                "ts": now,
                "upd_files": files[:20] if files else [],
            }
            if len(self.peer_versions) > 300:
                # Keep only the 200 most recently active
                rows = sorted(self.peer_versions.items(),
                              key=lambda kv: kv[1].get("ts", 0), reverse=True)[:200]
                self.peer_versions = dict(rows)
            # Node versions not seen for over 2 hours no longer take part in comparisons
            for key in list(self.peer_versions.keys()):
                if now - self.peer_versions[key].get("ts", 0) > 7200:
                    self.peer_versions.pop(key, None)

    def peer_version_summary(self) -> dict:
        with self._peer_versions_lock:
            rows = [dict(v) for v in self.peer_versions.values()]
        versions = [r.get("version", "") for r in rows if r.get("version")]
        best = max_version(*versions)
        count = len([v for v in versions if v == best]) if best else 0
        editions = sorted({r.get("edition", "") for r in rows
                           if r.get("version") == best and r.get("edition")})
        return {
            "version": best,
            "count": count,
            "editions": editions,
            "nodes": len(rows),
        }

    def peer_update_files(self) -> list:
        """Aggregate neighbour-reported installer manifests (only nodes with live connections)."""
        out = []
        now = time.time()
        with self._peer_versions_lock:
            rows = [(node, dict(v)) for node, v in self.peer_versions.items()]
        for node, v in rows:
            if now - v.get("ts", 0) > 7200:
                continue
            alive = self.has_peer(node)
            fresh = now - v.get("ts", 0) <= 1800
            # Direct sessions and nodes recently announced through the public relay both show their manifests;
            # downloads try direct/relay and retry later in the proxy stage when unreachable.
            if not (alive or fresh):
                continue
            for f in v.get("upd_files") or []:
                if not isinstance(f, dict) or not f.get("name"):
                    continue
                item = dict(f)
                item["from_node"] = node[:24]
                item["from_version"] = v.get("version", "")
                item["reachable"] = alive
                out.append(item)
        return out[:40]

    def fetch_update_chunk(self, name: str, off: int, length: int,
                           timeout: float = 20.0, exclude: str = "",
                           ttl: int = 1) -> Optional[tuple]:
        """Fetch one chunk from the neighbour that published this installer (or one hop from anywhere)."""
        name = str(name or "")[:200]
        if not name or length <= 0:
            return None
        # Prefer a live session whose self-reported manifest really contains this file
        targets = []
        now = time.time()
        with self._peer_versions_lock:
            rows = dict(self.peer_versions)
        with self.sessions_lock:
            sessions = [s for s in self.sessions.values() if s.alive]
        for s in sessions:
            if not s.alive or s.remote_id == exclude:
                continue
            pv = rows.get(s.remote_id) or {}
            if now - pv.get("ts", 0) <= 7200 and any(
                    isinstance(f, dict) and f.get("name") == name
                    for f in pv.get("upd_files") or []):
                targets.append(s)
        if not sessions:
            # With no direct neighbour at all (cross-LAN, each behind carrier NAT), do not wait for a P2P
            # timeout - fetch chunks through the public relay, otherwise each chunk wastes 20-30 seconds.
            return self._fetch_update_public_chain(name, off, length, timeout)
        req = rand_bytes(8).hex()
        waiter = [None, threading.Event()]
        with self._pend_lock:
            self._pend[req] = waiter
        try:
            payload = {"t": "upd_req", "name": name, "off": int(off),
                       "len": int(length), "ttl": int(ttl), "req": req}
            if targets:
                for s in targets:
                    s.send(payload)
            else:
                # With no explicit target, broadcast network-wide (ttl=1 limits it to one hop)
                self._broadcast(payload)
            waiter[1].wait(timeout)
            reply = waiter[0]
        finally:
            with self._pend_lock:
                self._pend.pop(req, None)
        if reply and not reply.get("err") and reply.get("data"):
            try:
                return b64d(reply["data"]), int(reply.get("total") or 0)
            except Exception:
                pass
        # No direct neighbour (cross-LAN, each behind carrier NAT): use the public relay;
        # as long as both sides reach the rendezvous, chunks can be fetched from the node holding the installer.
        return self._fetch_update_public_chain(name, off, length, timeout)

    # ---------------- Cross-NAT installer fetch (public relay chunks) ----------------
    UPD_NET_CHUNK = 32 * 1024
    UPD_NET_BATCH = 8          # 256 KB per batch: fixed cross-border latency is large, so batching spreads the round trips

    def _public_pub(self, obj: dict) -> bool:
        """Send a node-level message to the public rendezvous topic; returns False when the relay is not connected."""
        relay = self.public_relay
        if relay is None:
            return False
        try:
            relay.publish_upd_sync(obj)
            return True
        except Exception:
            return False

    def _fetch_update_public_chain(self, name: str, off: int, length: int,
                                   timeout: float = 35.0) -> Optional[tuple]:
        """Split one request into public batches and stitch them into the length the caller asked for.

        256 KB of raw data per batch (about 350 KB after base64) fetches several chunks per round trip,
        so per-chunk RTT stops dominating large downloads.
        """
        got_all = b""
        total = 0
        want = min(int(length), 512 * 1024)
        batch = self.UPD_NET_CHUNK * self.UPD_NET_BATCH
        while want > 0:
            chunk = min(want, batch)
            got = self._fetch_update_public_batch(name, off + len(got_all),
                                                  chunk, timeout)
            if not got or not got[0]:
                break
            data, size = got
            got_all += data
            total = size or total
            want -= len(data)
            if len(data) < chunk:
                # Already at end of file
                break
        if not got_all:
            return None
        return got_all, total

    def _fetch_update_public_batch(self, name: str, off: int, length: int,
                                   timeout: float = 35.0,
                                   retries: int = 2) -> Optional[tuple]:
        """Request a batch of chunks from the node holding the installer over the public relay, retrying a few times."""
        if self.public_relay is None:
            return None
        length = min(max(1, int(length)),
                     self.UPD_NET_CHUNK * self.UPD_NET_BATCH)
        for attempt in range(max(1, retries)):
            req = rand_bytes(8).hex()
            waiter = [None, threading.Event()]
            with self._pend_lock:
                self._pend[req] = waiter
            try:
                ok = self._public_pub({"t": "upd_net_req", "node": self.node_id,
                                       "network": self._network_id(),
                                       "name": name, "off": int(off),
                                       "len": length, "req": req})
                if not ok:
                    return None
                # Measured cross-border latency through the public rendezvous is 20-25s per 256KB, so a short caller timeout just wastes time;
                # allow a full 60 seconds here - slow is better than voiding a request already sent.
                waiter[1].wait(max(float(timeout) + attempt * 5.0, 60.0))
                reply = waiter[0]
            finally:
                with self._pend_lock:
                    self._pend.pop(req, None)
            if reply and not reply.get("err") and reply.get("data"):
                try:
                    return b64d(reply["data"]), int(reply.get("total") or 0)
                except Exception:
                    continue
        return None

    def update_remote_size(self, name: str) -> int:
        """Look up an installer\'s size in neighbour/public manifests; 0 when unknown."""
        for f in self.peer_update_files():
            if f.get("name") == name:
                try:
                    return int(f.get("size") or 0)
                except (TypeError, ValueError):
                    return 0
        return 0

    def _public_chunk_start(self, name: str, off: int, length: int):
        """Send a chunk request without waiting; returns a context for _public_chunk_collect."""
        if self.public_relay is None:
            return None
        req = rand_bytes(8).hex()
        waiter = [None, threading.Event()]
        with self._pend_lock:
            self._pend[req] = waiter
        ok = self._public_pub({"t": "upd_net_req", "node": self.node_id,
                               "network": self._network_id(), "name": name,
                               "off": int(off), "len": int(length), "req": req})
        if not ok:
            with self._pend_lock:
                self._pend.pop(req, None)
            return None
        return {"req": req, "waiter": waiter, "off": int(off), "len": int(length)}

    def _public_chunk_collect(self, ctx: dict, timeout: float = 120.0):
        """Collect chunks of a sent request; returns (data, total) or None."""
        req, waiter = ctx["req"], ctx["waiter"]
        try:
            waiter[1].wait(timeout)
            reply = waiter[0]
        finally:
            with self._pend_lock:
                self._pend.pop(req, None)
        if reply and not reply.get("err") and reply.get("data"):
            try:
                return b64d(reply["data"]), int(reply.get("total") or 0)
            except Exception:
                return None
        return None

    def stream_update_public(self, name: str, start: int, total: int, sink,
                             chunk: int = 0, window: int = 6,
                             attempts: int = 3, timeout: float = 120.0):
        """Fetch installer chunks concurrently through the public rendezvous, calling sink in offset order.

        A single packet round trip through the public relay takes 20+ seconds, and a serial loop would
        stretch a large package to tens of minutes; keep several requests in flight so fixed latency is
        amortised by the window. Returns bytes actually written; a chunk that keeps failing raises and the
        caller retries the whole stream.
        """
        if total <= 0:
            return 0
        chunk = int(chunk) if chunk else self.UPD_NET_CHUNK
        chunk = max(4096, min(chunk, self.UPD_NET_CHUNK))
        off = int(start)
        sent = 0
        inflight: Dict[str, dict] = {}
        fails: Dict[int, int] = {}
        while off < total and len(inflight) < window:
            ln = min(chunk, total - off)
            ctx = self._public_chunk_start(name, off, ln)
            if ctx is not None:
                inflight[ctx["req"]] = ctx
            off += ln
        if not inflight:
            raise RuntimeError("Public rendezvous point not connected")
        while inflight:
            key = min(inflight, key=lambda k: inflight[k]["off"])
            ctx = inflight.pop(key)
            got = self._public_chunk_collect(ctx, timeout=timeout)
            # Only chunks whose length matches the request exactly count; short or wrong chunks are retried as failures,
            # otherwise the assembled file has gaps or offsets and the hash fails at install time.
            is_last = ctx["off"] + ctx["len"] >= total
            chunk_ok = bool(got and got[0]) and (
                is_last or len(got[0]) == ctx["len"])
            if chunk_ok:
                data = got[0]
                sink(data)
                sent += len(data)
                if off < total:
                    ln = min(chunk, total - off)
                    nc = self._public_chunk_start(name, off, ln)
                    if nc is not None:
                        inflight[nc["req"]] = nc
                    off += ln
                continue
            tries = fails.get(ctx["off"], 0) + 1
            fails[ctx["off"]] = tries
            if tries >= attempts:
                raise RuntimeError(f"Chunk {ctx['off']} could not be fetched "
                                   f"after {tries} consecutive attempts")
            nc = self._public_chunk_start(name, ctx["off"], ctx["len"])
            if nc is None:
                raise RuntimeError("Public rendezvous point not connected")
            inflight[nc["req"]] = nc
        return sent

    def stream_update_peer(self, name: str, start: int, total: int, sink,
                           chunk: int = 0, attempts: int = 3,
                           timeout: float = 20.0) -> int:
        """Fetch the package chunk by chunk over a direct neighbour session, calling sink in offset order.

        fetch_update_chunk already prefers sessions and falls back to the public relay when a session does not
        answer; this method only loops chunks in offset order and checks lengths. A chunk that keeps failing raises,
        leaving the proxy layer to decide whether to fall back to the pure relay stream. Returns bytes written.
        """
        if total <= 0:
            return 0
        chunk = int(chunk) if chunk else 128 * 1024
        chunk = max(4096, min(chunk, 512 * 1024))
        off = int(start)
        sent = 0
        while off < total:
            ln = min(chunk, total - off)
            got = None
            for _ in range(max(1, attempts)):
                try:
                    got = self.fetch_update_chunk(name, off, ln, timeout=timeout)
                except Exception:
                    got = None
                if got and got[0]:
                    data = got[0]
                    is_last = off + len(data) >= total
                    if is_last or len(data) == ln:
                        break
                got = None
            if not got or not got[0]:
                raise RuntimeError(f"Neighbor chunk {off} could not be fetched "
                                   f"after {attempts} consecutive attempts")
            data = got[0]
            if off + len(data) > total:
                raise RuntimeError(f"Neighbor chunk {off} returned more bytes "
                                   "than the manifest length")
            sink(data)
            sent += len(data)
            off += len(data)
        return sent

    def _on_upd_net(self, msg: dict) -> None:
        """Node-level fetch on the public relay: the requester asks for one chunk, the holder reads it from disk and replies.

        Installers are public artefacts and chunks contain no chat data; the reply carries a to field,
        so unrelated nodes drop it instead of receiving installer data they did not ask for.
        """
        if not isinstance(msg, dict):
            return
        t = msg.get("t")
        if t == "upd_net_data":
            if str(msg.get("to") or "") != self.node_id:
                return
            self._resolve_pending(msg.get("req"), msg)
            return
        if t != "upd_net_req":
            return
        node = str(msg.get("node") or "")
        if not node or node == self.node_id:
            return
        net = str(msg.get("network") or "")
        mine = self._network_id()
        if net and mine and net != mine:
            return
        name = str(msg.get("name") or "")[:200]
        req = str(msg.get("req") or "")
        try:
            off = max(0, int(msg.get("off", 0)))
            ln = min(max(0, int(msg.get("len", 0))),
                     self.UPD_NET_CHUNK * self.UPD_NET_BATCH)
        except (TypeError, ValueError):
            return
        if not name or not req or ln <= 0:
            return
        core = self.core
        if core is None:
            return
        data, total = None, 0
        try:
            data, total = core.upd_chunk(name, off, ln)
        except Exception:
            # This device does not have that package: stay silent, and the requester times out and tries other nodes.
            return
        if data is None:
            return
        self._public_pub({"t": "upd_net_data", "to": node, "req": req,
                          "from": self.node_id, "name": name, "off": off,
                          "data": b64e(data), "total": int(total or 0)})

    def upd_source_hint(self, name: str) -> str:
        """Source hint for the UI/logs: local / peer / public / none."""
        try:
            if os.path.isfile(os.path.join(self.core.updates_dir, name)):
                return "local"
        except Exception:
            pass
        now = time.time()
        with self._peer_versions_lock:
            rows = dict(self.peer_versions)
        with self.sessions_lock:
            for s in self.sessions.values():
                pv = rows.get(s.remote_id) or {}
                if s.alive and any(isinstance(f, dict) and f.get("name") == name
                                   for f in pv.get("upd_files") or []):
                    return "peer"
        if self.public_relay is not None:
            for _n, pv in rows.items():
                if now - pv.get("ts", 0) <= 7200 and any(
                        isinstance(f, dict) and f.get("name") == name
                        for f in pv.get("upd_files") or []):
                    return "public"
        return "none"

    def has_peer(self, node_id: str) -> bool:
        """Whether the given node still has a live connection (used for online status bound to nodes)."""
        target = str(node_id or "")
        if not target:
            return False
        with self.sessions_lock:
            return any(s.alive and s.remote_id == target
                       for s in self.sessions.values())

    def peer_addrs(self) -> List[str]:
        with self.sessions_lock:
            return list(self.sessions.keys())

    def peers_info(self) -> List[dict]:
        out = []
        with self._peer_versions_lock:
            versions = dict(self.peer_versions)
        with self._rep_lock:
            archive = dict(self.rep_archive)
        with self.sessions_lock:
            for addr, s in self.sessions.items():
                pv = versions.get(s.remote_id) or {}
                arch = archive.get(s.remote_id) or {}
                out.append({"addr": addr, "node": s.remote_id,
                            "last_seen": int(s.last_seen),
                            "rep": s.reputation,
                            "rep_base": int(arch.get("rep", s.reputation) or 0),
                            "puts": int(arch.get("puts", 0) or 0),
                            "gets": int(arch.get("gets", 0) or 0),
                            "fails": int(arch.get("fails", 0) or 0),
                            "alive": s.alive,
                            "store_ok": bool(getattr(s, "remote_store_ok", True)),
                            "free_mb": int(getattr(s, "remote_free_mb", 0) or 0),
                            "app_version": pv.get("version", ""),
                            "edition": pv.get("edition", "")})
        return out

    def select_shard_hosts(self, n: int,
                           preferred_ids: Optional[List[str]] = None) -> List[str]:
        """Pick shard hosting nodes (returning session address keys).

        - Only live sessions whose peer enabled hosting; peers that never announced the capability are treated as hostable.
        - Manual mode: prefer user-selected nodes that are currently online; the automatic policy fills the rest.
        - Auto mode: rank by reputation and recent activity, then sample randomly from the high-score pool.
        """
        with self.sessions_lock:
            eligible = [(key, s) for key, s in self.sessions.items()
                        if s.alive and getattr(s, "remote_store_ok", True)]
        eligible.sort(key=lambda kv: (kv[1].reputation, kv[1].last_seen),
                      reverse=True)
        by_id = {s.remote_id: key for key, s in eligible}
        chosen: List[str] = []
        for pid in dict.fromkeys(preferred_ids or []):
            key = by_id.get(pid)
            if key and key not in chosen:
                chosen.append(key)
        remaining = [(k, s) for k, s in eligible if k not in chosen]
        if len(chosen) < n and remaining:
            # Take the top 2/3 of the score pool; with few nodes everyone takes part
            pool = remaining
            if len(remaining) > 3:
                pool = remaining[:max(1, len(remaining) * 2 // 3)]
            need = n - len(chosen)
            chosen.extend(k for k, _ in random.sample(pool, min(need, len(pool))))
        return chosen[:n]

    def relay_status(self) -> dict:
        """Expose whether the public relay is online for bootstrap/UI, so relay offline is distinguishable from waiting for an administrator."""
        r = self.public_relay
        if r is None:
            base = {"enabled": False, "connected": False, "error": "",
                    "host": "", "port": 0}
        else:
            host, port, tls = r._host_port()
            base = {"enabled": True, "connected": bool(r.connected),
                    "error": getattr(r, "last_error", "") or "",
                    "host": host, "port": port, "tls": tls}
        base["relay_server"] = self._relay_enabled()
        # Read the cache only; never probe an external echo service on the status hot path: probe=True used to
        # serialise requests to ipify/ifconfig/ipinfo (2s timeout each), dragging stats/bootstrap to 3-15s
        # until the front end hit its 12s timeout and reported "Fetch is aborted".
        # The cache is refreshed by the background tick and the handshake hot path.
        detect = self._advertise_host(probe=False)
        endpoint = self._relay_endpoint()
        reachable = self.endpoint_reachable() if endpoint else False
        base["endpoint"] = endpoint
        base["relay_peers"] = self._relay_list()
        base["lan_ip"] = detect["lan_ip"]
        base["lan_ipv6"] = detect.get("lan_ipv6", "")
        base["public_ip"] = detect["public_ip"]
        base["advertise_host"] = detect["host"]
        base["nat"] = detect["nat"]
        base["detect_reason"] = detect["reason"]
        base["port_mapping_required"] = bool(self._relay_enabled() and not self.local_only
                                             and not endpoint)
        base["reachable"] = reachable
        base["p2p_port"] = self.p2p_port
        return base

    # ---------------- Built-in relay node ----------------
    def _lan_addrs(self):
        """Return (local non-loopback IPv4, local non-loopback IPv6); an empty string when that family is unavailable."""
        v4, v6 = "", ""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
            finally:
                s.close()
            if ip and not ip.startswith(("127.", "0.")):
                v4 = ip
        except Exception:
            pass
        if not v4:
            try:
                for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                    ip = info[4][0]
                    if ip and not ip.startswith(("127.", "0.")):
                        v4 = ip
                        break
            except Exception:
                pass
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                s6.connect(("2001:4860:4860::8888", 80))
                ip6 = s6.getsockname()[0]
            finally:
                s6.close()
            if ip6 and not S._is_private_ipv6(ip6):
                v6 = ip6
        except Exception:
            pass
        return v4, v6

    def _lan_ip(self) -> str:
        """Local outward non-loopback IPv4; empty string when unavailable."""
        return self._lan_addrs()[0]

    def _detect_public_ip(self, probe: bool = True) -> str:
        """Probe the local public IP through an external echo service, cached for 5 minutes; empty string on failure.

        With probe=False only the cache is read, so no external request is made on handshake/broadcast hot paths.
        """
        now = time.time()
        cache = getattr(self, "_pub_ip_cache", None)
        if cache and now - cache[1] < 300 and cache[0]:
            return cache[0]
        if not probe:
            # Read-only path: when the cache is missing or stale, refresh it in the background and never make the caller wait.
            if not getattr(self, "_pub_ip_probing", False):
                self._pub_ip_probing = True

                def _refresh():
                    try:
                        self._detect_public_ip(probe=True)
                    except Exception:
                        pass
                    finally:
                        self._pub_ip_probing = False

                threading.Thread(target=_refresh, daemon=True).start()
            return cache[0] if cache else ""
        ip = ""
        for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://ipinfo.io/ip"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "ChainChat/1.0"})
                with urllib.request.urlopen(req, timeout=2) as resp:
                    raw = resp.read(64).decode("ascii", "ignore").strip()
                cand = raw.split()[0] if raw else ""
                if cand and cand.count(".") == 3 and not _is_private_ipv4(cand):
                    ip = cand
                    break
            except Exception:
                continue
        self._pub_ip_cache = (ip, now)
        return ip

    def _advertise_host(self, probe: bool = False) -> dict:
        """Detect the outward announcement host automatically; manual entry is no longer accepted.

        Order: NIC public IPv4 -> NIC global unicast IPv6 -> external echo service for public IPv4 (the echo
        services currently cover IPv4); when nothing works the host is empty and the UI suggests port mapping.
        """
        lan, lan6 = self._lan_addrs()
        host, pub, nat, reason = "", "", True, ""
        if lan and not _is_private_ipv4(lan):
            host, pub, nat = lan, lan, False
        elif lan6 and not S._is_private_ipv6(lan6):
            host, pub, nat = lan6, lan6, False
        else:
            pub = self._detect_public_ip(probe=probe)
            if pub:
                host, nat = pub, False
            else:
                reason = "unknown"
                if lan or lan6:
                    reason = "private"
        if host and not S.valid_advertise_host(host):
            host, reason = "", "invalid"
        return {"host": host, "lan_ip": lan, "lan_ipv6": lan6, "public_ip": pub,
                "nat": nat, "reason": reason}

    def _relay_enabled(self) -> bool:
        try:
            return bool(self.get_settings().get("relay_server_enabled", True))
        except Exception:
            return True

    def _v6_self_reachable(self, host: str) -> bool:
        """Self-check whether the local port is reachable over global IPv6; if not, that v6 address is a dead endpoint and is not announced."""
        if not getattr(self, "running", False) or getattr(self, "_tcp_sock", None) is None:
            return False
        try:
            with socket.create_connection((host, self.p2p_port), timeout=1.0):
                return True
        except Exception:
            return False

    def _relay_endpoint(self) -> str:
        """host:port this device announces as a built-in relay; empty string when no usable public address is detected."""
        if not self._relay_enabled() or self.local_only:
            return ""
        host = self._advertise_host()["host"]
        if host and ":" in host and not self._v6_self_reachable(host):
            # The v6 address is unreachable from this device (no v6 route or inbound blocked), so the dead endpoint is not announced;
            # fall back to the public IPv4 from the echo service, or leave it empty and let the UI suggest port mapping.
            pub = self._detect_public_ip(probe=False)
            host = pub if pub and not _is_private_ipv4(pub) else ""
        if not host:
            return ""
        if ":" in host:
            return f"[{host}]:{self.p2p_port}"
        return f"{host}:{self.p2p_port}"

    @staticmethod
    def _split_endpoint(ep: str):
        """Parse host:port (IPv6 wrapped as [host]:port); failure returns (None, None)."""
        ep = str(ep or "").strip()
        if not ep:
            return None, None
        if ep.startswith("["):
            if "]" not in ep:
                return None, None
            host, rest = ep[1:].split("]", 1)
            port = rest[1:] if rest.startswith(":") else rest
        else:
            host, _, port = ep.rpartition(":")
        try:
            p = int(port)
        except ValueError:
            return None, None
        if not host or not (1 <= p <= 65535):
            return None, None
        return host, p

    def endpoint_reachable(self) -> bool:
        """Self-check whether the announced endpoint really works: valid format + the local P2P port listening + TCP reachable."""
        ep = self._relay_endpoint()
        if not ep:
            return False
        now = time.time()
        cache = getattr(self, "_reach_cache", None)
        if cache and cache.get("ep") == ep and now - cache.get("ts", 0) < 30:
            return bool(cache.get("ok"))
        ok = False
        if getattr(self, "running", False) and getattr(self, "_tcp_sock", None) is not None:
            host, port = self._split_endpoint(ep)
            if host:
                try:
                    with socket.create_connection((host, int(port)), timeout=1.5):
                        ok = True
                except Exception:
                    ok = False
        self._reach_cache = {"ep": ep, "ok": ok, "ts": now}
        return ok

    @staticmethod
    def _relay_addr(ep: str) -> Optional[str]:
        """Validate and normalise a relay endpoint host:port; unreachable/invalid returns None."""
        host, p = Node._split_endpoint(ep)
        if host is None:
            return None
        if not S.valid_advertise_host(host):
            # Private/CGNAT/loopback/"0" endpoints are unreachable from outside and are not recorded as dial-in relays.
            return None
        if ":" in host:
            return f"[{host}]:{p}"
        return f"{host}:{p}"

    def _note_relay(self, node_id: str, ep: str) -> None:
        """Record neighbour-announced relay endpoints for automatic use at startup and on the maintenance cycle."""
        node_id = str(node_id or "")
        addr = self._relay_addr(ep)
        if not node_id or not addr:
            return
        with self._relay_lock:
            self.relay_addrs[node_id] = addr
            self._relay_addr_seen[node_id] = time.time()

    def _note_relay_addr(self, ep: str) -> None:
        """When the directory/announcement carries only an endpoint without a node ID, record it keyed by the endpoint itself."""
        addr = self._relay_addr(ep)
        if addr:
            with self._relay_lock:
                self.relay_addrs[addr] = addr
                self._relay_addr_seen[addr] = time.time()

    # A directory endpoint not announced again for 30 minutes is stale: no longer dialled or forwarded.
    _RELAY_ADDR_TTL = 1800.0

    def _fresh_relay_addrs(self) -> List[str]:
        now = time.time()
        with self._relay_lock:
            return [addr for k, addr in self.relay_addrs.items()
                    if now - self._relay_addr_seen.get(k, 0.0) <= self._RELAY_ADDR_TTL]

    def _relay_list(self) -> List[str]:
        """Known relay endpoints announced outward: de-duplicated in order and length-limited, so directory packets stay small."""
        seen, out = set(), []
        for addr in self._fresh_relay_addrs():
            if addr and addr not in seen:
                seen.add(addr)
                out.append(addr)
            if len(out) >= 32:
                break
        return out

    def broadcast_tx(self, tx: dict, nonblocking: bool = False) -> int:
        # With nonblocking=True, a direct send that cannot take the session lock (background catch-up sending a big block)
        # is skipped at once, so HTTP threads for friend requests/accepts never queue on the lock and stall;
        # MQTT relay publishing and outbox resend still guarantee eventual delivery.
        n = self._broadcast({"t": "tx", "tx": tx}, nonblocking=nonblocking)
        try:
            if self.public_relay:
                self.public_relay.publish_tx(tx)
        except Exception:
            pass
        return n

    def broadcast_block(self, block: dict, nonblocking: bool = False) -> int:
        n = self._broadcast({"t": "block", "block": block}, nonblocking=nonblocking)
        try:
            if self.public_relay:
                self.public_relay.publish_block(block)
        except Exception:
            pass
        return n

    def queue_outbox(self, env: dict, to_network: str = "") -> None:
        """Record outbound envelopes in the short-term resend queue; receivers de-duplicate by envelope ID."""
        eid = str(env.get("id") or "")
        if not eid:
            return
        now = time.time()
        net = str(to_network or "").strip().upper()
        with self._outbox_lock:
            self._outbox[eid] = (env, now, net)
            while len(self._outbox) > 24:
                oldest = min(self._outbox, key=lambda k: self._outbox[k][1])
                self._outbox.pop(oldest, None)

    def _retry_outbox(self, force: bool = False) -> None:
        """Resend envelopes sent more than 6 seconds ago that are still within their 120-second validity; relay only, never touching direct sessions.

        A half-open connection torn down by the watchdog can take over 40 seconds to reconnect, so the resend
        window must cover one full reconnect cycle; otherwise the earliest envelopes expire before the link
        returns and only wait for the peer\'s next sign-in. force=True is used right after a relay reconnect:
        skip the 6-second cooldown and resend the retained envelopes immediately.
        """
        now = time.time()
        pending = []
        with self._outbox_lock:
            for eid, rec in list(self._outbox.items()):
                try:
                    env, ts, net = rec
                except ValueError:
                    env, ts = rec
                    net = ""
                if now - ts > 120:
                    self._outbox.pop(eid, None)
                elif force or now - ts >= 6:
                    pending.append((env, net))
        for env, net in pending:
            try:
                if self.public_relay:
                    if net:
                        self.public_relay.publish_envelope_to(env, net)
                    else:
                        self.public_relay.publish_envelope(env)
            except Exception:
                pass

    def broadcast_envelope(self, env: dict, to_network: str = "",
                           nonblocking: bool = False) -> int:
        net = str(to_network or "").strip().upper()
        if net and net != str(self._network_id() or "").upper():
            # Cross-network: direct neighbours belong to this network and cannot help, so deliver only to the target network's public topic.
            try:
                if self.public_relay:
                    self.public_relay.publish_envelope_to(env, net)
            except Exception:
                pass
            self.queue_outbox(env, net)
            return 0
        n = self._broadcast({"t": "envelope", "envelope": env},
                            nonblocking=nonblocking)
        try:
            if self.public_relay:
                self.public_relay.publish_envelope(env)
        except Exception:
            pass
        self.queue_outbox(env)
        return n

    def request(self, payload: dict, timeout: float = 3.0) -> Optional[dict]:
        """Send a request to one node and wait for the reply"""
        req = rand_bytes(8).hex()
        payload = dict(payload, req=req)
        waiter = [None, threading.Event()]
        with self._pend_lock:
            self._pend[req] = waiter
        try:
            with self.sessions_lock:
                sessions = list(self.sessions.values())
            if not sessions:
                return None
            for s in sessions:
                if s.alive:
                    s.send(payload)
            waiter[1].wait(timeout)
            return waiter[0]
        finally:
            with self._pend_lock:
                self._pend.pop(req, None)

    def request_file_many(self, fid: str, idxs: List[int],
                          timeout: float = 6.0) -> Dict[int, bytes]:
        """Aggregating bulk shard fetch: merge different shards returned by several neighbours, returning {idx: bytes}.

        A plain request trusts the first reply; with several neighbours, one without the shard may reply empty
        first and overwrite the holder\'s real shards that arrive later. Merge by shard and return when complete
        or on timeout.
        """
        want = [int(i) for i in (idxs or [])][:32]
        if not want:
            return {}
        req = rand_bytes(8).hex()
        bag: dict = {"agg": True, "items": {},
                      "event": threading.Event(), "want": set(want)}
        with self._pend_lock:
            self._pend[req] = bag
        try:
            payload = {"t": "file_get_many", "fid": fid, "idxs": want,
                       "ttl": 1, "req": req}
            with self.sessions_lock:
                sessions = [s for s in self.sessions.values() if s.alive]
            if sessions:
                for s in sessions:
                    s.send(payload)
            else:
                self._broadcast(payload)
            bag["event"].wait(timeout)
        finally:
            with self._pend_lock:
                self._pend.pop(req, None)
        out: Dict[int, bytes] = {}
        for i, b64 in bag["items"].items():
            try:
                out[int(i)] = b64d(b64)
            except Exception:
                continue
        return out

    # ---------------- Local node registry (no UDP needed) ----------------
    def _local_peer_payload(self) -> dict:
        return {
            "node": self.node_id,
            "p2p": int(self.p2p_port),
            "discovery": int(self.discovery_port),
            "network_id": self._network_id(),
            "edition": ED.EDITION,
            "pid": os.getpid(),
            "ts": int(time.time()),
        }

    def _publish_local_presence(self) -> None:
        try:
            payload = self._local_peer_payload()
            raw = json.dumps(payload, ensure_ascii=False)
            tmp = self._local_peer_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(raw)
            os.replace(tmp, self._local_peer_file)
        except Exception:
            pass

    def _unpublish_local_presence(self) -> None:
        try:
            os.remove(self._local_peer_file)
        except Exception:
            pass

    def _scan_local_presence(self) -> None:
        """Read sibling-node registrations written by other local processes."""
        if self.relay_only:
            return
        try:
            names = os.listdir(self.local_peer_dir)
        except Exception:
            return
        now = time.time()
        for name in names:
            if not name.endswith(".json") or name == os.path.basename(self._local_peer_file):
                continue
            path = os.path.join(self.local_peer_dir, name)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    info = json.load(f)
                ts = float(info.get("ts") or 0)
                if now - ts > 180:
                    try:
                        os.remove(path)
                    except Exception:
                        pass
                    continue
                node = str(info.get("node") or "")
                if not node or node == self.node_id:
                    continue
                if self._network_mismatch(info.get("network_id")):
                    continue
                port = int(info.get("p2p") or 0)
                if port <= 0 or port == self.p2p_port:
                    continue
                with self.sessions_lock:
                    if any(s.alive and s.remote_id == node for s in self.sessions.values()):
                        continue
                    if len(self.sessions) >= int(self.get_settings()["max_peers"]):
                        continue
                # Never handshake synchronously in the discovery thread: one unreachable node would stall the discovery loop
                # for 5-12 seconds and all later heartbeats/beacons are missed, appearing as "online, then offline".
                threading.Thread(target=self.connect, args=("127.0.0.1", port, True),
                                 daemon=True).start()
            except Exception:
                continue

    # ---------------- UDP auto-discovery ----------------
    def _discovery_loop(self) -> None:
        sock = self._disc_sock
        if sock is None:
            return
        sock.settimeout(1.0)
        last_beacon = 0.0
        last_local = 0.0
        while self.running:
            try:
                if time.time() - last_local > 3:
                    last_local = time.time()
                    self._publish_local_presence()
                    self._scan_local_presence()
                if self.local_only:
                    time.sleep(0.5)
                    continue
                if time.time() - last_beacon > 10:
                    last_beacon = time.time()
                    net_info = self._network_info()
                    beacon = json.dumps({
                        "t": "presence", "node": self.node_id,
                        "p2p": self.p2p_port, "height": self.chain.height,
                        "online": len(self.chain.registry),
                        "admin": self.chain.has_admin(),
                        "network_id": self._network_id(),
                        "name": net_info.get("name", ""),
                        "genesis": net_info.get("genesis", ""),
                        "admin_fingerprint": net_info.get("admin_fingerprint", ""),
                        "relay_ep": self._relay_endpoint(),
                        "edition": ED.EDITION,
                        "app_version": APP_VERSION,
                    }).encode()
                    # Cross-device discovery uses WiFi broadcast: normal nodes listen on the default 39601, and packets go only to
                    # "default port + this device's actual discovery port" (at most 2), avoiding packets to 40 ports x several
                    # broadcast addresses every 10s, which amplifies airtime on multi-client WiFi. Avoided ports only matter for
                    # local multi-instance, covered by the local presence file and the loopback scan, not by WiFi broadcast.
                    # Loopback does not cross the WiFi airtime, so keep default + avoided port scanning for local multi-instance.
                    lan_ports = {39601, int(self.discovery_port)}
                    for dst in self._lan_broadcasts():
                        if dst == "127.0.0.1":
                            continue
                        for p in lan_ports:
                            try:
                                sock.sendto(beacon, (dst, p))
                            except Exception:
                                pass
                    # Known entries are also broadcast, helping across subnets
                    loop_ports = [int(self.discovery_port)]
                    for i in range(0, 40):
                        p = 39601 + i * 10
                        if p not in loop_ports:
                            loop_ports.append(p)
                    for p in loop_ports:
                        try:
                            sock.sendto(beacon, ("127.0.0.1", p))
                        except Exception:
                            pass
                    # Even with a different current network code, discovered networks are written into the directory:
                    for addr in self._bootstrap_addrs():
                        try:
                            host, port = self._split_endpoint(addr)
                            if host is not None:
                                sock.sendto(beacon, (host, int(port)))
                        except Exception:
                            pass
                data, addr = sock.recvfrom(4096)
                msg = json.loads(data.decode())
                if msg.get("t") != "presence":
                    continue
                if msg.get("node") == self.node_id:
                    continue
                # the public sign-in page reads that directory to show codes of newly created networks, otherwise only the old code appears.
                # One machine may run several nodes
                if self.on_catalog and msg.get("network_id"):
                    self.on_catalog([{
                        "network_id": msg.get("network_id"),
                        "name": msg.get("name", ""),
                        "genesis": msg.get("genesis", ""),
                        "admin_fingerprint": msg.get("admin_fingerprint", ""),
                        "height": int(msg.get("height", 0) or 0),
                        "ready": bool(msg.get("admin")),
                        "last_seen": int(time.time()),
                        "edition": msg.get("edition", ""),
                    }])
                if self._network_mismatch(msg.get("network_id")):
                    continue
                if bool(msg.get("admin")):
                    self._mark_peer_admin()
                self._record_peer_version(msg.get("node"), msg.get("app_version"),
                                          msg.get("edition"), msg.get("upd_files"))
                if addr[0] in ("0.0.0.0",):
                    continue
                port = int(msg.get("p2p", self.p2p_port))
                ep_host = addr[0]
                if ep_host in ("127.0.0.1", "::1"):
                    derived_ep = ""
                elif ":" in ep_host:
                    derived_ep = f"[{ep_host}]:{port}"
                else:
                    derived_ep = f"{ep_host}:{port}"
                relay_ep = msg.get("relay_ep") or derived_ep
                self._note_relay(msg.get("node"), relay_ep)
                # Aligned with _scan_local_presence: when a live session already exists for the same node, do not start
                try:
                    local_ip = socket.gethostbyname(socket.gethostname())
                except Exception:
                    local_ip = ""
                if port == self.p2p_port and addr[0] in ("127.0.0.1", local_ip):
                    continue
                with self.sessions_lock:
                    if len(self.sessions) >= int(self.get_settings()["max_peers"]):
                        continue
                    # another handshake thread, avoiding repeated dialling when phone ports/addresses drift or multi-address discovery.
                    #Directed broadcast for common home/office subnets plus the global broadcast, compatible with macOS/Windows/Android.
                    already_connected = any(
                        s.alive and s.remote_id == msg.get("node")
                        for s in self.sessions.values())
                if already_connected:
                    continue
                threading.Thread(target=self.connect, args=(addr[0], port, True),
                                 daemon=True).start()
            except socket.timeout:
                continue
            except Exception:
                continue

    def _lan_broadcasts(self) -> List[str]:
        """Deduplicate, keeping order"""
        out = ["255.255.255.255", "127.0.0.1"]
        ips = set()
        try:
            ips.add(socket.gethostbyname(socket.gethostname()))
        except Exception:
            pass
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ips.add(info[4][0])
        except Exception:
            pass
        for ip in ips:
            if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                              "172.19.", "172.2", "172.30.", "172.31.")):
                out.append(".".join(ip.split(".")[:3] + ["255"]))
        return list(dict.fromkeys(out))

    def _bootstrap_addrs(self) -> List[str]:
        out = list(self.get_settings().get("bootstrap_peers", []) or [])
        out.extend(self.bootstrap_extra)
        out.extend(self._fresh_relay_addrs())
        if self.entry_manager:
            for e in self.entry_manager.load_entries(int(self.get_settings()["entry_ttl_sec"])):
                if e["addr"] not in out:
                    out.append(e["addr"])
        # ---------------- Maintenance: reconnect, reputation, shard migration ----------------
        seen, dedup = set(), []
        for a in out:
            if a not in seen:
                seen.add(a)
                dedup.append(a)
        return dedup

    # Push the local installer manifest to online neighbours every 30 seconds; packages uploaded after the handshake
    def _maintenance_loop(self) -> None:
        upd_tick = 0
        while self.running:
            time.sleep(6)
            try:
                self._reconnect_bootstrap()
                self._retry_outbox()
                self._reap_bad_peers()
                self._ensure_shards()
                # then refresh in their update dialogs without reconnecting.
                # so a package uploaded after the handshake still refreshes in their update dialog without reconnecting.
                upd_tick += 1
                if upd_tick >= 5:
                    upd_tick = 0
                    self.broadcast_upd_sync()
                if self._rep_dirty and time.time() - self._rep_last_save > 15:
                    self._rep_last_save = time.time()
                    self._save_rep()
            except Exception:
                continue

    def _bootstrap_connect_once(self) -> None:
        """Try known entries at startup at once, without waiting for the 6-second maintenance cycle."""
        for addr in self._bootstrap_addrs()[:16]:
            try:
                host, port = self._split_endpoint(addr)
                if host is None:
                    continue
                if host in ("127.0.0.1", "localhost") and int(port) == self.p2p_port:
                    continue
                threading.Thread(target=self.connect, args=(host, int(port)),
                                 daemon=True).start()
            except Exception:
                continue

    def _reconnect_bootstrap(self) -> None:
        with self.sessions_lock:
            active = {k for k, v in self.sessions.items() if v.alive}
        for addr in self._bootstrap_addrs()[:16]:
            if addr in active:
                continue
            try:
                host, port = self._split_endpoint(addr)
                if host is None:
                    continue
                if host in ("127.0.0.1", "localhost") and int(port) == self.p2p_port:
                    continue
                threading.Thread(target=self.connect, args=(host, int(port)),
                                 daemon=True).start()
            except Exception:
                continue

    def _reap_bad_peers(self) -> None:
        threshold = int(self.get_settings().get("ban_threshold", -20))
        with self.sessions_lock:
            for addr, s in list(self.sessions.items()):
                if s.reputation <= threshold:
                    self._flush_session_rep(s)
                    self.ban_list[s.remote_id] = time.time() + 600
                    s.close()
                    self.sessions.pop(addr, None)
                    self.log("banned peer", addr)

    def _ensure_shards(self) -> None:
        """Try to migrate/rebuild shards after a neighbour disconnects (triggered by the node holding full state)"""
        if not self.mailbox:
            pass
        # Shard master redistribution is triggered by Core via redistribute; only expiry cleanup happens here
        now = time.time()
        for sid, meta in list(self.shard_meta.items()):
            if now - float(meta.get("ts", now)) > 3600 * 24:
                self.shards.pop(sid, None)
                self.shard_meta.pop(sid, None)
                self._remove_shard_file(sid)

    # ---------------- Shard hosting ----------------
    def distribute_shards(self, shard_id: str, share_map: Dict[str, bytes]) -> Dict[str, str]:
        """Host (address or self:i -> encrypted shards) on neighbours; keep one copy locally"""
        placed = {}
        with self.sessions_lock:
            sessions = {k: v for k, v in self.sessions.items() if v.alive}
        for key, blob in share_map.items():
            if key.startswith("self"):
                sid = f"{shard_id}#{key}"
                self.shards[sid] = blob
                self.shard_meta[sid] = {"owner": self.node_id, "ts": time.time()}
                self._persist_shard(sid)
                placed[key] = sid
                continue
            sess = sessions.get(key)
            if not sess:
                # Neighbour disconnected: hold that share locally and wait for migration
                sid = f"{shard_id}#self:{len(placed)}"
                self.shards[sid] = blob
                self.shard_meta[sid] = {"owner": self.node_id, "ts": time.time()}
                self._persist_shard(sid)
                placed[f"self:{len(placed)}"] = sid
                continue
            sid = f"{shard_id}#{key}"
            req = rand_bytes(8).hex()
            waiter = [None, threading.Event()]
            with self._pend_lock:
                self._pend[req] = waiter
            try:
                sess.send({"t": "shard_put", "sid": sid, "blob": b64e(blob),
                           "owner": self.node_id, "k": None, "n": None,
                           "req": req})
                waiter[1].wait(2.0)
                ack = waiter[0]
            finally:
                with self._pend_lock:
                    self._pend.pop(req, None)
            if not ack or ack.get("ok") is not True:
                # Peer refused (capacity/closed hosting/timeout): hold it locally so no fake holder exists
                sid = f"{shard_id}#self:{len(placed)}"
                self.shards[sid] = blob
                self.shard_meta[sid] = {"owner": self.node_id, "ts": time.time()}
                self._persist_shard(sid)
                placed[f"self:{len(placed)}"] = sid
                self.log("shard rejected, kept locally", key, ack and ack.get("reason"))
                continue
            self.shard_meta[sid] = {"owner": self.node_id, "ts": time.time()}
            placed[key] = sid
        return placed

    def fetch_shard(self, sid: str, timeout: float = 3.0) -> Optional[bytes]:
        if "#self" in sid:
            return self.shards.get(sid)
        resp = self.request({"t": "shard_get", "sid": sid}, timeout)
        if resp and resp.get("blob"):
            return b64d(resp["blob"])
        return None

    def challenge_shard(self, sid: str, timeout: float = 3.0) -> Optional[bool]:
        """Run one storage challenge against the neighbour holding this shard; returns whether it passed."""
        nonce = rand_bytes(8).hex()
        resp = self.request({"t": "shard_challenge", "sid": sid,
                             "nonce": nonce}, timeout)
        if not resp or resp.get("hash") is None:
            self.challenges_failed += 1
            return False
        blob = self.shards.get(sid)
        if blob is None:
            # The challenger has no plaintext locally: fetch the shard back first, then verify the content hash with the same nonce
            got = self.request({"t": "shard_get", "sid": sid}, timeout)
            if not got or not got.get("blob"):
                self.challenges_failed += 1
                return False
            blob = b64d(got["blob"])
        ok = resp.get("hash") == sha256(blob + str(resp.get("nonce", nonce)).encode()).hex()
        if ok:
            self.challenges_passed += 1
        else:
            self.challenges_failed += 1
        return ok

    def drop_shard(self, sid: str) -> None:
        self.shards.pop(sid, None)
        self.shard_meta.pop(sid, None)
        self._remove_shard_file(sid)
        self._broadcast({"t": "shard_drop", "sid": sid})

    def drop_shard_prefix(self, prefix: str) -> int:
        """Destroy all shards of a user/slot (including neighbour copies)"""
        n = 0
        for sid in list(self.shards.keys()):
            if sid.startswith(prefix):
                self.shards.pop(sid, None)
                self.shard_meta.pop(sid, None)
                self._remove_shard_file(sid)
                n += 1
        self._broadcast({"t": "shard_drop_prefix", "prefix": prefix})
        return n

    def announce_revoke(self, user_id: str) -> None:
        self.log("revoke announced", user_id)

    # ---------------- File shards ----------------
    def store_file(self, fid: str, chunks: List[bytes]) -> None:
        self.file_store[fid] = chunks

    def _file_chunk_path(self, fid: str, idx: int) -> str:
        import re as _re
        safe = _re.sub(r"[^A-Za-z0-9_.-]", "_", str(fid))[:80] or "f"
        return os.path.join(self.data_dir, "files", safe, f"{int(idx)}.bin")

    def persist_file_chunk(self, fid: str, idx: int, blob: bytes) -> None:
        """Persist a shard to disk so transfers resume after a node/app restart."""
        try:
            p = self._file_chunk_path(fid, idx)
            AR.write_bytes(self._key, p, blob, b"file_chunk")
        except Exception as e:
            self.log("file chunk persist failed", str(fid), idx, str(e))

    def load_file_chunk(self, fid: str, idx: int) -> Optional[bytes]:
        try:
            p = self._file_chunk_path(fid, idx)
            if os.path.isfile(p):
                return AR.read_bytes(self._key, p, b"file_chunk")
        except Exception:
            return None
        return None

    def has_file_chunk(self, fid: str, idx: int) -> bool:
        local = self.file_store.get(fid)
        if local and 0 <= idx < len(local) and local[idx]:
            return True
        return os.path.isfile(self._file_chunk_path(fid, idx))

    def fetch_file_chunk(self, fid: str, idx: int, timeout: float = 4.0) -> Optional[bytes]:
        resp = self.request({"t": "file_get", "fid": fid, "idx": idx}, timeout)
        if resp and resp.get("data"):
            return b64d(resp["data"])
        return None

    def _relay_file_many(self, fid: str, idxs: List[int], exclude: str = "",
                         ttl: int = 1, timeout: float = 5.0) -> Dict[int, bytes]:
        """With no local shard, fetch one hop from other neighbours; returns {idx: bytes}."""
        want = [int(i) for i in (idxs or [])][:32]
        if not want or ttl <= 0:
            return {}
        req = rand_bytes(8).hex()
        waiter = [None, threading.Event()]
        with self._pend_lock:
            self._pend[req] = waiter
        try:
            payload = {"t": "file_get_many", "fid": fid, "idxs": want,
                       "ttl": ttl - 1, "req": req}
            with self.sessions_lock:
                sessions = [s for s in self.sessions.values()
                            if s.alive and s.remote_id != exclude]
            if sessions:
                for s in sessions:
                    s.send(payload)
            else:
                self._broadcast(payload)
            waiter[1].wait(timeout)
            reply = waiter[0]
        finally:
            with self._pend_lock:
                self._pend.pop(req, None)
        out: Dict[int, bytes] = {}
        if reply:
            for it in (reply.get("items") or []):
                try:
                    i = int(it.get("idx"))
                except (TypeError, ValueError):
                    continue
                if it.get("data"):
                    out[i] = b64d(it["data"])
        return out

    def fetch_file_chunks(self, fid: str, idxs: List[int],
                          timeout: float = 6.0) -> Dict[int, bytes]:
        """Bulk shard fetch (up to 32 per round trip), returning {idx: bytes}"""
        want = [int(i) for i in (idxs or [])][:32]
        if not want:
            return {}
        out: Dict[int, bytes] = {}
        local = self.file_store.get(fid)
        for i in want:
            if local and 0 <= i < len(local) and local[i]:
                out[i] = local[i]
            else:
                disk = self.load_file_chunk(fid, i)
                if disk:
                    out[i] = disk
        need = [i for i in want if i not in out]
        if not need:
            return out
        t0 = time.time()
        got = self.request_file_many(fid, need, timeout)
        self.log("file_get_many resp", fid, len(need),
                 round(time.time() - t0, 2), bool(got))
        out.update(got)
        # Older nodes: when the bulk protocol gets no response or lacks shards, fall back to single file_get per chunk.
        # Older backends ignore file_get_many and would return empty, leaving new clients at 0 chunks and wrongly "peer offline".
        leftover = [i for i in need if i not in out]
        for i in leftover:
            try:
                one = self.request({"t": "file_get", "fid": fid, "idx": i},
                                   timeout=min(timeout, 3.0))
                if one and one.get("data"):
                    out[i] = b64d(one["data"])
            except Exception:
                continue
        return out

    def uptime(self) -> int:
        return int(time.time() - self.started_at)
