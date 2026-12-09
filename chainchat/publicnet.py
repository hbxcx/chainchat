"""Public discovery / relay: uses public MQTT brokers as serverless rendezvous points.

Design goals:
- Nodes with the same network_id join the same topic automatically, without knowing any IP.
- Only three kinds of data: public chain snapshots/blocks/transactions, end-to-end encrypted envelopes, online user lists.
- Chat envelopes are already X25519 + ChaCha20-Poly1305 encrypted before leaving the device,
  so the public broker only sees ciphertext and metadata.
- No third-party Python packages: a minimal MQTT 3.1.1 subset implemented directly.

Retries silently on failure; LAN discovery and existing seed nodes keep working independently."""
from __future__ import annotations

import hashlib
import json
import queue
import socket
import ssl
import threading
import time
from collections import deque
from typing import Optional

from .version import APP_VERSION
from . import edition as ED


# Envelope freshness window: live network entries (P2P direct / MQTT relay) drop clearly stale
# or future-dated replay frames. Offline mailbox draining uses the local mailbox path, not the network entry,
# so messages days old still deliver normally, outside this window. The window is deliberately wide for weak links/relay latency.
ENVELOPE_MAX_AGE = 24 * 3600      # Maximum allowed past time (seconds)
ENVELOPE_FUTURE_SKEW = 300        # Maximum allowed future clock skew (seconds)


def envelope_fresh(env: dict, now: Optional[float] = None) -> bool:
    """Whether a live network envelope is inside the freshness window; missing/invalid ts is allowed through, left to decryption and idempotency."""
    try:
        ts = float(env.get("ts") or 0)
    except (TypeError, ValueError):
        return True
    if ts <= 0:
        return True
    cur = time.time() if now is None else float(now)
    if ts > cur + ENVELOPE_FUTURE_SKEW:
        return False
    if cur - ts > ENVELOPE_MAX_AGE:
        return False
    return True


def _mqtt_len(n: int) -> bytes:
    out = bytearray()
    while True:
        digit = n % 128
        n //= 128
        if n:
            digit |= 0x80
        out.append(digit)
        if not n:
            return bytes(out)


def _mqtt_packet(flags: int, payload: bytes) -> bytes:
    return bytes([flags]) + _mqtt_len(len(payload)) + payload


def _mqtt_utf8(value: str) -> bytes:
    raw = str(value).encode("utf-8")
    return len(raw).to_bytes(2, "big") + raw


class PublicRelay:
    """A background thread: connect to the public broker, subscribe to network topics, send/receive minimal messages."""

    # All networks share one "network directory" topic, so phones/other machines not on the same
    # LAN can still discover newly initialized network codes. The directory holds only public info, no users or messages.
    CATALOG_TOPIC = "chainchat/v1/catalog"

    def __init__(self, node):
        self.node = node
        self.core = node.core
        self.topic = ""
        self.running = False
        self._sock: Optional[socket.socket] = None
        self._lock = threading.Lock()
        self._last_connect = 0.0
        self._last_rx = 0.0
        self._last_ping = 0.0
        self._last_pingresp = 0.0
        self._last_snapshot = 0.0
        self._pid = 1
        self._thread: Optional[threading.Thread] = None
        self._seen_blocks: set = set()
        self._relay_users: dict = {}
        # Node-level "last time heard": refreshed whenever that node publishes any packet carrying a node
        # field (presence / upd_sync / snapshot request). Free broker clusters occasionally drop forwarded
        # subscription messages, so a 20-second presence frame alone could leave one subscriber without a
        # phone's online announcement for a long time (backend online, public client offline).
        self._node_heard: dict = {}
        self._conn_sig = ("", 0)
        self._last_catalog = 0.0
        self._last_snapshot_request = 0.0
        self.last_error = ""
        # Outbound priority: snapshots (hundreds of KB) go on the low-priority lane, at most one per round;
        # envelopes/transactions/online/directory/blocks stay high priority and go out at once, never stuck behind a big packet.
        self._send_lock = threading.Lock()
        self._out_high: deque = deque()
        self._out_low: deque = deque()
        self._tls_error = ""
        self._replaying = False
        self._last_replay = 0.0
        self._last_snapshot_bytes = 0
        # Subscription self-healing / silence watchdog / behind-chain catch-up: on 4G mobile links the
        # "send works, receive does not" pattern is common (announcements get out, others' never arrive),
        # showing as a frozen old version, no new packages in the update dialog and a chain height that never grows.
        self._last_msg = 0.0
        self._last_sub = 0.0
        self._peer_height = 0
        self._last_behind_log = 0.0
        self._last_gap_req = 0.0
        self._sync_since = 0.0
        self._silent_resets = 0
        # This disconnect is an active reset on half-open/silence/idle (the broker is probably still up),
        # distinguished from real connect failures: the former reconnects in 1 second without exponential backoff.
        self._force_reset = False
        # Inbound heavy messages (snapshot/block/transaction/envelope/snapshot reply/update chunk) are processed
        # serially by a single worker thread; the pump thread only receives packets and dispatches light control
        # messages like presence/netcatalog immediately. Otherwise restore_snapshot/offer_block on the pump thread
        # would hold the chain lock for tens of seconds while the socket is unread, the kernel buffer fills up,
        # PINGRESP times out and presence frames starve, hiding cross-network online nodes (e.g. ppp) from the list.
        self._inbound_q: "queue.Queue[Optional[dict]]" = queue.Queue(maxsize=300)
        self._inbound_thread: Optional[threading.Thread] = None
        self._inbound_dropped = 0
        # Throttle forced full-chain snapshot sends on administrator reconnect (persists across reconnects), so pingresp
        # jitter never re-pushes hundreds of KB of prefix snapshots on every reconnect, hogging the pump and uplink.
        self._last_admin_snap = 0.0
        # A dedicated outbound sender thread: pump/worker threads only enqueue and the sender serialises sendall,
        # so big snapshots or block batches never block receiving from the pump thread (measured Recv-Q buildup,
        # pingresp timeouts, starved presence frames). Control packets (PINGREQ/SUBSCRIBE) still use _write_packet,
        # sharing _send_lock to serialise writes to the same TLS socket.
        self._sender_thread: Optional[threading.Thread] = None
        self._sender_wake = threading.Event()

    @property
    def connected(self) -> bool:
        return bool(self.running and self._sock is not None)

    # ---------- Lifecycle ----------
    def start(self) -> None:
        if self.running:
            return
        self.running = True
        if self._inbound_thread is None or not self._inbound_thread.is_alive():
            self._inbound_thread = threading.Thread(target=self._inbound_worker,
                                                     daemon=True)
            self._inbound_thread.start()
        if self._sender_thread is None or not self._sender_thread.is_alive():
            self._sender_thread = threading.Thread(target=self._sender_loop,
                                                    daemon=True)
            self._sender_thread.start()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.running = False
        self._close()
        # Ask the inbound worker to exit and wait for it to finish the current message (at most 2 seconds).
        try:
            self._inbound_q.put_nowait(None)
        except Exception:
            pass
        wt = self._inbound_thread
        if wt and wt.is_alive() and wt is not threading.current_thread():
            wt.join(timeout=2)
        self._sender_wake.set()
        st = self._sender_thread
        if st and st.is_alive() and st is not threading.current_thread():
            st.join(timeout=2)
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2)

    def _enabled(self) -> bool:
        try:
            st = self.node.get_settings()
            return bool(st.get("public_relay_enabled", True))
        except Exception:
            return True

    def _host_port(self):
        st = self.node.get_settings()
        host = str(st.get("public_relay_host") or "broker.emqx.io").strip()
        tls = bool(st.get("public_relay_tls", True))
        try:
            port = int(st.get("public_relay_port") or (8883 if tls else 1883))
        except Exception:
            port = 8883 if tls else 1883
        # On standard-port/encryption mismatch, correct it by encryption mode: a leftover plaintext 1883
        # plus TLS would hit a plaintext port and be disconnected. Custom non-standard ports stay untouched.
        if tls and port == 1883:
            port = 8883
        elif not tls and port == 8883:
            port = 1883
        return host, port, tls

    @staticmethod
    def topic_for_net(net: str) -> str:
        net = str(net or "").strip()
        if not net:
            return ""
        h = hashlib.sha256(("chainchat-public|" + net).encode()).hexdigest()[:20]
        return f"chainchat/v1/{h}"

    def _make_topic(self) -> str:
        nid = self.node._network_id()
        if not nid:
            return ""
        return self.topic_for_net(nid)

    # ---------- Main loop ----------
    def _loop(self) -> None:
        backoff = 2.0
        logged_err = ""
        while self.running:
            try:
                if not self._enabled():
                    if self._sock is not None:
                        self._close()
                    time.sleep(2)
                    continue
                topic = self._make_topic()
                if not topic:
                    time.sleep(2)
                    continue
                host, port, tls = self._host_port()
                if (host, port, tls) != self._conn_sig:
                    self._conn_sig = (host, port, tls)
                    self._close()
                if topic != self.topic:
                    self.topic = topic
                    self._close()
                if self._sock is None:
                    self._connect()
                    backoff = 2.0
                    self.last_error = ""
                    logged_err = ""
                    self._on_connected()
                self._pump()
            except Exception as e:
                self.last_error = str(e)[:120]
                self._close()
                if not self.running:
                    break
                # Relay failures used to be silent, so phones saw "0 neighbours" with no reason;
                # log only when the error text changes, so retries never flood the log.
                err = self.last_error
                if err and err != logged_err:
                    logged_err = err
                    try:
                        self.node.log(f"Public relay offline: {err}")
                    except Exception:
                        pass
                if self._force_reset:
                    # Actively judged half-open/silent disconnect: the broker is probably up, so reconnect fast
                    # without exponential backoff; reset the backoff base, leaving it for real connect failures.
                    self._force_reset = False
                    time.sleep(1.0)
                    backoff = 2.0
                else:
                    time.sleep(backoff)
                    backoff = min(15.0, backoff * 1.6)

    def _connect(self) -> None:
        host, port, tls = self._host_port()
        sock = None
        last_err: Optional[Exception] = None
        # Prefer the current config; when unreachable, try the other standard combination (TLS 8883 <-> plain 1883),
        # covering brokers exposing only one mode and legacy port/encryption mismatches.
        attempts = [(host, port, tls)]
        alt_port = 1883 if tls else 8883
        alt_tls = not tls
        if (host, alt_port, alt_tls) not in attempts:
            attempts.append((host, alt_port, alt_tls))
        for h, p, use_tls in attempts:
            raw = None
            try:
                raw = socket.create_connection((h, p), timeout=8)
                if use_tls:
                    try:
                        ctx = ssl.create_default_context()
                        raw = ctx.wrap_socket(raw, server_hostname=h)
                    except ssl.SSLCertVerificationError as e:
                        # Trimmed Python builds such as Android (Chaquopy) have no system CA bundle, so
                        # verification always fails and the relay could never connect, breaking cross-network. The public broker
                        # only carries public data and end-to-end ciphertext, so fall back to connecting without TLS verification,
                        # logging the reason once for diagnosis.
                        self._tls_error = str(e)[:120]
                        try:
                            raw.close()
                        except Exception:
                            pass
                        raw = socket.create_connection((h, p), timeout=8)
                        ctx = ssl._create_unverified_context()
                        raw = ctx.wrap_socket(raw, server_hostname=h)
                raw.settimeout(2.0)
                sock = raw
                break
            except Exception as e:
                last_err = e
                try:
                    if raw:
                        raw.close()
                except Exception:
                    pass
        if sock is None:
            raise RuntimeError(f"MQTT connect failed: {last_err}")
        self._sock = sock
        self._last_connect = time.time()
        self._last_rx = time.time()
        self._last_ping = time.time()
        cid = ("cc" + self.node.node_id)[:22]
        payload = b"\x00\x04MQTT\x04\x02\x00\x3c" + _mqtt_utf8(cid)
        sock.sendall(_mqtt_packet(0x10, payload))
        # Wait for CONNACK
        deadline = time.time() + 6
        while time.time() < deadline:
            pkt = self._read_packet()
            if pkt is None:
                continue
            first, body = pkt
            if (first & 0xF0) == 0x20:
                if body and body[-1] != 0:
                    raise RuntimeError("MQTT CONNACK rejected")
                return
        raise RuntimeError("MQTT CONNACK timeout")

    def _on_connected(self) -> None:
        if self._tls_error:
            try:
                self.node.log("Public relay TLS verify unavailable, "
                              f"using unverified TLS: {self._tls_error}")
            except Exception:
                pass
            self._tls_error = ""
        self._subscribe(self.topic)
        self._subscribe(self.CATALOG_TOPIC)
        self._last_sub = time.time()
        self._last_msg = time.time()
        self._last_pingresp = time.time()
        self._force_reset = False
        # After reconnect/first coming online, immediately resend outbound envelopes queued while offline, skipping the 6-second cooldown.
        try:
            self.node._retry_outbox(force=True)
        except Exception:
            pass
        self._last_snapshot = 0.0
        self._last_catalog = 0.0
        # Only an administrator node pushes a full-chain snapshot once after connecting; ordinary clients answer
        # on demand, so not every node re-pushes the whole chain (hundreds of KB) over 4G uplink on each reconnect.
        # Half-open jitter (lost pingresp) can trigger this callback repeatedly in a short time; throttle 90s across reconnects
        # so each reconnect does not re-push prefix snapshots and hog the pump/uplink, worsening receive blocking.
        now_conn = time.time()
        if ED.IS_ADMIN_EDITION and now_conn - self._last_admin_snap > 90:
            self._last_admin_snap = now_conn
            self._publish_snapshot(force=True)
        self._publish_presence(force=True)
        self._publish_catalog(force=True)
        # Announce the installer manifest again right after reconnecting: the upd_sync round during the outage was lost,
        # and others (especially relay-only phones) would wait up to 30 seconds for the maintenance cycle, showing
        # "no downloadable packages" in the update dialog meanwhile.
        try:
            self.node.broadcast_upd_sync()
        except Exception:
            pass
        # New nodes and reconnects actively request one chain snapshot; existing nodes answer on the topic.
        self._publish(self._snapshot_request())

    def _subscribe(self, topic: str) -> None:
        pid = self._next_pid()
        payload = pid.to_bytes(2, "big") + _mqtt_utf8(topic) + b"\x00"
        self._write_packet(_mqtt_packet(0x82, payload))

    def _next_pid(self) -> int:
        self._pid = (self._pid + 1) % 65535
        return self._pid or 1

    # ---------- Send/receive ----------
    def _recv_exact(self, sock, n, deadline):
        """Read exactly n bytes; keep waiting when a read times out mid-way and never drop half a packet.

        Pushing a large packet across a cross-border public rendezvous takes tens of seconds; with the old 2-second
        socket timeout the body was declared timed out halfway and dropped, but the header was already consumed,
        misaligning all later traffic - \"chunks mysteriously lost\". Abandon only when the whole packet exceeds the deadline.
        """
        buf = bytearray()
        while len(buf) < n:
            if time.time() > deadline:
                return None
            try:
                chunk = sock.recv(min(n - len(buf), 65536))
            except socket.timeout:
                continue
            if not chunk:
                raise OSError("closed")
            buf.extend(chunk)
        return bytes(buf)

    def _read_packet(self):
        sock = self._sock
        if sock is None:
            return None
        try:
            head = sock.recv(1)
            if not head:
                raise OSError("closed")
            first = head[0]
            mult, length, pos = 1, 0, 0
            while True:
                b = sock.recv(1)
                if not b:
                    raise OSError("closed")
                digit = b[0]
                length += (digit & 127) * mult
                mult *= 128
                pos += 1
                if not (digit & 128) or pos > 4:
                    break
            body = self._recv_exact(sock, length, time.time() + 45.0)
            if body is None:
                # A packet that never completes: better to disconnect and reconnect than let misaligned data pollute the stream.
                raise OSError("packet timeout")
            self._last_rx = time.time()
            return first, body
        except socket.timeout:
            return None

    def _pump(self) -> None:
        if self._sock is None:
            return
        self._drain_out()
        pkt = self._read_packet()
        if pkt is not None:
            first, body = pkt
            typ = first & 0xF0
            if typ == 0x30:
                self._handle_publish(first, body)
            elif typ == 0x90:
                pass  # SUBACK
            elif typ == 0xD0:
                self._last_pingresp = time.time()  # PINGRESP: the link is alive in both directions
        now = time.time()
        if now - self._last_ping > 20:
            self._last_ping = now
            try:
                self._write_packet(_mqtt_packet(0xC0, b""))
            except Exception:
                self._close()
                raise
        if now - self._last_rx > 90:
            self._force_reset = True
            self._close()
            raise OSError("MQTT idle timeout")
        # PINGRESP heartbeat reconciliation: heartbeat sent but no reply means the connection is half-open
        # (TCP still up, downstream silently dropped by broker/NAT); disconnect and reconnect actively.
        if self._last_pingresp and now - self._last_pingresp > 40:
            self._force_reset = True
            self._close()
            raise OSError("MQTT pingresp lost")
        # Subscription self-healing: on 4G/mobile, SUBSCRIBE sometimes does not take effect (publish works, others' packets do not arrive),
        # showing as a frozen old version, an empty update list and a chain height that never moves. Resend the subscription every 20 seconds;
        # it is idempotent for the broker and costs almost nothing.
        if now - self._last_sub > 20:
            self._last_sub = now
            try:
                self._subscribe(self.topic)
                self._subscribe(self.CATALOG_TOPIC)
            except Exception:
                self._close()
                raise
        # Silence watchdog: other nodes exist in this network (their announcements were received before),
        # yet the downstream has carried nothing for 45 seconds, so the subscription or connection is half-dead;
        # disconnect and reconnect instead of showing "relay connected" while nothing arrives.
        if self._last_msg and now - self._last_msg > 45 and \
                (self._peer_height > 0 or
                 bool(getattr(self.node, "peer_versions", {}))):
            self._silent_resets += 1
            self._force_reset = True
            self._close()
            raise OSError("MQTT silent (no inbound 45s)")
        # Behind-chain catch-up: someone in the directory reports a height above this device's, meaning block broadcasts
        # were missed (old code just waited forever, never catching up), so actively request a full chain snapshot.
        try:
            behind = int(self.core.chain.height) < int(self._peer_height) - 1
        except Exception:
            behind = False
        if behind and self.core.chain.has_admin() and \
                now - self._last_snapshot_request > 20:
            self._last_snapshot_request = now
            self._publish(self._snapshot_request())
            if now - self._last_behind_log > 120:
                self._last_behind_log = now
                try:
                    self.node.log("Public chain behind catalog "
                                  f"({self.core.chain.height}<{self._peer_height}); "
                                  "requesting snapshot")
                except Exception:
                    pass
        # Online status is renewed per node: as long as the node keeps sending any packet it stays online; a whole node
        # must be silent for 75 seconds to go offline, so a few dropped presence frames cannot keep status inconsistent.
        if now - getattr(self, "_last_presence_refresh", 0) > 10:
            self._last_presence_refresh = now
            try:
                self._refresh_relay_presence()
            except Exception:
                pass
        # Periodically resend the online list; chain snapshots are only sent at startup/reconnect, to limit traffic
        if now - getattr(self, "_last_presence", 0) > 20:
            self._publish_presence(force=False)
        if now - getattr(self, "_last_catalog", 0) > 30:
            self._publish_catalog(force=False)
        # A new node not yet synced to the administrator periodically requests one more chain snapshot, in case the first packet was lost.
        # 15 seconds is enough: re-pushing large packets too often crushes mobile links and never completes anyway.
        if self.core.network_id and not self.core.chain.has_admin():
            if not self._sync_since:
                self._sync_since = now
            if now - self._sync_since > 75:
                # Still no administrator after asking for 75 seconds means the downstream receives nothing at all
                # (the classic "can send but cannot receive"), so reconnect instead of waiting forever.
                self._sync_since = 0.0
                self._silent_resets += 1
                try:
                    self.node.log("Public relay inbound stalled during sync; "
                                  "reconnecting")
                except Exception:
                    pass
                self._close()
                raise OSError("MQTT sync stalled")
            if now - self._last_snapshot_request > 15:
                self._last_snapshot_request = now
                self._publish(self._snapshot_request())
        else:
            self._sync_since = 0.0

    def _close(self) -> None:
        # Detaching the socket must use the same lock as writes: otherwise the write thread holds the old sock in
        # sendall while the close thread closes it, and OpenSSL memmoves on a freed BIO buffer, segfaulting
        # the backend process (seen twice on macOS after long idle).
        with self._send_lock:
            sock = self._sock
            self._sock = None
        if sock is None:
            return
        try:
            sock.sendall(_mqtt_packet(0xE0, b""))
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass

    def _drop_sock_locked(self) -> None:
        """ Detach the current socket under the lock; the actual close happens outside the lock in _close()."""
        self._sock = None

    def _write_packet(self, pkt: bytes) -> None:
        """ All writes to the TLS socket go through here: _send_lock serialises them, so two threads never"""
        with self._send_lock:
            sock = self._sock
            if sock is None:
                return
            try:
                sock.sendall(pkt)
            except Exception:
                self._drop_sock_locked()
                raise

    def _send_raw(self, packet: bytes) -> None:
        self._write_packet(packet)

    # Low-priority (large) message types: chain snapshots only. Blocks are a few KB and still go high priority immediately.
    _LOW_PRIORITY = {"snapshot"}

    def _flush_high_locked(self) -> None:
        """Flush the high-priority queue in order; the caller must hold _send_lock. On failure put it back at the head unchanged."""
        sock = self._sock
        if sock is None:
            return
        while self._out_high:
            pkt = self._out_high.popleft()
            try:
                sock.sendall(pkt)
            except Exception:
                self._out_high.appendleft(pkt)
                self._drop_sock_locked()
                return

    def _publish(self, obj: dict, topic: str = "", retain: bool = False) -> None:
        topic = topic or self.topic
        if not topic:
            return
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(raw) > 900_000:
            return
        payload = _mqtt_utf8(topic) + raw
        packet = _mqtt_packet(0x31 if retain else 0x30, payload)
        low = str(obj.get("t") or "") in self._LOW_PRIORITY
        with self._send_lock:
            q = self._out_low if low else self._out_high
            q.append(packet)
            while len(q) > (6 if low else 400):
                q.popleft()
        # Enqueue only; a dedicated sender thread sends serially, so calling threads (pump/worker/HTTP) never block
        # the MQTT receive loop on a slow uplink sendall.
        self._sender_wake.set()

    def _drain_out(self) -> None:
        """The pump thread no longer sends synchronously (so a big snapshot or slow uplink cannot block receiving); wake the dedicated sender."""
        self._sender_wake.set()

    def _sender_loop(self) -> None:
        """Dedicated sender thread: all high-priority small packets first, at most one low-priority (snapshot) per round."""
        while self.running:
            self._sender_wake.wait(timeout=0.5)
            self._sender_wake.clear()
            try:
                self._send_once()
            except Exception:
                # Send exceptions already detach the bad connection in _send_once/_write_packet; this is a safety net so
                # the sender thread never dies on one bad message.
                pass

    def _send_once(self) -> None:
        with self._send_lock:
            if self._sock is None:
                return
            self._flush_high_locked()
            if self._sock is None:
                return
            if self._out_low:
                pkt = self._out_low.popleft()
                try:
                    self._sock.sendall(pkt)
                except Exception:
                    self._out_low.appendleft(pkt)
                    self._drop_sock_locked()

    def _handle_publish(self, first: int, body: bytes) -> None:
        qos = (first >> 1) & 0x03
        pos = 0
        tlen = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        topic = body[pos:pos + tlen].decode("utf-8", "ignore")
        pos += tlen
        if qos:
            pos += 2
        if topic not in (self.topic, self.CATALOG_TOPIC):
            return
        # Any received packet belonging to this network/directory counts as "downstream alive",
        # fed to the silence watchdog so a half-dead connection never hangs silently.
        self._last_msg = time.time()
        try:
            msg = json.loads(body[pos:].decode("utf-8"))
        except Exception:
            return
        self._dispatch_inbound(msg)

    # Heavy messages that trigger chain rebuild/verification/persistence, chat callbacks or bulk replies move to a single
    # worker thread and are processed serially, keeping the MQTT pump receiving and presence frames unstarved by snapshots/blocks.
    _HEAVY_INBOUND = {
        "snapshot", "block", "tx", "envelope",
        "snapshot_request", "upd_net_req", "upd_net_data",
    }

    def _dispatch_inbound(self, msg: dict) -> None:
        if isinstance(msg, dict) and str(msg.get("t")) in self._HEAVY_INBOUND:
            try:
                self._inbound_q.put_nowait(msg)
            except queue.Full:
                # Worker stuck on slow chain sync with a full queue: drop this heavy message (never block the pump);
                # snapshots/blocks are filled in later by snapshot_request and block broadcasts; presence bypasses
                # this queue, so online status frames are never delayed by heavy backlog.
                self._inbound_dropped += 1
            return
        self._dispatch(msg)

    def _inbound_worker(self) -> None:
        while self.running:
            try:
                msg = self._inbound_q.get(timeout=0.5)
            except queue.Empty:
                continue
            except Exception:
                continue
            if msg is None:
                break
            try:
                self._dispatch(msg)
            except Exception as e:
                try:
                    self.node.log(f"Public relay inbound handle error: {e}")
                except Exception:
                    pass
            finally:
                try:
                    self._inbound_q.task_done()
                except Exception:
                    pass

    def _block_key(self, block: dict) -> str:
        return f"{block.get('index')}:{block.get('hash')}"

    def _handle_block(self, block: dict) -> bool:
        key = self._block_key(block)
        if key in self._seen_blocks:
            return False
        self._seen_blocks.add(key)
        if len(self._seen_blocks) > 5000:
            self._seen_blocks = set(list(self._seen_blocks)[-2000:])
        try:
            idx = int(block.get("index", -1))
        except Exception:
            idx = -1
        # A jumped block (several missed in between) means this device is behind: request a backfill with the height at once,
        # sending only suffix blocks, without waiting for a directory announcement or the next periodic poll.
        try:
            if idx > int(self.core.chain.height) + 1:
                now_ts = time.time()
                if now_ts - getattr(self, "_last_gap_req", 0.0) > 5:
                    self._last_gap_req = now_ts
                    self._publish(self._snapshot_request())
        except Exception:
            pass
        try:
            accepted = bool(self.core.chain.offer_block(block))
            if accepted:
                self.core._on_chain()
            return accepted
        except Exception:
            return False

    def _dispatch(self, msg: dict) -> None:
        if not isinstance(msg, dict):
            return
        t = msg.get("t")
        core = self.core
        # Record "this node is still talking": presence/upd_sync/snapshot requests all carry a node field.
        # It does not prove the node is online, but proves it was connected to the public rendezvous this second.
        try:
            src_node = str(msg.get("node") or "")
            if src_node and src_node != self.node.node_id:
                self._node_heard[src_node] = time.time()
        except Exception:
            pass
        if t == "netcatalog":
            # Only networks already "out of chain" enter the directory; empty unsynced networks are hidden,
            # so phones never show a fake network code that cannot be joined.
            for info in list(msg.get("networks") or []):
                if not isinstance(info, dict):
                    continue
                if not info.get("network_id") or not info.get("ready"):
                    continue
                if int(info.get("height", 0) or 0) <= 0:
                    continue
                # Remember heights reported by others in the same network: catch up with a snapshot when behind.
                try:
                    if not core.network_id or \
                            str(info.get("network_id")) == str(core.network_id):
                        self._peer_height = max(self._peer_height,
                                                int(info.get("height") or 0))
                except Exception:
                    pass
                core._on_catalog([info])
                for ep in (info.get("relay_peers") or []):
                    self.node._note_relay_addr(ep)
            return
        if t == "presence":
            source = str(msg.get("node") or "")
            if source == self.node.node_id:
                return
            self.node._record_peer_version(source, msg.get("app_version"),
                                          msg.get("edition"))
            self.node._note_relay(source, msg.get("relay_ep"))
            users = list(dict.fromkeys(str(u or "") for u in (msg.get("users") or []) if u))
            # One node may sign in several local accounts; only abnormally huge forwarded packets are refused.
            old = self._relay_users.pop(source, None)
            if isinstance(old, str):
                old = [old] if old else []
            old = list(old or [])
            if len(users) > 20:
                return
            for uid in old:
                if uid not in users and uid not in core.presence_nodes and not any(
                        x["user_id"] == uid for x in core.accounts.sessions.values()):
                    core.presence.pop(uid, None)
            for uid in users:
                # The user no longer has to be on this device's chain: the administrator must see "all online users network-wide",
                # though users not on chain can only be viewed, not revoked (writes are still validated by the registry).
                if uid and not core.is_admin(uid):
                    core.presence[uid] = time.time()
            self._relay_users[source] = users
            return
        if t in ("gcard", "gcard_req"):
            # Cross-network cards: every network receives the public directory topic; only signature-verified cards are merged.
            src = str(msg.get("node") or "")
            if src and src == self.node.node_id:
                return
            try:
                core._on_control(msg)
            except Exception:
                pass
            return
        if t in ("userdir", "userdir_req"):
            # Network-wide user directory: replies/requests carry a node field and are handed to core to merge or answer.
            src = str(msg.get("node") or "")
            if not src or src == self.node.node_id:
                return
            try:
                core._on_control(msg)
            except Exception:
                pass
            return
        if t in ("upd_net_req", "upd_net_data"):
            # Cross-NAT installer fetch: node-level chunk request/reply, independent of direct sessions.
            self.node._on_upd_net(msg)
            return
        if t == "upd_sync":
            # Installer manifest announcement: delivered through the public relay like presence,
            # so cross-NAT clients see downloadable packages without a direct session to the publisher.
            source = str(msg.get("node") or "")
            if source == self.node.node_id:
                return
            self.node._note_relay(source, msg.get("relay_ep"))
            self.node._record_peer_version(source, msg.get("app_version"),
                                            msg.get("edition"),
                                            msg.get("upd_files"))
            return
        if t == "snapshot_request":
            if str(msg.get("node") or "") == self.node.node_id:
                return
            if msg.get("network") and core.network_id and \
                    str(msg.get("network")) != str(core.network_id):
                return
            try:
                local_h = int(core.chain.height)
                req_h = int(msg.get("height") or 0)
            except Exception:
                local_h, req_h = -1, 0
            # Reply conditions: the administrator node always replies; a public client replies only with a fully synced
            # local chain (registry contains the administrator identity) and not behind the requester. Empty or behind nodes stay
            # silent, so neighbours' periodic requests never force whole-chain re-pushes that clog 4G uplink. As the network grows,
            # full-chain public clients take over bootstrapping new nodes and suffix backfill while the administrator is offline.
            if not ED.IS_ADMIN_EDITION:
                if not core.chain.has_admin() or local_h <= req_h:
                    return
            if local_h >= 0:
                # Behind nodes request a snapshot periodically; suffix-only backfill is cheap enough for 5 seconds,
                # but whole-prefix snapshots are hundreds of KB, so allow at most one re-push per 20 seconds.
                now_ts = time.time()
                try:
                    need_full = int(msg.get("height") or 0) <= 0
                except Exception:
                    need_full = True
                gap = 20.0 if need_full else 5.0
                if now_ts - getattr(self, "_last_snapshot_resp", 0.0) < gap:
                    return
                self._last_snapshot_resp = now_ts
                self._publish_snapshot(force=True, from_height=req_h,
                                       from_hash=str(msg.get("hash") or ""))
            return
        if t == "snapshot":
            snap = msg.get("snapshot")
            if not isinstance(snap, dict):
                return
            if msg.get("network") and core.network_id and \
                    str(msg.get("network")) != str(core.network_id):
                return
            try:
                if int(snap.get("height", 0)) > int(core.chain.height):
                    if core.chain.restore_snapshot(snap):
                        core._on_chain()
                        self.node.log("Public chain snapshot synced", snap.get("height"))
            except Exception:
                return
            return
        if t == "block":
            b = msg.get("block")
            if isinstance(b, dict):
                self._handle_block(b)
            return
        if t == "tx":
            tx = msg.get("tx")
            if isinstance(tx, dict):
                try:
                    if core.chain.add_tx(tx):
                        core._on_chain()
                except Exception:
                    pass
            return
        if t == "envelope":
            env = msg.get("env")
            if not isinstance(env, dict):
                return
            eid = str(env.get("id") or "")
            if not eid:
                return
            if eid in self.node.seen_envelopes:
                return
            if not envelope_fresh(env):
                return
            self.node.seen_envelopes[eid] = time.time()
            self.node._prune_seen()
            try:
                if self.node.on_message:
                    self.node.on_message(env)
            except Exception:
                pass

    # ---------- Publishing outward ----------
    def _publish_catalog(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - getattr(self, "_last_catalog", 0) < 30:
            return
        self._last_catalog = now
        try:
            st = self.node.get_settings()
            info = {
                "network_id": self.node._network_id(),
                "name": self.core.mainnet.get("name")
                        or st.get("system_name", "ChainChat"),
                "genesis": self.core.chain.blocks[0].hash if self.core.chain.blocks else "",
                "height": self.core.chain.height,
                "ready": bool(self.core.chain.has_admin()),
                "online": len(self.core.online_users(include_admin=True)),
                "peers": len(self.node.peer_addrs()),
                "edition": ED.EDITION,
                "app_version": APP_VERSION,
                "relay_ep": self.node._relay_endpoint(),
                "relay_peers": self.node._relay_list(),
                "last_seen": int(now),
            }
            self._publish({"t": "netcatalog", "networks": [info]},
                          topic=self.CATALOG_TOPIC, retain=True)
        except Exception:
            pass

    def _snapshot_request(self) -> dict:
        """Carry the local height and tip hash, so the peer only backfills missing blocks instead of a full re-push."""
        try:
            h = int(self.core.chain.height)
            blocks = self.core.chain.blocks
            # blocks holds Block objects, not dicts: an earlier .get() raised and was swallowed
            # by the except below, so this device always announced "height=0, empty hash".
            # Consequently the peer treated it as an empty chain and pushed whole prefix snapshots (hundreds of KB),
            # uncatchable over 4G/relay, leaving the chain stuck at old blocks with settings never synced.
            tip = str(getattr(blocks[h], "hash", "")) if 0 <= h < len(blocks) else ""
        except Exception:
            h, tip = 0, ""
        return {"t": "snapshot_request", "network": self.core.network_id,
                "node": self.node.node_id, "height": h, "hash": tip}

    def _publish_snapshot(self, force: bool = False,
                          from_height: int = 0, from_hash: str = "") -> None:
        now = time.time()
        # A behind node asks every 15s, so follow its rhythm instead of making it wait a full minute.
        if not force and now - self._last_snapshot < 25:
            return
        self._last_snapshot = now
        try:
            blocks_all = list(self.core.chain.blocks)
            # The peer's height is valid but its same-height block hash does not match: it sits on a fork.
            # Incremental blocks sent then would be rejected for prev mismatch; a 3-block prefix snapshot
            # is still shorter than its local chain and rejected as "shorter chains refused", deadlocking.
            # So send a prefix snapshot taller than its height, letting it reorganise onto the longest chain.
            if 0 < from_height < len(blocks_all) and from_hash and \
                    str(getattr(blocks_all[from_height], "hash", "")) != \
                    str(from_hash):
                if self._publish_fork_snapshot(blocks_all, from_height):
                    return
            # A behind node carries its height and tip hash. When its tip really matches this device's
            # and the gap is small, only backfill the missing blocks instead of re-pushing a 650KB prefix snapshot:
            # re-pushing big packets over 4G crushes the link and it never catches up.
            if 0 < from_height < len(blocks_all) - 1 and \
                    (len(blocks_all) - 1 - from_height) <= 150:
                try:
                    # blocks holds Block objects (__slots__, no .get()). An earlier
                    # .get("hash") raised AttributeError swallowed by except, permanently disabling the incremental branch
                    # and degrading to replaying the whole chain, flooding the relay.
                    if not from_hash or \
                            str(getattr(blocks_all[from_height], "hash", "")) == \
                            str(from_hash):
                        missing = blocks_all[from_height + 1:]
                        self._last_snapshot_bytes = 0
                        sent = self._publish_block_batch(missing)
                        try:
                            self.node.log(
                                f"Public chain sync suffix {sent}/{len(missing)} blocks "
                                f"from {from_height} to {len(blocks_all) - 1}")
                        except Exception:
                            pass
                        return
                except Exception:
                    pass
            snap = self.core.chain.snapshot()
            raw_len = len(json.dumps(snap, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8"))
            if raw_len > 60_000:
                # Once the chain grows, snapshots far exceed what public nodes can actually deliver: the broker
                # allows 1MB, but 4G/carrier middleboxes often drop or disconnect single packets above 600KB,
                # and a measured 633KB prefix snapshot never arrived from a phone.
                # So cap one packet at 60KB (about 5-7 blocks): send a prefix snapshot that fits a small packet
                # (the peer has the full registry after restore), then backfill the remaining blocks
                # in order, compatible with un-upgraded peers.
                self._last_snapshot_bytes = raw_len
                self._publish_snapshot_prefix(snap)
                return
            self._publish({"t": "snapshot", "height": snap.get("height"),
                           "network": self.node._network_id(), "snapshot": snap},
                          retain=False)
        except Exception:
            pass

    def _publish_snapshot_prefix(self, snap: dict) -> None:
        """When the whole chain exceeds one packet, send a prefix snapshot that fits, then backfill the remaining blocks one by one."""
        now = time.time()
        if self._replaying or now - self._last_replay < 20:
            return
        self._last_replay = now
        self._replaying = True
        try:
            blocks = list(snap.get("blocks") or [])
            if len(blocks) < 2:
                return
            # Binary search for the largest prefix that fits one packet (60KB cap: 600KB packets are reliably lost on 4G)
            lo, hi, best = 1, len(blocks), 0
            while lo <= hi:
                mid = (lo + hi) // 2
                size = len(json.dumps({"v": 1, "blocks": blocks[:mid], "pool": [],
                                       "height": mid - 1, "ts": 0},
                                      ensure_ascii=False,
                                      separators=(",", ":")).encode("utf-8"))
                if size <= 60_000:
                    best, lo = mid, mid + 1
                else:
                    hi = mid - 1
            if best:
                self._publish({"t": "snapshot", "height": best - 1,
                               "network": self.node._network_id(),
                               "snapshot": {"v": 1, "blocks": blocks[:best],
                                            "pool": [], "height": best - 1,
                                            "ts": int(time.time())}},
                              retain=False)
            try:
                sent = self._publish_block_batch(blocks[best:])
                self.node.log("Public snapshot too large "
                              f"({getattr(self, '_last_snapshot_bytes', 0)} bytes); "
                              f"sending prefix {best} blocks, replay {sent}/"
                              f"{len(blocks) - best} this round")
            except Exception:
                pass
        finally:
            self._replaying = False

    def _publish_fork_snapshot(self, blocks, from_height: int) -> bool:
        """When the peer sits on a fork, send a prefix snapshot taller than it that fits the relay.

        The peer\'s restore_snapshot reorganises on the longest-chain rule (see Blockchain.restore_snapshot).
        Returns True when sent, False when it does not fit one packet (left to the next round\'s whole-chain path).
        """
        target = min(len(blocks), max(from_height + 8, 8))
        budget = 260_000
        snap = None
        while target > from_height + 1:
            snap = {"v": 1,
                    "blocks": [b.to_dict() if hasattr(b, "to_dict") else b
                               for b in blocks[:target]],
                    "pool": [], "height": target - 1, "ts": int(time.time())}
            if len(json.dumps(snap, ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8")) <= budget:
                break
            snap = None
            target -= 1
        if not snap:
            try:
                self.node.log("Public fork snapshot skipped: prefix too large "
                              f"for fork height {from_height}")
            except Exception:
                pass
            return False
        self._publish({"t": "snapshot", "height": snap["height"],
                       "network": self.node._network_id(), "snapshot": snap},
                      retain=False)
        try:
            self.node.log(f"Public fork repair snapshot height {snap['height']} "
                          f"(peer was {from_height})")
        except Exception:
            pass
        return True

    def _publish_block_batch(self, blocks, budget: int = 150_000,
                             max_count: int = 10) -> int:
        """Backfill block by block under a byte/count budget, so the broker is never flooded into pingresp timeouts.

        Returns the number of blocks actually sent; the rest waits for the peer\'s next snapshot_request,
        which continues from its own height and catches up over several rounds.
        """
        sent = 0
        for b in blocks:
            if not self.running or self._sock is None:
                break
            if sent >= max_count:
                break
            d = b.to_dict() if hasattr(b, "to_dict") else b
            try:
                size = len(json.dumps(
                    {"t": "block", "network": self.node._network_id(), "block": d},
                    ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            except Exception:
                break
            if sent and size > budget:
                break
            self._publish({"t": "block", "network": self.node._network_id(),
                           "block": d})
            sent += 1
            budget -= size
            time.sleep(0.01)
        return sent

    def _publish_presence(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - getattr(self, "_last_presence", 0) < 20:
            return
        self._last_presence = now
        users = []
        # Only publish accounts currently signed in here; never forward lists received from the public network or neighbours.
        # Online judging matches /api/online: the backend heartbeat renews alive_ts, so a live process is online.
        for sess in list(self.core.accounts.sessions.values()):
            uid = str(sess.get("user_id") or "")
            try:
                online = self.core.is_session_online(sess, now)
            except Exception:
                online = now - int(sess.get("last_active") or 0) < 180
            if not online:
                continue
            if uid and uid not in users and not self.core.is_admin(uid):
                users.append(uid)
        self._publish({
            "t": "presence", "node": self.node.node_id,
            "network": self.node._network_id(),
            "p2p": self.node.p2p_port, "users": users[-200:], "ts": int(now),
            "relay_ep": self.node._relay_endpoint(),
            "app_version": APP_VERSION, "edition": ED.EDITION,
        })

    def _refresh_relay_presence(self) -> None:
        """Turn \"the node is still talking\" into online renewal, and judge a whole silent node offline.

        On free broker clusters, publisher and subscriber may land on different cluster nodes and a few messages
        are dropped (QoS0, occasional cross-node loss). Judging by presence frames alone leaves online
        status inconsistent (\"backend received it, public client still does not\").
        Work per node instead: if any packet with node was received from it within 75 seconds, renew the
        accounts it announced; only a fully silent node for 75 seconds goes offline and is cleared. This avoids
        long false-online states and is far faster than waiting for online_ttl (180 seconds by default).
        """
        core = self.core
        now = time.time()
        for node, users in list(self._relay_users.items()):
            if isinstance(users, str):
                users = [users] if users else []
            heard = float(self._node_heard.get(node) or 0)
            if now - heard <= 75:
                for uid in users:
                    try:
                        core.presence[uid] = now
                    except Exception:
                        pass
                continue
            # Whole-node silence timeout: accounts under local sessions/direct neighbours are not cleared here.
            self._relay_users.pop(node, None)
            self._node_heard.pop(node, None)
            for uid in users:
                try:
                    if uid in core.presence_nodes:
                        continue
                    if any(s.get("user_id") == uid
                           for s in core.accounts.sessions.values()):
                        continue
                    core.presence.pop(uid, None)
                except Exception:
                    pass

    def publish_envelope(self, env: dict) -> None:
        self._publish({"t": "envelope", "env": env})

    def publish_upd_sync(self, msg: dict) -> None:
        self._publish(msg)

    def publish_control(self, msg: dict) -> None:
        """Forward control frames (network-wide user directory request/reply) on the same network topic as presence."""
        self._publish(msg)

    def publish_global(self, msg: dict) -> None:
        """Cross-network public directory (same topic as the network list): every network subscribes, for self-signed cards."""
        self._publish(msg, topic=self.CATALOG_TOPIC)

    def publish_envelope_to(self, env: dict, net: str) -> None:
        """Deliver an envelope straight to the target network code: publish to that network\'s topic and its online nodes receive it."""
        topic = self.topic_for_net(net)
        if not topic:
            return
        self._publish({"t": "envelope", "env": env}, topic=topic)

    def publish_block(self, block: dict) -> None:
        key = self._block_key(block)
        if key in self._seen_blocks:
            return
        self._seen_blocks.add(key)
        self._publish({"t": "block", "block": block})
        # No more whole-chain snapshot re-push here: once big, a 650KB prefix every 60 seconds plus
        # dozens of backfill blocks would crush mobile links and behind nodes would never catch up. Behind nodes now
        # request with their own height and only receive the missing suffix.

    def publish_tx(self, tx: dict) -> None:
        self._publish({"t": "tx", "tx": tx})
