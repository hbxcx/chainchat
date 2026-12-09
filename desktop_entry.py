#!/usr/bin/env python3
"""ChainChat desktop shell backend entry.

Launched by ChainChat.app (a native WKWebView window): runs only the node + local UI service, and the
native window loads http://127.0.0.1:<port> without opening any browser.

Contract: after binding, print one line `CHAINCHAT_READY <port>` to stdout and the shell loads the UI."""
from __future__ import annotations

import argparse
import os
import signal
import socket
import sys
import threading
import time
import traceback
import http.client

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Packaged build: backend sources live in chainchat.pak loaded by the in-memory importer; from source the pak
# is missing, install returns False and normal sys.path import is used.
try:
    import _pak_loader
    _pak_loader.install(os.path.join(HERE, "chainchat.pak"),
                        os.path.join(HERE, "chainchat"))
except Exception:
    pass

from chainchat.core import Core          # noqa: E402
from chainchat.server import serve       # noqa: E402

WEB_DIR = os.path.join(HERE, "chainchat", "web")


def lan_ip() -> str:
    """Return the local LAN IPv4 (preferring common private ranges); empty string on failure, used for phone access on the same Wi-Fi."""
    import socket
    cands = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            cands.append(info[4][0])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))       # No packet is actually sent; only the OS picks the outbound address
        cands.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    for ip in cands:
        if ip.startswith(("127.", "169.254.", "0.")):
            continue
        if ip.startswith(("192.168.", "10.", "172.")):
            return ip
    for ip in cands:
        if not ip.startswith(("127.", "169.254.", "0.")):
            return ip
    return ""


def free_port(host: str = "127.0.0.1") -> int:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, 0))
    port = s.getsockname()[1]
    s.close()
    return port


def default_data_dir() -> str:
    base = os.path.expanduser("~/Library/Application Support/ChainChat")
    return os.path.join(base, "data")


def wait_http(port: int, timeout: float = 45.0, dead_event=None) -> bool:
    # The readiness probe only checks that the local HTTP service answers, so it must use a light public endpoint.
    # Never use /api/bootstrap: it aggregates relay/NAT probing, certificates and chain state, so a weak-link first
    # start can take a dozen seconds (13-14s measured on a NATed Windows VM); using it for health checks causes
    # repeated drops on short timeouts and no 200 within the window, so the backend exits 1 and Electron reports
    # "Node process exited early (1)". /api/update/check is a light public endpoint (tens of milliseconds),
    # suitable as the readiness probe.
    # Use http.client straight to 127.0.0.1, bypassing system proxies: on Windows urllib reads the
    # registry proxy and some proxy tools also route 127.0.0.1, causing false health-check timeouts.
    deadline = time.time() + timeout
    last_err = ""
    while time.time() < deadline:
        # Fail at once when the serve thread already exited on a bind/service error, instead of waiting the full 45s window.
        if dead_event is not None and dead_event.is_set():
            return False
        conn = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request("GET", "/api/update/check")
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return True
            last_err = f"HTTP {resp.status}"
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
            time.sleep(0.25)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    print(f"[desktop_entry] UI health check failed after {timeout:.0f}s: {last_err}",
          file=sys.stderr, flush=True)
    return False


def port_free(port: int, udp: bool = False) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    # Do not set SO_REUSEADDR when probing ports: on macOS/Linux an occupied UDP port
    # looks free, so a second instance binds it and reports Address already in use.
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def pick_ports(p2p_base: int, disc_base: int) -> tuple[int, int]:
    """P2P and discovery ports yield separately: when P2P changes, keep discovery on the default,"""
    p2p = p2p_base
    for offset in range(0, 40):
        cand = p2p_base + offset * 10
        if port_free(cand):
            p2p = cand
            break
    disc = disc_base
    for offset in range(0, 40):
        cand = disc_base + offset * 10
        if port_free(cand, udp=True):
            disc = cand
            break
    return p2p, disc


def start_core(args, ui_port: int) -> Core:
    """Shift P2P/discovery ports automatically when occupied, so a double-click always works"""
    p2p, disc = pick_ports(args.p2p_port, args.discovery_port)
    last_err = None
    for offset in range(0, 6):
        try:
            core = Core(args.data_dir, p2p_port=p2p + offset * 10,
                        discovery_port=disc,
                        ui_port=ui_port, host=args.host)
            core.node.bootstrap_extra = list(args.peer)
            core.start()
            # First start waits a very short while for LAN discovery/chain sync: when an administrator already exists
            # network-wide, no version flashes the "initialise administrator" entry first.
            core.node.wait_for_initial_discovery(2.0)
            return core
        except OSError as e:      # Port occupied
            last_err = e
            continue
    raise SystemExit(f"Port is already in use; startup failed: {last_err}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--data-dir", default=default_data_dir())
    p.add_argument("--ui-port", type=int, default=0, help="0 = choose a free port automatically")
    p.add_argument("--p2p-port", type=int, default=39600)
    p.add_argument("--discovery-port", type=int, default=39601)
    p.add_argument("--peer", action="append", default=[])
    p.add_argument("--host", default=None,
                   help="UI listen address; default loopback, 0.0.0.0 allows same-Wi-Fi browsers")
    p.add_argument("--ready-file", default="", help="Optional: write the chosen port to this file")
    p.add_argument("--wipe-data", action="store_true",
                   help="Cleanup before uninstall: delete all local data (chain, keys, logs) and exit")
    args = p.parse_args()

    if args.wipe_data:
        from chainchat import atrest
        try:
            removed = atrest.wipe(args.data_dir, "all")
            print(f"CHAINCHAT_WIPED {len(removed)}", flush=True)
        except Exception as e:
            print(f"CHAINCHAT_WIPE_FAILED {e}", flush=True)
        return

    os.makedirs(args.data_dir, exist_ok=True)
    ui_port = args.ui_port or free_port()
    core = start_core(args, ui_port)
    ui_host = core.resolve_ui_host(args.host)

    serve_error = []
    serve_dead = threading.Event()

    def _run_serve():
        try:
            serve(core, WEB_DIR, ui_host, ui_port)
        except BaseException as exc:  # Bind/service thread exception: notify the main process at once instead of waiting out the 45s health check
            serve_error.append(exc)
            traceback.print_exc()
        finally:
            serve_dead.set()

    threading.Thread(target=_run_serve, daemon=True).start()

    ok = wait_http(ui_port, dead_event=serve_dead)
    if not ok:
        if serve_error:
            raise SystemExit(f"UI service failed to start: {serve_error[0]!r}")
        raise SystemExit("Timed out waiting for the UI service to start")
    print(f"CHAINCHAT_READY {ui_port}", flush=True)
    if ui_host == "0.0.0.0":
        ip = lan_ip()
        if ip:
            print(f"CHAINCHAT_LAN http://{ip}:{ui_port}", flush=True)
    if args.ready_file:
        try:
            with open(args.ready_file, "w") as f:
                f.write(str(ui_port))
        except Exception:
            pass

    stop_once = threading.Event()

    def shutdown(*_):
        if stop_once.is_set():
            return
        stop_once.set()
        try:
            # Closing/exit = sign out: clear session state and certificates first, then stop the node.
            core.close_cleanup()
        except Exception:
            pass
        try:
            core.stop()
        finally:
            print("CHAINCHAT_STOPPED", flush=True)
            os._exit(0)

    for _sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if _sig is None:
            continue
        try:
            signal.signal(_sig, shutdown)
        except (ValueError, OSError):
            pass

    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
