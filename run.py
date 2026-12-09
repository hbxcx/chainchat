#!/usr/bin/env python3
"""ChainChat launcher.

Each process acts as both:
- client interface (opened in the local browser)
- server (P2P node + blockchain node + neighbor shard storage)

Usage:
    python3 run.py                    # default 127.0.0.1:8088, P2P 39600
    python3 run.py --ui-port 8090 --p2p-port 39610 --data-dir ./node_b
    python3 run.py --host 0.0.0.0     # allow other machines on the LAN to reach the interface
"""
from __future__ import annotations

import argparse
import os
import signal
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Packaged build: backend sources live in chainchat.pak loaded by the in-memory importer; from source the pak
# is missing, install returns False and normal sys.path import is used.
try:
    import _pak_loader
    _pak_loader.install(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      "chainchat.pak"),
                        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "chainchat"))
except Exception:
    pass

from chainchat.core import Core          # noqa: E402
from chainchat.server import serve       # noqa: E402

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chainchat", "web")


def main() -> None:
    p = argparse.ArgumentParser(description="ChainChat encrypted blockchain chat")
    p.add_argument("--data-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
    p.add_argument("--ui-port", type=int, default=8088)
    p.add_argument("--p2p-port", type=int, default=39600)
    p.add_argument("--discovery-port", type=int, default=39601)
    p.add_argument("--host", default=None,
                   help="Interface listen address; defaults to loopback preference; pass 0.0.0.0 explicitly for LAN access")
    p.add_argument("--peer", action="append", default=[],
                   help="Optional manual seed node ip:port (usually unnecessary on LAN)")
    args = p.parse_args()

    os.makedirs(args.data_dir, exist_ok=True)
    core = Core(args.data_dir, p2p_port=args.p2p_port,
                discovery_port=args.discovery_port, ui_port=args.ui_port,
                host=args.host or "127.0.0.1")
    core.node.bootstrap_extra = list(args.peer)
    core.start()
    ui_host = core.resolve_ui_host(args.host)

    def shutdown(*_):
        print("\nShutting down, cleaning local data…")
        core.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    print("=" * 58)
    print(f"  {core.settings()['system_name']}")
    print(f"  UI:    http://{ui_host if ui_host != '0.0.0.0' else '127.0.0.1'}:{args.ui_port}")
    print(f"  Node:  {core.node.node_id}  P2P={args.p2p_port}  Discovery={args.discovery_port}")
    print(f"  Data:  {os.path.abspath(args.data_dir)}")
    print("=" * 58)
    serve(core, WEB_DIR, host=ui_host, port=args.ui_port)


if __name__ == "__main__":
    main()
