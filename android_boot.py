"""Android entry: starts the same ChainChat node and UI service as desktop, inside Chaquopy"""
from __future__ import annotations

import argparse
import os
import threading

_CORE = None


def start(data_dir: str) -> int:
    """Start the node and return the local UI port; the service thread runs until the app process ends."""
    global _CORE
    os.makedirs(data_dir, exist_ok=True)
    import desktop_entry as de

    ns = argparse.Namespace(
        data_dir=data_dir,
        p2p_port=39600,
        discovery_port=39601,
        peer=[],
        host=None,
    )
    ui_port = de.free_port()
    core = de.start_core(ns, ui_port)
    _CORE = core
    ui_host = core.resolve_ui_host(ns.host)
    t = threading.Thread(target=de.serve, args=(core, de.WEB_DIR, ui_host, ui_port),
                         daemon=True, name="chainchat-ui")
    t.start()
    # Chaquopy unpacking/initialisation is slow on a first Android cold start, so widen the readiness window to 40s.
    if not de.wait_http(ui_port, 40.0):
        raise RuntimeError("UI server did not start")
    return int(ui_port)
