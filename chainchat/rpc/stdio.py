"""Stdio JSON-RPC adapter for the Windows native shell.

The WPF app spawns this module as a child process and exchanges newline-
delimited JSON-RPC 2.0 frames over stdin/stdout. There is no local HTTP
server and no loopback socket.

Environment:
    CHAINCHAT_DATA_DIR      data directory for the core
    CHAINCHAT_P2P_PORT      optional P2P port
    CHAINCHAT_DISCOVERY_PORT optional discovery port
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from typing import Any, Dict, Optional

from ..core import Core
from ..service import CoreService
from . import protocol
from .protocol import RpcError, INTERNAL_ERROR


def _read_line(stream) -> Optional[str]:
    line = stream.readline()
    if line == "":
        return None
    return line.rstrip("\n")


def main() -> int:
    data_dir = os.environ.get("CHAINCHAT_DATA_DIR") or os.path.join(
        tempfile.gettempdir(), "chainchat-windows", "data")
    p2p_port = _int_env("CHAINCHAT_P2P_PORT")
    discovery_port = _int_env("CHAINCHAT_DISCOVERY_PORT")

    os.makedirs(data_dir, exist_ok=True)
    # Core diagnostics go to stderr; stdout carries only framed RPC responses.
    frame_out = sys.stdout.buffer
    sys.stdout = sys.stderr
    core = Core(data_dir, p2p_port=p2p_port, discovery_port=discovery_port,
                host="127.0.0.1")
    core.start()
    core.node.wait_for_initial_discovery(2.0)
    service = CoreService(core)

    lock = threading.Lock()

    def dispatch_line(line: str) -> Dict[str, Any]:
        request_id: Any = None
        try:
            obj = json.loads(line.decode("utf-8") if isinstance(line, bytes)
                             else line)
            request_id, method, params = protocol.parse_request(obj)
            result = service.dispatch(method, params)
            return protocol.result_response(request_id, result)
        except RpcError as exc:
            return protocol.error_response(request_id, exc.code, exc.message,
                                           exc.expired)
        except Exception as exc:  # noqa: BLE001 - bridge must stay alive
            return protocol.error_response(request_id, INTERNAL_ERROR, str(exc))

    try:
        while True:
            raw = _read_line(sys.stdin)
            if raw is None:
                break
            if not raw.strip():
                continue
            with lock:
                frame = dispatch_line(raw)
            frame_out.write(protocol.encode(frame))
            frame_out.flush()
    finally:
        try:
            service.dispatch("app.closing", {})
        except Exception:  # noqa: BLE001
            pass
        try:
            core.close_cleanup()
            core.stop()
        except Exception:  # noqa: BLE001
            pass
    return 0


def _int_env(name: str) -> Optional[int]:
    raw = os.environ.get(name)
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


if __name__ == "__main__":
    sys.exit(main())
