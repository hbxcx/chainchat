"""In-process bridge for mobile native shells (Android / later iOS).

The facade is held in the application process and called directly; there is
no local HTTP server and no socket transport. The bridge normalizes facade
responses into plain dictionals that the native side can consume without
needing to interpret Python exceptions.

Response shape:
    success: {"ok": True, "result": <facade payload>}
    failure: {"ok": False, "error": {"code": int, "message": str,
                                      "expired": bool}}

All user-facing messages returned here stay English.
"""
from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional

from .core import Core
from .rpc.protocol import (
    RpcError,
    INTERNAL_ERROR,
)
from .service import CoreService

_SERVICE: Optional[CoreService] = None
_CORE: Optional[Core] = None
_LOCK = threading.Lock()


def start(data_dir: str, p2p_port: int = 39600,
          discovery_port: int = 39601,
          peers: Optional[List[str]] = None) -> Dict[str, Any]:
    """Build the core and facade without starting any HTTP listener."""
    global _SERVICE, _CORE
    if _SERVICE is not None:
        return {"ok": True, "already_running": True}

    import os
    os.makedirs(data_dir, exist_ok=True)
    core = Core(data_dir, p2p_port=p2p_port, discovery_port=discovery_port,
                host="127.0.0.1")
    core.node.bootstrap_extra = list(peers or [])
    core.start()
    core.node.wait_for_initial_discovery(2.0)
    _CORE = core
    _SERVICE = CoreService(core)
    return {"ok": True, "node_id": core.node.node_id,
            "p2p_port": core.p2p_port}


def invoke(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Dispatch one facade call and normalize the result/error."""
    if _SERVICE is None:
        return {"ok": False, "error": {"code": INTERNAL_ERROR,
                                       "message": "Core is not started",
                                       "expired": False}}
    with _LOCK:
        try:
            result = _SERVICE.dispatch(method, params or {})
            return {"ok": True, "result": result}
        except RpcError as exc:
            return {"ok": False, "error": {"code": exc.code,
                                           "message": exc.message,
                                           "expired": bool(exc.expired)}}
        except Exception as exc:  # noqa: BLE001 - bridge must stay alive
            return {"ok": False, "error": {"code": INTERNAL_ERROR,
                                           "message": str(exc),
                                           "expired": False}}


def shutdown() -> Dict[str, Any]:
    """Release the core and facade on app teardown."""
    global _SERVICE, _CORE
    with _LOCK:
        service, core = _SERVICE, _CORE
        _SERVICE, _CORE = None, None
    try:
        if service is not None:
            try:
                service.dispatch("app.closing", {})
            except Exception:  # noqa: BLE001
                pass
        if core is not None:
            core.close_cleanup()
            core.stop()
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True}


def service() -> Optional[CoreService]:
    return _SERVICE
