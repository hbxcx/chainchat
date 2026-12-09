"""Local RPC transport over a Unix domain socket (desktop dev / macOS shell).

The bridge speaks newline-delimited JSON-RPC 2.0 frames. Windows will use a
named pipe adapter with the same framing; mobile platforms call the facade
in-process and do not use this socket layer.
"""
from __future__ import annotations

import json
import os
import socket
import threading
from typing import Dict, Optional, Set

from ..service import CoreService
from . import protocol
from .protocol import RpcError


class RpcSocketServer:
    """Accepts local native clients and dispatches requests to the facade."""

    def __init__(self, service: CoreService):
        self.service = service
        self._clients: Set[socket.socket] = set()
        self._lock = threading.Lock()

    def _add(self, conn: socket.socket) -> None:
        with self._lock:
            self._clients.add(conn)

    def _drop(self, conn: socket.socket) -> None:
        with self._lock:
            self._clients.discard(conn)

    def broadcast_event(self, method: str, params: Dict) -> None:
        frame = protocol.encode(protocol.event_notification(method, params))
        with self._lock:
            clients = list(self._clients)
        for conn in clients:
            try:
                conn.sendall(frame)
            except OSError:
                self._drop(conn)

    def _handle(self, conn: socket.socket) -> None:
        buf = b""
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not line.strip():
                        continue
                    self._dispatch_line(conn, line)
        except OSError:
            pass
        finally:
            self._drop(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch_line(self, conn: socket.socket, line: bytes) -> None:
        request_id: object = None
        try:
            obj = json.loads(line.decode("utf-8"))
            request_id, method, params = protocol.parse_request(obj)
            result = self.service.dispatch(method, params)
            conn.sendall(protocol.encode(protocol.result_response(request_id, result)))
        except RpcError as exc:
            conn.sendall(protocol.encode(
                protocol.error_response(request_id, exc.code, exc.message, exc.expired)))
        except Exception as exc:  # noqa: BLE001 - bridge must stay alive
            conn.sendall(protocol.encode(
                protocol.error_response(request_id, protocol.INTERNAL_ERROR, str(exc))))

    def serve_unix(self, socket_path: str, stop_event: Optional[threading.Event] = None,
                   ready: Optional[threading.Event] = None) -> None:
        if os.path.exists(socket_path):
            os.unlink(socket_path)
        os.makedirs(os.path.dirname(os.path.abspath(socket_path)), exist_ok=True)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(socket_path)
        os.chmod(socket_path, 0o600)
        server.listen(16)
        server.settimeout(0.5)
        # Signalled only after the socket accepts connections, so a caller may
        # publish the channel path without racing a not-yet-listening endpoint.
        if ready is not None:
            ready.set()
        try:
            while stop_event is None or not stop_event.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                self._add(conn)
                threading.Thread(target=self._handle, args=(conn,),
                                 daemon=True).start()
        finally:
            server.close()
            try:
                os.unlink(socket_path)
            except OSError:
                pass


def serve_unix(service: CoreService, socket_path: str,
               stop_event: Optional[threading.Event] = None,
               ready: Optional[threading.Event] = None) -> None:
    RpcSocketServer(service).serve_unix(socket_path, stop_event, ready)
