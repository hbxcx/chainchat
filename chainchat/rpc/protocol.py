"""JSON-RPC 2.0 framing helpers for the local bridge.

Messages are newline-delimited JSON objects exchanged over a local channel
(Unix socket on macOS, named pipe on Windows, direct call in-process on mobile).

Request:   {"jsonrpc": "2.0", "id": <int|str>, "method": "<name>", "params": {...}}
Response:  {"jsonrpc": "2.0", "id": <same>, "result": {...}}
Error:     {"jsonrpc": "2.0", "id": <same>, "error": {"code": <int>, "message": "<en>", "expired": <bool>}}
Event:     {"jsonrpc": "2.0", "method": "<event>", "params": {...}}  (no id)
"""
from __future__ import annotations

from typing import Any, Dict

# Standard JSON-RPC error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# Application-level error codes
ERR_UNAUTHORIZED = 1001
ERR_PERMISSION = 1003
ERR_IDENTITY = 1000
ERR_BUSINESS = 1002
ERR_INVALID_PARAMS = INVALID_PARAMS


class RpcError(Exception):
    """Raised by the facade or bridge to produce an error response."""

    def __init__(self, code: int, message: str, expired: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.expired = expired


def parse_request(obj: Any) -> tuple[Any, str, Dict[str, Any]]:
    """Validate an inbound decoded object. Return (id, method, params)."""
    if not isinstance(obj, dict):
        raise RpcError(INVALID_REQUEST, "Request must be a JSON object")
    method = obj.get("method")
    if not isinstance(method, str) or not method:
        raise RpcError(INVALID_REQUEST, "Method must be a non-empty string")
    params = obj.get("params") or {}
    if not isinstance(params, dict):
        raise RpcError(INVALID_PARAMS, "Params must be an object")
    return obj.get("id"), method, params


def result_response(request_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def error_response(request_id: Any, code: int, message: str,
                   expired: bool = False) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": code, "message": message, "expired": expired}}


def event_notification(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "method": method, "params": params}


def encode(obj: Dict[str, Any]) -> bytes:
    """Serialize one message to a newline-terminated UTF-8 JSON frame."""
    import json
    return (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
