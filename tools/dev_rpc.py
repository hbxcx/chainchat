#!/usr/bin/env python3
"""Command-line RPC client for the native 1.0.0 dev backend.

Connects to the Unix socket printed by desktop_dev.py and issues JSON-RPC
calls. The session token is cached under ~/.chainchat-dev/token.json so later
commands stay signed in.

Examples:
    python3 tools/dev_rpc.py bootstrap
    python3 tools/dev_rpc.py register alice Secret-12345 alice
    python3 tools/dev_rpc.py login alice Secret-12345
    python3 tools/dev_rpc.py me
    python3 tools/dev_rpc.py send bob "hello"
    python3 tools/dev_rpc.py messages --conv alice
    python3 tools/dev_rpc.py call coins.transfer '{"to":"bob","amount":1}'
"""
from __future__ import annotations

import argparse
import json
import os
import socket
from typing import Any, Dict, Optional

STATE_DIR = os.path.join(os.path.expanduser("~"), ".chainchat-dev")
TOKEN_FILE = os.path.join(STATE_DIR, "token.json")
DEFAULT_CHANNEL = os.path.join(STATE_DIR, "data", "rpc.sock")


def _load_token() -> Dict[str, str]:
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_token(data: Dict[str, str]) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(TOKEN_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f)


class DevClient:
    def __init__(self, channel: str):
        self.channel = channel
        self._id = 0
        self._sock: Optional[socket.socket] = None

    def __enter__(self) -> "DevClient":
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.connect(self.channel)
        self._sock.settimeout(30)
        return self

    def __exit__(self, *_):
        if self._sock:
            self._sock.close()

    def call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        assert self._sock is not None
        self._id += 1
        request = {"jsonrpc": "2.0", "id": self._id,
                   "method": method, "params": params or {}}
        self._sock.sendall(
            (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8"))
        line = self._sock.makefile("r", encoding="utf-8").readline()
        if not line:
            raise SystemExit("Connection closed by the dev backend")
        resp = json.loads(line)
        if "error" in resp:
            err = resp["error"]
            raise SystemExit(f"RPC error {err.get('code')}: {err.get('message')}")
        return resp.get("result") or {}


def _attach_token(params: Dict[str, Any]) -> Dict[str, Any]:
    token = _load_token().get("token", "")
    if token:
        params.setdefault("token", token)
    return params


def main() -> None:
    ap = argparse.ArgumentParser(description="ChainChat dev RPC client")
    ap.add_argument("--channel", default=os.environ.get(
        "CHAINCHAT_DEV_CHANNEL", DEFAULT_CHANNEL))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("bootstrap")
    p_reg = sub.add_parser("register")
    p_reg.add_argument("user_id")
    p_reg.add_argument("password")
    p_reg.add_argument("nickname", nargs="?")
    p_login = sub.add_parser("login")
    p_login.add_argument("user_id")
    p_login.add_argument("password")
    sub.add_parser("me")
    p_send = sub.add_parser("send")
    p_send.add_argument("to")
    p_send.add_argument("text")
    p_msg = sub.add_parser("messages")
    p_msg.add_argument("--conv", default="")
    sub.add_parser("friends")
    p_search = sub.add_parser("search")
    p_search.add_argument("q")
    sub.add_parser("coins")
    sub.add_parser("node")
    p_call = sub.add_parser("call")
    p_call.add_argument("method")
    p_call.add_argument("params", nargs="?", default="{}")

    args = ap.parse_args()

    with DevClient(args.channel) as client:
        if args.cmd == "bootstrap":
            result = client.call("auth.bootstrap")
        elif args.cmd == "register":
            profile = {"nickname": args.nickname or args.user_id}
            params = {"user_id": args.user_id, "profile": profile,
                      "passwords": [{"slot": 1, "password": args.password,
                                      "label": "Slot 1 passphrase"}]}
            result = client.call("auth.register", params)
            if result.get("token"):
                _save_token({"user_id": result["user_id"], "token": result["token"]})
        elif args.cmd == "login":
            params = {"user_id": args.user_id, "password": args.password}
            result = client.call("auth.login", params)
            if result.get("token"):
                _save_token({"user_id": args.user_id, "token": result["token"]})
        elif args.cmd == "me":
            result = client.call("account.me", _attach_token({}))
        elif args.cmd == "send":
            result = client.call("chat.send", _attach_token(
                {"to": args.to, "text": args.text}))
        elif args.cmd == "messages":
            result = client.call("chat.messages", _attach_token(
                {"conv": args.conv}))
        elif args.cmd == "friends":
            result = client.call("friends.list", _attach_token({}))
        elif args.cmd == "search":
            result = client.call("directory.search", _attach_token({"q": args.q}))
        elif args.cmd == "coins":
            result = client.call("coins.view", _attach_token({}))
        elif args.cmd == "node":
            result = client.call("node.view", _attach_token({}))
        elif args.cmd == "call":
            try:
                raw = json.loads(args.params) if args.params else {}
            except json.JSONDecodeError as exc:
                raise SystemExit(f"Params JSON invalid: {exc}")
            if not isinstance(raw, dict):
                raise SystemExit("Params must be a JSON object")
            result = client.call(args.method, _attach_token(raw))
        else:
            raise SystemExit(f"Unknown command: {args.cmd}")

        print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
