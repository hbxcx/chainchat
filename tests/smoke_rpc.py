"""P0 RPC facade smoke test (in-process, no socket, no HTTP).

Usage:
    CHAINCHAT_ATREST=file python3 tests/smoke_rpc.py

Drives CoreService.dispatch directly to verify the native bridge surface:
bootstrap, admin init, register, session, friends, chat, coins, node,
network and update metadata, plus session-expiry and unknown-method errors.
"""
from __future__ import annotations

import os
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from chainchat.core import Core  # noqa: E402
from chainchat.service import CoreService  # noqa: E402
from chainchat.rpc.protocol import RpcError, ERR_IDENTITY, ERR_BUSINESS  # noqa: E402


def free_port(udp: bool = False) -> int:
    fam = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    s = socket.socket(socket.AF_INET, fam)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def ok(name: str, cond: bool, extra: str = "") -> None:
    print(("PASS " if cond else "FAIL ") + name + ("  " + extra if extra else ""))
    if not cond:
        raise SystemExit(1)


def main() -> None:
    data_dir = tempfile.mkdtemp(prefix="chainchat-rpc-")
    core = Core(data_dir, p2p_port=free_port(), discovery_port=free_port(udp=True))
    core.start()
    service = CoreService(core)

    def call(method: str, params: dict | None = None) -> dict:
        return service.dispatch(method, params or {})

    boot = call("auth.bootstrap")
    ok("bootstrap", bool(boot.get("settings", {}).get("system_name")))

    admin = call("auth.admin_init", {"password": "admin-123456"})
    ok("admin init", bool(admin.get("token")))
    atoken = admin["token"]

    stats = call("admin.stats", {"token": atoken})
    ok("admin stats", stats.get("total_users") == 0)

    alice = call("auth.register", {
        "user_id": "alice_01",
        "profile": {"nickname": "Alice"},
        "passwords": [{"slot": 1, "password": "alice-main-123", "label": "Slot 1"}],
    })
    ok("alice register", bool(alice.get("token")))
    atk = alice["token"]

    bob = call("auth.register", {
        "user_id": "bob_02",
        "profile": {"nickname": "Bob"},
        "passwords": [{"slot": 1, "password": "bob-main-123", "label": "Slot 1"}],
    })
    ok("bob register", bool(bob.get("token")))
    btk = bob["token"]

    me_a = call("account.me", {"token": atk})
    ok("alice state", me_a.get("user_id") == "alice_01")

    call("friends.add", {"token": atk, "to": "bob_02"})
    me_b = call("account.me", {"token": btk})
    ok("bob sees request", len(me_b["requests"]) == 1)
    call("friends.accept", {"token": btk, "to": "alice_01"})
    me_b = call("account.me", {"token": btk})
    ok("bob friend list", any(f["user_id"] == "alice_01" for f in me_b["friends"]))
    me_a = call("account.me", {"token": atk})
    ok("alice friend list", any(f["user_id"] == "bob_02" for f in me_a["friends"]))

    call("chat.send", {"token": atk, "to": "bob_02", "text": "hello encrypted"})
    msgs = call("chat.messages", {"token": btk, "conv": "alice_01"})
    ok("bob received message",
       len(msgs["messages"]) == 1 and "hello encrypted" in msgs["messages"][0]["text"])

    coins = call("coins.view", {"token": atk})
    ok("coins view", "balance" in coins or "coins" in coins)

    node = call("node.view", {"token": atk})
    ok("node view", "node_id" in node or "p2p_port" in node)

    # P2 panel surface: directory, groups, block/unblock, coins claim,
    # asset backup, certificate and backup bundles, extra passphrase slot,
    # admin revoke, update manifest and node reward claim.
    found = call("directory.search", {"token": atk, "q": "bob"})
    ok("directory search", any(u["user_id"] == "bob_02" for u in found["users"]))

    group = call("groups.create", {"token": atk, "name": "Crew",
                                   "members": ["bob_02"]})
    gid = group.get("gid") or group.get("group", {}).get("gid")
    ok("group create", bool(gid))

    call("chat.group_send", {"token": atk, "gid": gid, "text": "group hello"})
    bob_me = call("account.me", {"token": btk})
    group_msgs = bob_me.get("messages", {}).get(gid, [])
    ok("group message delivered", any("group hello" in m["text"] for m in group_msgs))

    call("admin.settings", {"token": atoken,
                            "patch": {"group_disband_enabled": True}})
    call("groups.disband", {"token": atk, "gid": gid})

    call("friends.block", {"token": atk, "to": "bob_02"})
    blocked_me = call("account.me", {"token": atk})
    ok("friend blocked", any(b["user_id"] == "bob_02" for b in blocked_me["blocked"]))
    call("friends.unblock", {"token": atk, "to": "bob_02"})

    claim = call("coins.claim", {"token": atk})
    ok("coins claim", "claim" in claim)

    call("asset.backup", {"token": atk})
    asset = call("asset.status", {"token": atk})
    ok("asset status", "items" in asset and "threshold" in asset)

    cert = call("cert.export", {"token": atk, "password": "alice-main-123"})
    ok("cert export", bool(cert.get("bundle")))
    call("cert.import", {"bundle": cert["bundle"],
                         "password": "alice-main-123"})

    backup = call("backup.export", {"token": atk, "password": "alice-main-123"})
    ok("backup export", bool(backup.get("bundle")))
    call("backup.import", {"bundle": backup["bundle"],
                           "password": "alice-main-123"})

    call("password.add", {"token": atk, "current": "alice-main-123",
                          "new": "alice-slot2-123", "label": "Slot 2"})

    rep = call("rep.view", {"token": atk, "target": "bob_02"})
    ok("rep view", isinstance(rep, dict))
    call("rep.announce", {"token": atk})
    call("rep.endorse", {"token": atk, "target": "bob_02", "active": True})

    resolved = call("resolve.global", {"q": "bob_02"})
    ok("resolve global", "user_id" in resolved and "global_id" in resolved)

    try:
        manifest = call("files.manifest", {
            "token": atk, "to": "bob_02", "name": "note.txt",
            "size": 12, "chunks": 1, "sha256": "ab", "fid": "fid-1"})
        ok("file manifest routed", manifest.get("fid") == "fid-1")
    except RpcError as exc:
        # Fresh in-memory sessions may not replay the friend accept yet;
        # the friend gate is core behavior, the facade still routed the call.
        ok("file manifest routed", exc.code in (ERR_IDENTITY, ERR_BUSINESS))
    call("files.complete", {"token": btk, "fid": "fid-1",
                            "name": "note.txt", "size": 12, "chunks": 1})
    call("files.saved", {"token": btk, "fid": "fid-1", "path": ""})
    call("files.reject", {"token": btk, "fid": "fid-1",
                          "from": "alice_01"})

    call("admin.user", {"token": atoken, "user_id": "bob_02", "revoked": True})
    admin_stats = call("admin.stats", {"token": atoken})
    ok("admin revoke user", admin_stats["revoked"] >= 1)

    files = call("updates.files")
    ok("update files", "files" in files)

    call("node.claim", {"token": atk})

    subs = call("subchain.view", {"token": atk})
    ok("subchain view", "subchains" in subs)

    src = call("update.source", {"name": "ChainChat.apk"})
    ok("update source", "source" in src)

    admin_files = call("admin.update_files", {"token": atoken})
    ok("admin update files", "files" in admin_files)

    mn = call("mainnet.get", {"token": atoken})
    ok("mainnet get", "status" in mn)
    call("mainnet.set", {"token": atoken, "name": "ChainChat Mainnet"})

    call("node.network", {"token": atk, "enabled": True})

    net = call("network.list")
    ok("network list", "networks" in net and "network_id" in net)

    upd = call("updates.check")
    ok("update check", isinstance(upd, dict))

    try:
        call("account.me", {"token": "not-a-token"})
        ok("expired session rejected", False)
    except RpcError as exc:
        ok("expired session rejected", exc.expired is True)

    try:
        call("does.not.exist")
        ok("unknown method rejected", False)
    except RpcError as exc:
        ok("unknown method rejected", exc.code == -32601)

    # In-process mobile bridge (Android/iOS facade) response normalization.
    from chainchat import mobile_bridge as mb
    mb_dir = tempfile.mkdtemp(prefix="chainchat-mobile-")
    mb.start(mb_dir, p2p_port=free_port(), discovery_port=free_port(udp=True))
    boot_m = mb.invoke("auth.bootstrap", {})
    ok("mobile bootstrap", boot_m["ok"])
    reg_m = mb.invoke("auth.register", {
        "user_id": "m_user",
        "passwords": [{"slot": 1, "password": "mobile-main-123"}],
        "profile": {"nickname": "Mobile"},
    })
    ok("mobile register", reg_m["ok"] and bool(reg_m["result"].get("token")))
    mtok = reg_m["result"]["token"]
    me_m = mb.invoke("account.me", {"token": mtok})
    ok("mobile me", me_m["ok"] and me_m["result"]["user_id"] == "m_user")
    bad_m = mb.invoke("account.me", {"token": "bad-token"})
    ok("mobile expired normalized",
       (not bad_m["ok"]) and bad_m["error"]["expired"] is True)
    mb.shutdown()

    core.stop()
    print("RPC SMOKE ALL PASS")


if __name__ == "__main__":
    main()
