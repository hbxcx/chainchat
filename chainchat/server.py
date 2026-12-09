"""Built-in HTTP service: static pages + JSON API (plain standard-library http.server)"""
from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import os
import re
import socket
import threading
import time
import traceback
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from .core import Core
from .identity import IdentityError
from .iplimit import is_loopback
from . import edition as ED
from .version import APP_VERSION


# IP interception only on these "establish sign-in/identity" entry points; no loopback self-lock.
IP_BLOCKED_PATHS = {
    "/api/login",
    "/api/register",
    "/api/admin/init",
    "/api/cert/import",
    "/api/backup/import",
    "/api/network/join",
}

# These entry points trade a passphrase/certificate for a session, so they are the
# only place passphrase guessing can land. After repeated failures the
# (source address, account) pair is blocked for a short while; one success clears it.
AUTH_FAIL_PATHS = {
    "/api/login",
    "/api/password/change",
    "/api/password/add",
}

# Request body ceiling: sign-in, certificate and backup payloads are all small JSON,
# so 2MB is far beyond any legitimate use.
MAX_BODY_BYTES = 2 * 1024 * 1024
# After going over, discard at most this much before answering 413; anything bigger
# is dropped by closing the connection instead of reading along.
MAX_DRAIN_BYTES = 32 * 1024 * 1024


class HttpError(IdentityError):
    """Identity error carrying an HTTP status code, mapped straight by _handle."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class FailLimiter:
    """Sliding-window failure counter per key, with a short block once over the limit.

    The loopback threshold is deliberately loose: the local UI always talks to
    127.0.0.1, and the administrator must not be locked out of their own window by a
    few mistyped passphrases. Exposed LAN/public traffic uses the normal threshold.
    """

    # Remote: at most 10 failures per 300s, then a 300s block
    REMOTE_WINDOW = 300
    REMOTE_MAX = 10
    REMOTE_BLOCK = 300
    # Loopback: at most 40 failures per 60s, then a 30s block (only stops runaway scripts)
    LOCAL_WINDOW = 60
    LOCAL_MAX = 40
    LOCAL_BLOCK = 30

    def __init__(self):
        self._lock = threading.Lock()
        self._fails: dict = {}
        self._blocked: dict = {}

    @staticmethod
    def _params(key: str) -> tuple:
        # The loopback flag is appended by _auth_gate_key
        local = key.endswith("|L")
        if local:
            return FailLimiter.LOCAL_WINDOW, FailLimiter.LOCAL_MAX, FailLimiter.LOCAL_BLOCK
        return FailLimiter.REMOTE_WINDOW, FailLimiter.REMOTE_MAX, FailLimiter.REMOTE_BLOCK

    def blocked_for(self, key: str) -> int:
        """Remaining block in seconds; 0 when not blocked."""
        now = time.time()
        with self._lock:
            until = self._blocked.get(key, 0)
            if until <= now:
                self._blocked.pop(key, None)
                return 0
            return max(1, int(until - now))

    def record(self, key: str, ok: bool) -> None:
        now = time.time()
        window, limit, block = self._params(key)
        with self._lock:
            if ok:
                self._fails.pop(key, None)
                self._blocked.pop(key, None)
                return
            hist = [t for t in self._fails.get(key, []) if now - t <= window]
            hist.append(now)
            if len(hist) >= limit:
                self._blocked[key] = now + block
                self._fails[key] = []
                return
            self._fails[key] = hist


_AUTH_LIMITER = FailLimiter()


def _auth_gate_key(path: str, addr, body: dict) -> str:
    """Join (endpoint, source address, account) into a throttle key."""
    ip = str((addr[0] if addr else "") or "").strip() or "-"
    flag = "L" if is_loopback(ip) else "R"
    uid = str((body or {}).get("user_id") or "")[:64]
    return f"{path}|{ip}|{uid}|{flag}"


class Api:
    def __init__(self, core: Core, web_dir: str):
        self.core = core
        self.web_dir = web_dir
        self.routes = {}

        def route(method, path):
            def deco(fn):
                self.routes[(method, path)] = fn
                return fn
            return deco

        @route("GET", "/api/bootstrap")
        def bootstrap(h, q, body):
            st = self.core.settings()
            sess = h.sess
            is_admin = bool(sess and self.core.is_admin(sess["user_id"]))
            has_admin_cert = self.core.accounts.has_admin_cert()
            all_certs = self.core.accounts.list_certs()
            certs = all_certs if is_admin else [
                c for c in all_certs if c.get("role") != "admin"]
            network_id = self.core.network_id
            system_admin_exists = bool(st["admin_initialized"])
            mainnet = self.core.mainnet_status()
            out = {
                "system_name": st["system_name"],
                "node_id": self.core.node.node_id,
                "edition": ED.EDITION,
                "edition_label": ED.EDITION_LABEL,
                "version": APP_VERSION,
                "update": self.core.update_status(),
                "can_init_admin": bool(ED.ALLOW_ADMIN_INIT and not system_admin_exists),
                "system_admin_exists": system_admin_exists,
                "network_id": network_id,
                "no_rejoin": self.core.no_rejoin_status(),
                "mainnet": mainnet,
                "mainnet_valid": mainnet.get("valid", False),
                "network_catalog": self.core.network_catalog(
                    available_only=ED.IS_USER_EDITION),
                "network_waiting": bool(ED.IS_USER_EDITION and network_id
                                        and not system_admin_exists
                                        and not has_admin_cert),
                "user_no_admin": bool(ED.IS_USER_EDITION and not system_admin_exists
                                      and not network_id and not has_admin_cert),
                "needs_mainnet": bool(ED.IS_USER_EDITION and not mainnet.get("present")),
                "p2p_port": self.core.p2p_port,
                "relay": self.core.node.relay_status(),
                "height": self.core.chain.height,
                # Sign-in ready: the chain already has an administrator, or this device holds an identity certificate (restore/device-change sign-in).
                # The latter can unlock locally without waiting for chain sync, so a slow first sync never blocks the sign-in page.
                "network_ready": bool(self.core.chain.has_admin() or all_certs),
                "users": self.core.public_user_count(),
                "online": len(self.core.online_users()),
                "certs": certs,
                "needs_admin_init": ((not system_admin_exists) and (not has_admin_cert)
                                      and ED.ALLOW_ADMIN_INIT),
                "settings": self.core.public_settings(),
                "test_mode": st["test_mode"],
                "peers": len(self.core.node.peer_addrs()),
            }
            if is_admin:
                out["admin_initialized"] = True
                out["admin_id"] = st["admin_id"]
            return out

        @route("GET", "/api/update/check")
        def update_check(h, q, body):
            """Public endpoint: returns only the version and the administrator-signed download address, no sign-in needed."""
            return self.core.update_status()
        @route("GET", "/api/update/files")
        def update_files(h, q, body):
            """Public endpoint: installer manifest available from this device and online neighbours."""
            return self.core.update_files()

        @route("GET", "/api/update/source")
        def update_source(h, q, body):
            """Public endpoint: where an installer can currently be fetched (local / peer / public / none).

            The UI uses it to tell \"already local\", \"LAN neighbour direct\" and \"relay only\",
            giving actionable hints on failure instead of a generic download error.
            """
            name = urllib.parse.unquote((q.get("name") or [""])[0]).strip()
            if not name or "/" in name or "\\" in name or name.startswith("."):
                return {"ok": False, "error": "Bad file name", "source": "none"}
            try:
                src = self.core.node.upd_source_hint(name)
            except Exception:
                src = "none"
            # Packages matched by the direct-link mapping do not use node shards: even without local/neighbour
            # shards the source is the external direct link, so the UI must not block as "no shard source".
            if src == "none":
                try:
                    if _direct_url_for(self.core, name):
                        src = "direct"
                except Exception:
                    pass
            return {"ok": True, "source": src}

        @route("POST", "/api/app/closing")
        def app_closing(h, q, body):
            """Cleanup before the window closes / the process exits: sessions cleared as with sign out.

            The shell process may not receive a graceful signal (Windows force-kills), so call this before closing
            to clear local state and certificates, or reopening the app keeps old messages and skips certificate import.
            Only loopback requests are accepted: clearing also tells neighbours to delete shards, so it must not be triggered from the LAN.
            """
            client_ip = (h.client_address[0] if getattr(h, "client_address", None)
                         else "")
            if not is_loopback(client_ip):
                try:
                    self.core.log("blocked non-loopback app/closing", client_ip)
                except Exception:
                    pass
                return {"ok": False, "error": "Only local connections may close the app"}
            self.core.close_cleanup()
            return {"ok": True}

        # ---------- Identity ----------
        @route("POST", "/api/register")
        def register(h, q, body):
            if ED.IS_USER_EDITION and not self.core.chain.has_admin():
                raise IdentityError("The network is not fully synced; registration is temporarily unavailable. Retry later or choose another network")
            role = body.get("role", "user")
            if str(role) == "admin":
                raise IdentityError("This registration form does not support creating this identity type")
            user_id = h._str(body.get("user_id"), "User ID").strip()
            passwords = body.get("passwords")
            if not isinstance(passwords, list):
                raise IdentityError("Passphrases must be a list")
            profile = body.get("profile") or {}
            if not isinstance(profile, dict):
                raise IdentityError("Profile must be an object")
            res = self.core.accounts.register(user_id, passwords, profile, role=role)
            sess = self.core.accounts.login(user_id, passwords[0]["password"],
                                            cert=res["cert"])
            self.core.publish_presence()
            return {"ok": True, "user_id": user_id, "token": sess.get("token"),
                    "state": self.core.state_view(self.core.accounts.session(sess.get("token", ""))),
                    "cert": res["cert"], "slots": len(passwords)}

        @route("POST", "/api/network/join")
        def network_join(h, q, body):
            return self.core.join_network(h._str(body.get("code"), "Network code"))

        @route("POST", "/api/network/rejoin")
        def network_rejoin(h, q, body):
            """Public edition: user explicitly rejoins the mainnet after self-destruct (clears the \"no auto-rejoin\" flag)."""
            return self.core.rejoin_mainnet()

        @route("GET", "/api/networks")
        def networks(h, q, body):
            """Chain code table: discovered mainnet/subnet list; never leaks the administrator ID."""
            return {"networks": self.core.network_catalog(
                        available_only=ED.IS_USER_EDITION),
                    "network_id": self.core.network_id,
                    "no_rejoin": self.core.no_rejoin_status(),
                    "mainnet": self.core.mainnet_status(),
                    "edition": ED.EDITION}

        @route("GET", "/api/subchains")
        def subchains(h, q, body):
            sess = h.require(active=False)
            return self.core.subchain_view(sess["user_id"], sess)

        @route("POST", "/api/subchains/create")
        def subchain_create(h, q, body):
            sess = h.require()
            return {"ok": True, "subchain": self.core.create_subchain(
                sess, h._str(body.get("name", ""), "Subchain name"))}

        @route("POST", "/api/subchains/delete")
        def subchain_delete(h, q, body):
            sess = h.require()
            return {"ok": True, "deleted": self.core.delete_subchain(
                sess, h._str(body.get("chain_id", ""), "Subchain ID"))}

        @route("POST", "/api/subchains/anchor")
        def subchain_anchor(h, q, body):
            sess = h.require()
            return {"ok": True, "anchor": self.core.anchor_subchain(
                sess, h._str(body.get("chain_id", ""), "Subchain ID"))}

        @route("GET", "/api/rep")
        def rep_view(h, q, body):
            sess = h.require(active=False)
            target = (q.get("target", [""])[0] if isinstance(q, dict) else "")
            return self.core.rep_view(h._str(target, "Target"), sess["user_id"])

        @route("POST", "/api/rep/announce")
        def rep_announce(h, q, body):
            sess = h.require()
            return {"ok": True, "rep": self.core.publish_reputation(sess)}

        @route("POST", "/api/rep/endorse")
        def rep_endorse(h, q, body):
            sess = h.require()
            target = h._str(body.get("target", ""), "Target user")
            active = body.get("active", True)
            if isinstance(active, str):
                active = active.lower() in ("1", "true", "on", "yes")
            return {"ok": True, "rep": self.core.endorse_user(
                sess, target, bool(active))}

        @route("GET", "/api/coins")
        def coins(h, q, body):
            return self.core.coin_view(h.require(active=False))

        @route("POST", "/api/coins/transfer")
        def coin_transfer(h, q, body):
            sess = h.require()
            return {"ok": True, "transfer": self.core.transfer_coins(
                sess, h._str(body.get("to"), "Recipient"), body.get("amount", 0),
                h._str(body.get("memo"), "Memo"))}

        @route("POST", "/api/coins/claim")
        def coin_claim(h, q, body):
            return {"ok": True, "claim": self.core.claim_coin_transfers(h.require())}

        @route("GET", "/api/resolve")
        def resolve_global(h, q, body):
            value = q.get("q", [""])[0]
            return self.core.resolve_global_id(value)

        @route("GET", "/api/node")
        def node_info(h, q, body):
            return self.core.node_view(h.require(active=False))

        @route("POST", "/api/node/settings")
        def node_settings(h, q, body):
            sess = h.require()
            patch = body.get("patch") or body
            if not isinstance(patch, dict):
                raise IdentityError("Settings must be an object")
            return self.core.update_node_settings(sess, patch)

        @route("POST", "/api/node/network")
        def node_network(h, q, body):
            sess = h.require()
            return self.core.set_node_network(sess, bool((body or {}).get("enabled")))

        @route("POST", "/api/node/claim")
        def node_claim(h, q, body):
            return self.core.claim_node_rewards(h.require())

        @route("POST", "/api/login")
        def login(h, q, body):
            cert = None
            cert_content = body.get("cert_content")
            if cert_content is not None:
                if not isinstance(cert_content, str):
                    raise IdentityError("Certificate must be a JSON string")
                try:
                    cert = json.loads(cert_content)
                except Exception:
                    raise IdentityError("Certificate is not valid JSON")
                if not isinstance(cert, dict):
                    raise IdentityError("Certificate must be an object")
                if (not ED.ALLOW_ADMIN_INIT
                        and str(cert.get("role") or "") == "admin"):
                    raise IdentityError("Unsupported certificate type")
                self.core.accounts.guard_stale_cert(cert)
                self.core.accounts.save_cert(cert)
            elif not ED.ALLOW_ADMIN_INIT:
                local_cert = self.core.accounts.load_cert(h._str(body.get("user_id"), "User ID"))
                if local_cert and str(local_cert.get("role") or "") == "admin":
                    raise IdentityError("Unsupported certificate type")
            try:
                res = self.core.accounts.login(h._str(body.get("user_id"), "User ID"),
                                               h._str(body.get("password"), "Passphrase"),
                                               cert)
            except IdentityError:
                raise
            if res.get("self_destructed"):
                return {"self_destructed": True,
                        "message": "This passphrase is the self-destruct slot: local "
                                   "data, certificates and chat records have all been "
                                   "wiped, and the account has been revoked"}
            if res.get("chain_restored"):
                self.core.create_network()
            sess = self.core.accounts.session(res["token"])
            self.core.drain_mailbox(sess)
            self.core.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                           sess["identity"]["data_key"])
            self.core.presence[sess["user_id"]] = __import__("time").time()
            self.core.publish_presence()
            role = self.core.chain.registry.get(sess["user_id"], {}).get("role", "user")
            return {"token": res["token"], "slot": res["slot"], "label": res["label"],
                    "role": role, "recovered": res.get("recovered", False),
                    "chain_restored": res.get("chain_restored", False),
                    "state": self.core.state_view(sess)}

        @route("POST", "/api/logout")
        def logout(h, q, body):
            sess = self.core.accounts.session(h.token) or {}
            uid = str(sess.get("user_id") or "")
            result = self.core.accounts.logout(h.token)
            if uid:
                self.core.presence.pop(uid, None)
                self.core.presence_nodes.pop(uid, None)
            self.core.publish_presence()
            return {"ok": True, **result}

        @route("POST", "/api/prefs")
        def prefs(h, q, body):
            sess = h.require()
            patch = body.get("prefs") if isinstance(body.get("prefs"), dict) else body
            if not isinstance(patch, dict):
                raise IdentityError("Preferences must be an object")
            if "clear_on_logout" in patch:
                sess["state"].setdefault("prefs", {})["clear_on_logout"] = bool(
                    patch["clear_on_logout"])
                self.core.accounts.write_state(sess["user_id"], sess["slot"],
                                               sess["state"], sess["identity"]["data_key"])
            return {"ok": True,
                    "prefs": dict(sess["state"].get("prefs") or {"clear_on_logout": True})}

        @route("GET", "/api/me")
        def me(h, q, body):
            sess = h.require(active=False)
            self.core.drain_mailbox(sess)
            return self.core.state_view(sess)

        @route("POST", "/api/password/change")
        def password_change(h, q, body):
            sess = h.require()
            res = self.core.accounts.change_password(
                sess["user_id"], h._str(body.get("old"), "Current passphrase"),
                h._str(body.get("new"), "New passphrase"), sess["slot"])
            return res

        @route("POST", "/api/password/add")
        def password_add(h, q, body):
            sess = h.require()
            return self.core.accounts.add_password_slot(
                sess["user_id"], h._str(body.get("current"), "Current passphrase"),
                h._str(body.get("new"), "New passphrase"),
                h._str(body.get("label"), "Label"))

        @route("POST", "/api/cert/export")
        def cert_export(h, q, body):
            sess = h.require()
            slot1_pw = h._str(body.get("password"), "Slot 1 passphrase")
            self.core.accounts.refresh_cert_backup(sess["user_id"],
                                                  sess["identity"], sess["slot"])
            bundle = self.core.accounts.export_cert_bundle(sess["user_id"], slot1_pw)
            if not bundle:
                raise IdentityError("Certificate does not exist")
            return {"bundle": base64.b64encode(bundle).decode("ascii"),
                    "filename": f"{sess['user_id']}.ccert"}

        @route("POST", "/api/cert/import")
        def cert_import(h, q, body):
            encoded = body.get("bundle")
            if encoded is None:
                encoded = body.get("content", "")
            if not isinstance(encoded, str) or not encoded.strip():
                raise IdentityError("Certificate file must be selected")
            password = str(body.get("password") or "")
            try:
                raw = base64.b64decode(encoded.strip(), validate=False)
            except Exception:
                # Accepts legacy plaintext JSON paste-import
                raw = encoded.encode("utf-8")
            if not ED.ALLOW_ADMIN_INIT:
                try:
                    probe = json.loads(raw.decode("utf-8"))
                    if str(probe.get("role") or "") == "admin":
                        raise IdentityError("Unsupported certificate type")
                except IdentityError:
                    raise
                except Exception:
                    pass
            return self.core.accounts.import_cert_bundle(raw, password)

        @route("POST", "/api/backup/export")
        def backup_export(h, q, body):
            sess = h.require()
            pw = h._str(body.get("password"), "Backup passphrase")
            bundle = self.core.export_state_backup(sess, pw)
            return {"bundle": base64.b64encode(bundle).decode("ascii"),
                    "filename": f"{sess['user_id']}.ccbak"}

        @route("POST", "/api/backup/import")
        def backup_import(h, q, body):
            encoded = body.get("bundle")
            if encoded is None:
                encoded = body.get("content", "")
            if not isinstance(encoded, str) or not encoded.strip():
                raise IdentityError("Backup file must be selected")
            password = str(body.get("password") or "")
            try:
                raw = base64.b64decode(encoded.strip(), validate=False)
            except Exception:
                raw = encoded.encode("utf-8")
            return self.core.import_state_backup(raw, password)

        @route("GET", "/api/certs")
        def certs(h, q, body):
            sess = h.require(active=False)
            all_certs = self.core.accounts.list_certs()
            if self.core.is_admin(sess["user_id"]):
                return {"certs": all_certs}
            return {"certs": [c for c in all_certs if c.get("role") != "admin"]}

        @route("POST", "/api/profile/update")
        def profile_update(h, q, body):
            sess = h.require()
            patch = body.get("profile") or {}
            if not isinstance(patch, dict):
                raise IdentityError("Profile must be an object")
            allowed = {"nickname", "signature", "avatar", "region", "gender"}
            patch = {k: str(v)[:80] for k, v in patch.items() if k in allowed}
            sess["state"].setdefault("profile", {}).update(patch)
            from .chain import make_tx
            tx = make_tx("profile", sess["user_id"], {"profile": patch},
                         sess["identity"]["ed_seed"], slot=sess["slot"])
            self.core.chain.add_tx(tx)
            self.core.chain.mine()
            self.core.node.broadcast_tx(tx)
            self.core.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                           sess["identity"]["data_key"])
            return {"ok": True, "profile": sess["state"]["profile"]}

        # ---------- Friends / groups / online ----------
        @route("GET", "/api/friends")
        def friends(h, q, body):
            view = self.core.state_view(h.require(active=False))
            return {"friends": view["friends"], "requests": view["requests"],
                    "blocked": view["blocked"]}

        @route("POST", "/api/friends/add")
        def friend_add(h, q, body):
            sess = h.require()
            if not self.core.settings()["allow_add_friend"]:
                raise IdentityError("Friend requests are currently disabled")
            return self.core.friend_request(sess, h._str(body.get("to"), "Recipient"))

        @route("POST", "/api/friends/accept")
        def friend_accept(h, q, body):
            return self.core.friend_accept(h.require(), h._str(body.get("to"), "Recipient"))

        @route("POST", "/api/friends/remove")
        def friend_remove(h, q, body):
            return self.core.friend_remove(h.require(), h._str(body.get("to"), "Recipient"))

        @route("POST", "/api/friends/block")
        def friend_block(h, q, body):
            return self.core.block_user(h.require(), h._str(body.get("to"), "Recipient"))

        @route("POST", "/api/friends/unblock")
        def friend_unblock(h, q, body):
            return self.core.unblock_user(h.require(), h._str(body.get("to"), "Recipient"))

        @route("GET", "/api/online")
        def online(h, q, body):
            if not self.core.settings()["allow_online_query"]:
                return {"users": [], "disabled": True, "total": 0,
                        "page": 1, "pages": 1, "limit": 24, "online": 0}
            sess = h.sess or {}
            page = (q.get("page", ["1"])[0] if isinstance(q, dict) else 1)
            limit = (q.get("limit", ["24"])[0] if isinstance(q, dict) else 24)
            online_only = str((q.get("filter", ["all"])[0] if isinstance(q, dict) else "all")).lower() in ("online", "1", "true")
            return self.core.network_users(sess.get("user_id", ""), page, limit,
                                           online_only=online_only)

        @route("POST", "/api/conversation/read")
        def conversation_read(h, q, body):
            sess = h.require(active=False)
            return self.core.mark_conversation_read(sess, h._str(body.get("conv"), "Conversation"))

        @route("POST", "/api/chat/clear")
        def chat_clear(h, q, body):
            sess = h.require()
            self.core.clear_conversation(sess, h._str(body.get("conv"), "Conversation"))
            return {"ok": True, "state": self.core.state_view(sess)}

        @route("GET", "/api/search")
        def search(h, q, body):
            sess = h.require(active=False)
            q_text = (q.get("q", [""])[0] or "").lower()
            out = []
            for uid, u in self.core.chain.registry.items():
                if self.core.is_admin(uid):
                    continue
                if u.get("revoked") or uid == sess["user_id"]:
                    continue
                nick = u.get("profile", {}).get("nickname", uid).lower()
                if q_text and q_text not in uid.lower() and q_text not in nick:
                    continue
                rv = self.core.rep_view(uid, sess["user_id"])
                out.append({"user_id": uid, "nickname": u.get("profile", {}).get("nickname", uid),
                            "avatar": u.get("profile", {}).get("avatar", "◈"),
                            "online": self.core.is_online(uid),
                            "rep": rv["score"], "i_endorsed": bool(rv.get("i_endorsed")),
                            "is_friend": uid in sess["state"].get("friends", {})})
                if len(out) >= 30:
                    break
            return {"users": out}

        @route("POST", "/api/groups/create")
        def group_create(h, q, body):
            return self.core.create_group(h.require(),
                                          h._str(body.get("name", "New group"), "Group name"),
                                          h._list_str(body.get("members", []), "Members"))

        @route("POST", "/api/groups/disband")
        def group_disband(h, q, body):
            sess = h.require()
            res = self.core.disband_group(sess, h._str(body.get("gid"), "Group"))
            res["state"] = self.core.state_view(sess)
            return res

        @route("POST", "/api/groups/delete")
        def group_delete(h, q, body):
            sess = h.require()
            res = self.core.delete_group(sess, h._str(body.get("gid"), "Group"))
            res["state"] = self.core.state_view(sess)
            return res

        # ---------- Messages ----------
        @route("POST", "/api/message")
        def send_message(h, q, body):
            sess = h.require()
            to = h._str(body.get("to"), "Recipient")
            text = h._str(body.get("text"), "Message")[:4000]
            if not text.strip():
                raise IdentityError("Message is empty")
            res = self.core.send_message(sess, to, text)
            return {"ok": True, "message": res,
                    "state": self.core.state_view(sess)}

        @route("POST", "/api/group/message")
        def send_group(h, q, body):
            sess = h.require()
            gid = h._str(body.get("gid"), "Group")
            text = h._str(body.get("text"), "Message")[:4000]
            if not text.strip():
                raise IdentityError("Message is empty")
            res = self.core.send_group_message(sess, gid, text)
            return {"ok": True, "sent": len(res), "state": self.core.state_view(sess)}

        @route("GET", "/api/messages")
        def messages(h, q, body):
            sess = h.require(active=False)
            conv = q.get("conv", [""])[0]
            return {"messages": sess["state"].get("messages", {}).get(conv, [])}

        # ---------- Files ----------
        @route("POST", "/api/files/manifest")
        def file_manifest(h, q, body):
            sess = h.require()
            return self.core.file_manifest(
                sess, h._str(body.get("to"), "Recipient"),
                h._str(body.get("name", "file"), "File name"),
                h._int(body.get("size", 0), "File size", lo=0),
                h._int(body.get("chunks", 0), "Chunk count", lo=0),
                h._str(body.get("sha256"), "Checksum"),
                h._str(body.get("fid"), "File ID"))

        @route("POST", "/api/files/chunk")
        def file_chunk_up(h, q, body):
            sess = h.require()
            return self.core.upload_chunk(
                sess, h._str(body.get("fid"), "File ID"),
                h._str(body.get("to"), "Recipient"),
                h._int(body.get("idx", 0), "Chunk index", lo=0),
                h._str(body.get("data"), "Chunk data"))

        @route("GET", "/api/files/chunk")
        def file_chunk_down(h, q, body):
            sess = h.require(active=False)
            fid = q.get("fid", [""])[0]
            holder = q.get("holder", [""])[0]
            to = q.get("from", [""])[0]
            idx = h._int(q.get("idx", ["0"])[0], "Chunk index", lo=0)
            data = self.core.download_chunk(sess, fid, holder, to, idx)
            if data is None:
                return {"ok": False, "missing": True}
            st = sess["state"]["files"].setdefault(fid, {"received": []})
            received = set(st.get("received", []))
            received.add(idx)
            st["received"] = sorted(received)
            st["chunks"] = st.get("chunks")
            self.core.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                           sess["identity"]["data_key"])
            return {"ok": True, "idx": idx, "data": data}

        @route("GET", "/api/files/chunks")
        def file_chunks_down(h, q, body):
            # Bulk shard fetch: up to 32 shards per HTTP round trip and state persisted once,
            # fixing the UI freezing on per-shard requests for large files.
            sess = h.require(active=False)
            fid = q.get("fid", [""])[0]
            to = q.get("from", [""])[0]
            raw = q.get("idx", [""])[0]
            idxs = []
            for x in str(raw).split(","):
                x = x.strip()
                if x.isdigit():
                    idxs.append(int(x))
                if len(idxs) >= 32:
                    break
            if not idxs:
                return {"ok": False, "error": "No chunk index"}
            peer = self.core.chain.registry.get(to, {})
            if not peer.get("x_pub"):
                # Identity not yet synced is distinguished from "peer offline", so resume buttons never wrongly report offline.
                return {"ok": False, "error": "peer_key_missing",
                        "missing": idxs}
            got = self.core.download_chunks(sess, fid, "", to, idxs)
            st = sess["state"]["files"].setdefault(fid, {"received": []})
            received = set(st.get("received", []))
            received.update(got.keys())
            st["received"] = sorted(received)
            st["chunks"] = st.get("chunks")
            self.core.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                           sess["identity"]["data_key"])
            return {"ok": True,
                    "items": [{"idx": i, "data": d} for i, d in sorted(got.items())],
                    "missing": [i for i in idxs if i not in got]}

        @route("POST", "/api/files/reject")
        def file_reject(h, q, body):
            """Receiver rejects a file: mark locally and broadcast the rejection to the sender."""
            sess = h.require()
            fid = h._str(body.get("fid"), "File ID")
            frm = h._str(body.get("from", ""), "Sender")
            return self.core.reject_file(sess, fid, frm,
                                         accept=bool(body.get("accept")))

        @route("POST", "/api/files/cancel")
        def file_cancel(h, q, body):
            """Sender withdraws a file not yet received: mark locally and tell the receiver to drop shards."""
            sess = h.require()
            fid = h._str(body.get("fid"), "File ID")
            to = h._str(body.get("to"), "Recipient")
            return self.core.cancel_outgoing_file(sess, fid, to)

        @route("POST", "/api/files/saved")
        def file_saved(h, q, body):
            sess = h.require()
            fid = h._str(body.get("fid"), "File ID")
            path = str(body.get("path") or "")[:512]
            return self.core.mark_file_saved(sess, fid, path)

        @route("POST", "/api/files/complete")
        def file_complete(h, q, body):
            sess = h.require()
            fid = h._str(body.get("fid"), "File ID")
            st = sess["state"]["files"].setdefault(fid, {})
            st.update({"name": h._str(body.get("name"), "File name"),
                       "size": h._int(body.get("size", 0), "File size", lo=0),
                       "chunks": h._int(body.get("chunks", 0), "Chunk count", lo=0),
                       "received": sorted(set(st.get("received", [])))})
            return {"ok": True}

        # ---------- Chain / network / shards ----------
        @route("GET", "/api/chain")
        def chain_info(h, q, body):
            sess = h.require(active=False)
            if self.core.is_admin(sess["user_id"]):
                return {"verification": self.core.chain.verification(),
                        "blocks": [b.to_dict() for b in self.core.chain.blocks[-20:]],
                        "anchors": self.core.chain.state.get("anchors", {}),
                        "groups": list(self.core.chain.state.get("groups", {}).values()),
                        "friends": {k: list(v.keys()) for k, v in
                                    self.core.chain.state.get("friends", {}).items()}}
            v = dict(self.core.chain.verification())
            v["users"] = self.core.public_user_count()
            return {"verification": v,
                    "blocks": [{"index": b.index, "hash": b.hash, "ts": b.ts,
                                "txs_count": len(b.txs)}
                               for b in self.core.chain.blocks[-20:]],
                    "anchors": {sess["user_id"]: self.core.chain.state.get("anchors", {}).get(sess["user_id"], [])},
                    "groups": [], "friends": {}}

        @route("GET", "/api/peers")
        def peers(h, q, body):
            return {"peers": self.core.node.peers_info(),
                    "node_id": self.core.node.node_id,
                    "p2p_port": self.core.p2p_port,
                    "entries": self.core.entries.load_entries(
                        int(self.core.settings()["entry_ttl_sec"]))}

        @route("POST", "/api/shard/replicate")
        def shard_replicate(h, q, body):
            sess = h.require()
            return self.core.replicate_state(sess)

        @route("GET", "/api/asset/status")
        def asset_status(h, q, body):
            h.require()
            return self.core.asset_backup_status()

        @route("POST", "/api/asset/backup")
        def asset_backup(h, q, body):
            sess = h.require()
            return self.core.backup_assets_to_chain(sess)

        self.route_decorator = route

        # Administrator-only routes live in admin_api.py; registered only for the admin edition.
        # The whole file is stripped from public packages, so no /api/admin/* entry ships there.
        if ED.IS_ADMIN_EDITION:
            try:
                from . import admin_api
                admin_api.register(self, route)
            except Exception:
                traceback.print_exc()

    # ---------------- Serving ----------------
    def dispatch(self, handler, method: str, path: str, query: dict, body: dict):
        fn = self.routes.get((method, path))
        if not fn:
            raise IdentityError(f"Unknown endpoint {method} {path}")
        return fn(handler, query, body)


# ---------------- Direct-link installers (http/https directory) and node-link selection ----------------
DIRECT_PROBE_BYTES = 256 * 1024
DIRECT_PROBE_TIMEOUT = 6.0
DIRECT_MIN_BPS = 24 * 1024          # Direct link below this speed is not switched to; stay with the node link
DIRECT_SWITCH_RATIO = 1.4           # Direct must be clearly faster before replacing a usable LAN neighbour


def _direct_base(core) -> str:
    """Administrator-configured direct-link directory; empty string when unset or invalid."""
    try:
        raw = str(core.settings().get("update_direct_base") or "").strip()
    except Exception:
        return ""
    if not raw.startswith(("http://", "https://")):
        return ""
    return raw.split("#")[0].rstrip("/")


def _encode_direct_url(url: str) -> str:
    """Percent-encode non-ASCII characters in direct links (common in ?fn=Chinese filenames).

    urllib accepts only ASCII URLs; a raw non-ASCII query makes urlopen raise
    UnicodeEncodeError, the direct probe fails and the package is reported as \"no source\" with 404.
    Existing %XX escapes are preserved, never double-encoded.
    """
    try:
        p = urllib.parse.urlsplit(url)
        path = urllib.parse.quote(p.path, safe="/%")
        query = urllib.parse.quote(p.query, safe="=&%")
        return urllib.parse.urlunsplit((p.scheme, p.netloc, path, query, p.fragment))
    except Exception:
        return url


def _direct_link_url(core, name: str) -> str:
    """Per-file direct-link mapping: filename -> full direct link; empty string when missing or invalid.

    When the mapped name differs from the real package only in edition wording (hand-typed entries often lose
    spaces), treat it as the same package by alias so automatic matching hits the fastest direct link.
    """
    try:
        links = core.settings().get("update_direct_links") or {}
        if isinstance(links, dict):
            url = str(links.get(name) or "").strip()
            if not url:
                alias = ""
                try:
                    alias = core.upd_direct_alias(name) or ""
                except Exception:
                    alias = ""
                if alias:
                    url = str(links.get(alias) or "").strip()
        else:
            url = ""
    except Exception:
        return ""
    if not url.startswith(("http://", "https://")):
        return ""
    return _encode_direct_url(url.split("#")[0])


def _direct_url_for(core, name: str) -> str:
    mapped = _direct_link_url(core, name)
    if mapped:
        return mapped
    # When this device's settings has no such direct link, fall back to the one announced by a neighbour's upd_sync:
    # relay-only clients (phones) may not have synced the on-chain settings transaction yet, but the update
    # manifest already came through a neighbour; reporting "no source" would make downloads impossible.
    try:
        via_peer = core.upd_peer_direct_url(name)
    except Exception:
        via_peer = ""
    if via_peer:
        return _encode_direct_url(via_peer.split("#")[0])
    base = _direct_base(core)
    if not base:
        return ""
    return base + "/" + urllib.parse.quote(name)


def _probe_direct(url: str, want_size: int = 0):
    """Fetch a small range to measure direct-link speed and verify length, returning (bps, total length); (0.0, 0) when unusable."""
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={
            "Range": "bytes=0-%d" % (DIRECT_PROBE_BYTES - 1),
            "Accept-Encoding": "identity",
            "User-Agent": "ChainChat-Update/1",
        })
        with urllib.request.urlopen(req, timeout=DIRECT_PROBE_TIMEOUT) as r:
            code = int(getattr(r, "status", None) or r.getcode() or 200)
            n = 0
            while n < DIRECT_PROBE_BYTES:
                blk = r.read(64 * 1024)
                if not blk:
                    break
                n += len(blk)
                if time.time() - t0 > DIRECT_PROBE_TIMEOUT:
                    break
            full = 0
            m = re.match(r"bytes\s+\d+-\d+/(\d+)", str(r.headers.get("Content-Range") or ""))
            if m:
                full = int(m.group(1))
            elif code == 200:
                full = int(r.headers.get("Content-Length") or 0) or n
        if n <= 0:
            return 0.0, 0
        bps = n / max(0.05, time.time() - t0)
        if want_size and full and full != want_size:
            return 0.0, 0            # The direct link does not hold this version's package
        return bps, (full or n)
    except Exception:
        return 0.0, 0


def _stream_direct(url: str, start: int, total: int, sink,
                   chunk: int = 64 * 1024, timeout: float = 30.0) -> None:
    """Stream [start, total) from the direct link into sink, verifying the length strictly at the end."""
    headers = {"Accept-Encoding": "identity", "User-Agent": "ChainChat-Update/1"}
    if start:
        headers["Range"] = "bytes=%d-%d" % (start, total - 1)
    req = urllib.request.Request(url, headers=headers)
    got = start
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if start and int(getattr(r, "status", 0) or r.getcode() or 200) != 206:
            raise RuntimeError("Direct connection does not support resuming "
                               "an interrupted download")
        while True:
            blk = r.read(chunk)
            if not blk:
                break
            got += len(blk)
            if got > total:
                raise RuntimeError("Direct connection returned more bytes than "
                                   "the manifest length")
            sink(blk)
    if got != total:
        raise RuntimeError("Direct connection length mismatch %d/%d" % (got, total))


def _choose_direct(core, name: str, total: int, node_src: str) -> str:
    """Pick between direct link and node link: returns the direct link to use, empty string meaning the node link."""
    url = _direct_url_for(core, name)
    if not url:
        return ""
    bps_d, _full = _probe_direct(url, total)
    if bps_d <= 0:
        return ""
    # A package already stored locally is read from disk and can never be beaten by a public direct link.
    if node_src in ("local", "peer-repair"):
        return ""
    if node_src == "peer":
        # LAN neighbour: measure a small range on both sides and use the faster one.
        t0 = time.time()
        n = 0
        try:
            got = core.node.fetch_update_chunk(
                name, 0, min(DIRECT_PROBE_BYTES, max(total, 1)), timeout=8.0)
            n = len((got or (b"", 0))[0] or b"")
        except Exception:
            n = 0
        bps_n = n / max(0.05, time.time() - t0)
        if bps_n <= 0:
            return url
        return url if bps_d >= bps_n * DIRECT_SWITCH_RATIO else ""
    # public / none: nodes must move shards through the public rendezvous; a fast enough direct link is used.
    return url if bps_d >= DIRECT_MIN_BPS else ""


class Handler(BaseHTTPRequestHandler):
    server_version = "ChainChat/1.0"
    protocol_version = "HTTP/1.1"

    # Per-connection read/write timeout: stops a slow client holding a thread open
    # by sending headers and never sending the body.
    timeout = 30

    api: Api = None
    core: Core = None
    web_dir: str = ""
    max_body = MAX_BODY_BYTES

    # ---------- Utilities ----------
    def log_message(self, fmt, *args):
        return

    def _send_json(self, obj, code=200):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, path: str):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            self._send_json({"ok": False, "error": "not found"}, 404)
            return
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if path.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        if path.endswith((".html", ".css")):
            ctype += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            raise HttpError("Invalid Content-Length header", 400)
        if length <= 0:
            return {}
        limit = int(getattr(self, "max_body", MAX_BODY_BYTES) or MAX_BODY_BYTES)
        if length > limit:
            # Answer 413 first and drop the connection: never pull an oversized
            # body into memory, and never give the client room to keep writing.
            # The oversized body is discarded in chunks (it only passes through the
            # socket buffer), otherwise closing early makes the client hit a
            # connection reset and never see the 413.
            self.close_connection = True
            left = min(length, MAX_DRAIN_BYTES)
            while left > 0:
                blk = self.rfile.read(min(64 * 1024, left))
                if not blk:
                    break
                left -= len(blk)
            raise HttpError(
                f"Request body is too large (limit {limit} bytes)", 413)
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode())
        except Exception:
            raise IdentityError("Request body is not valid JSON")
        if not isinstance(data, dict):
            raise IdentityError("Request body must be a JSON object")
        return data

    def _read_raw_body(self, max_bytes: int = 600 * 1024 * 1024) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise IdentityError("Empty upload")
        if length > max_bytes:
            raise IdentityError("File too large (max 600MB)")
        return self.rfile.read(length)

    # ---------- Installer packages: raw byte upload / same-source proxy download (not JSON distribution) ----------
    def _parse_range(self, total: int) -> int:
        """Parse Range: bytes=N- (single start only); otherwise send from the beginning."""
        raw = (self.headers.get("Range") or "").strip().lower()
        if not raw.startswith("bytes="):
            return 0
        spec = raw[6:].split(",")[0].strip()
        if not spec.startswith("-") and "-" in spec:
            first = spec.split("-")[0].strip()
            if first.isdigit():
                n = int(first)
                if total > 0:
                    return n if 0 < n < total else 0
                return n if n > 0 else 0
        return 0

    def _send_update_proxy(self, query):
        """GET /api/update/proxy?name=xx -> stream the installer back.

        Order: a local updates/ package is streamed straight to the client; otherwise use public rendezvous chunks.
        For cross-network fetches the headers go out first and bytes follow, so phone downloaders do not
        time out before the first byte; Range resume is supported.
        """
        CH = 64 * 1024
        STREAM_CH = 32 * 1024
        lock = None
        try:
            name = urllib.parse.unquote((query.get("name") or [""])[0]).strip()
            core = self.core
            if not name or "/" in name or "\\" in name or name.startswith("."):
                raise IdentityError("Bad file name")
            # Serialise same-name packages: tapping repeatedly on a phone enters concurrently, and two threads writing
            # the same .part and each taking a length snapshot is exactly why "the byte count differs every time".
            lock = core.upd_proxy_lock(name)
            if not lock.acquire(blocking=False):
                raise IdentityError("This package is already being downloaded; "
                                    "wait for the current download to finish")
            local_path = os.path.join(core.updates_dir, name)
            part_path = os.path.join(core.updates_dir, "." + name + ".part")
            ann = {}
            try:
                ann = core.update_announce(name) or {}
            except Exception:
                ann = {}
            ann_size = int(ann.get("size") or 0)
            ann_sha = str(ann.get("sha256") or "").strip().lower()
            ann_src = str(ann.get("source") or "")
            # Whether the local cache can serve as the download source: it must match the authoritative entry's hash.
            # Legacy bad caches (32KB-aligned size, mismatching neighbours) are renamed aside and no longer served.
            use_local = False
            if os.path.isfile(local_path):
                try:
                    ent = {f["name"]: f for f in core.upd_manifest()}.get(name, {})
                except Exception:
                    ent = {}
                local_sha = str(ent.get("sha256") or "").strip().lower()
                local_size = int(ent.get("size") or 0)
                if ann_src == "peer-repair":
                    use_local = False
                elif ann_sha and local_sha:
                    use_local = (local_sha == ann_sha)
                elif ann_size:
                    use_local = (local_size == ann_size)
                else:
                    use_local = True
                if not use_local:
                    try:
                        stale = local_path + ".broken." + str(int(time.time()))
                        os.replace(local_path, stale)
                        core.log(f"update cache quarantined {name}: "
                                 f"local={local_size}/{local_sha[:12]} "
                                 f"announce={ann_size}/{ann_sha[:12]}")
                    except Exception:
                        pass
            total = ann_size
            if use_local:
                total = os.path.getsize(local_path)
            direct_url = ""
            if not use_local and total <= 0:
                # No length in the manifest: ask the direct-link directory first, and only probe a node chunk if that fails.
                try:
                    url_try = _direct_url_for(core, name)
                    if url_try:
                        bps_t, full_t = _probe_direct(url_try, 0)
                        if bps_t > 0 and full_t > 0 and bps_t >= DIRECT_MIN_BPS:
                            direct_url = url_try
                            total = full_t
                            core.log("update via direct link " + name + " -> " + url_try)
                except Exception:
                    pass
            if not use_local and total <= 0 and not direct_url:
                # With no source at all, stop burning "60 seconds x 2" relay retries: re-check the manifest
                # once, and if nobody has it, say "cannot fetch right now" so the user can retry after the
                # manifest syncs, instead of a meaningless timeout on phones.
                hint0 = ""
                for _try in range(2):
                    try:
                        hint0 = core.node.upd_source_hint(name)
                    except Exception:
                        hint0 = ""
                    if hint0 != "none":
                        break
                    time.sleep(2)
                if hint0 == "none":
                    raise IdentityError(
                        "This update package currently has no source: the "
                        "publishing node may be offline, or this device has not "
                        "received its manifest yet. Make sure the publishing "
                        "node is running, wait a few seconds, then tap download again")
            if not use_local and total <= 0:
                # Probe one chunk only when the length is unknown in the manifest; probed data is not persisted, and once
                # the length is known the fetch restarts from the beginning, avoiding offset drift from a partial write.
                got = core.node.fetch_update_chunk(name, 0, STREAM_CH, timeout=20)
                if not got or not got[0]:
                    src = ""
                    try:
                        src = core.node.upd_source_hint(name)
                    except Exception:
                        src = ""
                    hint = ("Neither this device nor its neighbors can fetch the "
                            "package: the publishing node may be offline, or both "
                            "sides are behind carrier-grade NAT and have not "
                            "connected to the public rendezvous point")
                    if src == "public":
                        hint = ("The package was only announced in the public "
                                "rendezvous record, but the actual fetch failed: "
                                "make sure the publishing node is online and "
                                "connected to the public rendezvous point, or ask "
                                "the administrator to configure a publicly reachable "
                                "update download address in settings")
                    raise IdentityError(hint)
                total = int(got[1] or 0) or len(got[0])
                try:
                    if os.path.isfile(part_path):
                        os.remove(part_path)
                except Exception:
                    pass
            if total <= 0:
                raise IdentityError("Update file not found")
            # ---- Direct-link directory (administrator configured) and node-link selection: use whichever is fast/works ----
            if not use_local and not direct_url:
                try:
                    direct_url = _choose_direct(core, name, total, ann_src)
                except Exception:
                    direct_url = ""
                if direct_url:
                    core.log("update via direct link " + name + " -> " + direct_url)
            range_from = self._parse_range(total) if use_local else 0
            if range_from > total:
                range_from = 0
            body_start = range_from
            body_len = total - body_start
            if range_from:
                self.send_response(206)
                self.send_header("Content-Range",
                                 f"bytes {body_start}-{total - 1}/{total}")
            else:
                self.send_response(200)
            ext = os.path.splitext(name)[1].lower()
            ctype = ("application/vnd.android.package-archive"
                     if ext == ".apk" else "application/octet-stream")
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(body_len))
            self.send_header("Accept-Ranges", "bytes")
            # Provide both an ASCII fallback name and an RFC 5987 UTF-8 filename, so downloaders that fail
            # so non-ASCII filenames keep the .apk extension instead of being treated as unknown/DRM.
            ascii_name = "chainchat-update" + ext
            self.send_header("Content-Disposition",
                             f"attachment; filename=\"{ascii_name}\"; "
                             f"filename*=UTF-8''{urllib.parse.quote(name)}")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if body_len <= 0:
                return
            # Every byte sent goes through emit, with a strict check that "bytes written == Content-Length";
            # one extra byte pollutes the keep-alive connection and corrupts the next request's status line.
            sent_box = {"n": 0}
            client_gone = {"v": False}

            def emit(b: bytes) -> None:
                if not b:
                    return
                if client_gone["v"]:
                    return
                try:
                    self.wfile.write(b)
                except (BrokenPipeError, ConnectionResetError):
                    # Phone lock screen / network switch drops the connection, which must not interrupt disk writes: finish the
                    # stored into the cache so the user's next download tap hits it directly.
                    client_gone["v"] = True
                    return
                sent_box["n"] += len(b)

            if use_local:
                left = body_len
                with open(local_path, "rb") as f:
                    if body_start:
                        f.seek(body_start)
                    while left > 0:
                        blk = f.read(min(CH, left))
                        if not blk:
                            break
                        emit(blk)
                        left -= len(blk)
                if sent_box["n"] != body_len:
                    core.log(f"update local short send {name}: "
                             f"{sent_box['n']}/{body_len}")
                return
            # ---- Cross-machine fetch: replay the persisted .part to the client first, then continue ----
            ps = 0
            try:
                if os.path.isfile(part_path):
                    ps = os.path.getsize(part_path)
            except Exception:
                ps = 0
            if ps > total:
                # A persisted length longer than declared can only be legacy drift; discard it.
                core.log(f"update part oversized {name}: {ps}>{total}, drop")
                try:
                    os.remove(part_path)
                except Exception:
                    pass
                ps = 0
            if ps == total:
                if self._upd_cache_ok(part_path, total, ann_sha):
                    try:
                        os.replace(part_path, local_path)
                    except Exception:
                        pass
                    left = body_len
                    with open(local_path, "rb") as f:
                        if body_start:
                            f.seek(body_start)
                        while left > 0:
                            blk = f.read(min(CH, left))
                            if not blk:
                                break
                            emit(blk)
                            left -= len(blk)
                    core.log(f"update cache hit {name} ({total} bytes)")
                    return
                core.log(f"update part sha mismatch {name}, drop")
                try:
                    os.remove(part_path)
                except Exception:
                    pass
                ps = 0
            part_f = None
            try:
                if ps > 0:
                    # The persisted ps bytes are the [0, ps) prefix: replay them to the client as-is so it receives
                    # so it receives contiguous data from byte 0, then continues fetching onwards.
                    with open(part_path, "rb") as f:
                        while True:
                            blk = f.read(CH)
                            if not blk:
                                break
                            emit(blk)
                    if sent_box["n"] != ps:
                        raise RuntimeError("Local resume cache is corrupted; "
                                           "please download again")
                    part_f = open(part_path, "ab")
                    try:
                        os.chmod(part_path, 0o600)
                    except OSError:
                        pass
                else:
                    try:
                        if os.path.isfile(part_path):
                            os.remove(part_path)
                    except Exception:
                        pass
                    part_f = open(part_path, "wb")
                    try:
                        os.chmod(part_path, 0o600)
                    except OSError:
                        pass

                def sink(data: bytes) -> None:
                    if not data:
                        return
                    # Persist before sending: a dropped connection does not affect cache integrity; the next request hits it.
                    if part_f is not None:
                        part_f.write(data)
                        part_f.flush()
                    emit(data)

                if direct_url:
                    # When the direct link stalls or drops, fall back to the node link seamlessly from the persisted position.
                    try:
                        _stream_direct(direct_url, ps, total, sink, chunk=CH)
                    except Exception as de:
                        core.log("update direct link failed " + name + ": " + str(de))
                        try:
                            cur = os.path.getsize(part_path)
                        except Exception:
                            cur = ps
                        if cur < total:
                            core.node.stream_update_public(name, cur, total, sink, chunk=CH)
                else:
                    # When a live neighbour session announces the package, use session chunks first; if unavailable,
                    # then falls back to the public rendezvous relay, keeping the package off slow cross-border paths.
                    hint_peer = ""
                    try:
                        hint_peer = core.node.upd_source_hint(name)
                    except Exception:
                        hint_peer = ""
                    if hint_peer == "peer":
                        try:
                            core.node.stream_update_peer(
                                name, ps, total, sink, chunk=CH)
                        except Exception as pe:
                            core.log("update peer stream failed " + name + ": " + str(pe))
                            try:
                                cur = os.path.getsize(part_path)
                            except Exception:
                                cur = ps
                            if cur < total:
                                core.node.stream_update_public(
                                    name, cur, total, sink, chunk=CH)
                    else:
                        core.node.stream_update_public(
                            name, ps, total, sink, chunk=CH)
            except RuntimeError as e:
                core.log(f"update proxy aborted: {e}")
            finally:
                if part_f is not None:
                    try:
                        part_f.close()
                    except Exception:
                        pass
                # treat "bytes persisted" as the only truth: a client disconnect affects neither verification nor promotion.
                try:
                    disk = os.path.getsize(part_path)
                except Exception:
                    disk = 0
                if disk == total:
                    if self._upd_cache_ok(part_path, total, ann_sha):
                        try:
                            os.replace(part_path, local_path)
                            core.log(f"update cached locally {name} ({total} bytes)")
                        except Exception as e:
                            core.log(f"update cache promote failed {name}: {e}")
                    else:
                        core.log(f"update cache rejected {name} (sha mismatch)")
                        try:
                            os.remove(part_path)
                        except Exception:
                            pass
                else:
                    core.log(f"update proxy interrupted {name}: {disk}/{total}")
        except IdentityError as e:
            self._send_json({"ok": False, "error": str(e)}, 404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            traceback.print_exc()
            try:
                self._send_json({"ok": False, "error": "Internal server error, please check the server log"}, 500)
            except Exception:
                pass
        finally:
            if lock is not None:
                try:
                    lock.release()
                except Exception:
                    pass

    @staticmethod
    def _upd_cache_ok(path: str, total: int, want_sha: str) -> bool:
        """Whether the persisted cache can serve as the real package: length matches and the hash (when announced) matches."""
        try:
            if os.path.getsize(path) != int(total):
                return False
        except Exception:
            return False
        if not want_sha:
            return True
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for blk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(blk)
            return h.hexdigest() == want_sha
        except Exception:
            return False

    # ---------- Input type/range narrowing: malformed input returns 400, never 500 ----------
    @staticmethod
    def _str(v, field: str = "value") -> str:
        if v is None:
            return ""
        if isinstance(v, str):
            return v
        raise IdentityError(f"{field} must be a string")

    @staticmethod
    def _int(v, field: str = "value", default: int = 0,
             lo: Optional[int] = None, hi: Optional[int] = None) -> int:
        if v is None or v == "":
            return default
        try:
            n = int(v)
        except (TypeError, ValueError):
            raise IdentityError(f"{field} must be a number")
        if lo is not None and n < lo:
            raise IdentityError(f"{field} must be >= {lo}")
        if hi is not None and n > hi:
            raise IdentityError(f"{field} must be <= {hi}")
        return n

    @staticmethod
    def _list_str(v, field: str = "value") -> list:
        if v is None:
            return []
        if not isinstance(v, list):
            raise IdentityError(f"{field} must be a list")
        return [str(x) for x in v]

    # ---------- Authentication ----------
    def require(self, admin: bool = False, active: bool = True) -> dict:
        token = self.headers.get("X-Token") or ""
        sess = self.core.accounts.session(token, touch_active=active)
        if not sess:
            raise IdentityError("Your session has expired; sign in again",
                                expired=True)
        if admin:
            role = self.core.chain.registry.get(sess["user_id"], {}).get("role")
            if role != "admin":
                raise IdentityError("You do not have permission to access this feature")
        return sess

    @property
    def token(self) -> str:
        return self.headers.get("X-Token") or ""

    @property
    def sess(self) -> Optional[dict]:
        # Read-only semantics: last_active is not renewed, so background queries never reset the idle timer.
        return self.core.accounts.session(self.token, touch_active=False)

    # ---------- Routing ----------
    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method: str):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        gate = ""
        try:
            if path.startswith("/api/"):
                if method == "GET" and path == "/api/update/proxy":
                    return self._send_update_proxy(query)
                if (ED.IS_ADMIN_EDITION and method == "POST"
                        and path == "/api/admin/update/upload"):
                    try:
                        from . import admin_api
                        return admin_api.handle_update_upload(self)
                    except Exception:
                        traceback.print_exc()
                if method == "POST" and path in IP_BLOCKED_PATHS:
                    client_ip = (self.client_address[0]
                                 if self.client_address else "")
                    lan_ok = bool(self.core.settings().get("ui_lan_access", False))
                    if not is_loopback(client_ip) and not lan_ok:
                        try:
                            self.core.log("blocked non-loopback identity", client_ip, path)
                        except Exception:
                            pass
                        msg = "Only local connections may sign in or create an identity"
                        self._send_json({"ok": False, "error": msg}, 403)
                        return
                    if self.core.ip_blocked(client_ip):
                        try:
                            self.core.log("blocked access", client_ip, path)
                        except Exception:
                            pass
                        self._send_json({"ok": False,
                                         "error": self.core.ip_block_message()},
                                        403)
                        return
                body = self._read_body() if method == "POST" else {}
                if method == "POST" and path in AUTH_FAIL_PATHS:
                    gate = _auth_gate_key(path, self.client_address, body)
                    wait = _AUTH_LIMITER.blocked_for(gate)
                    if wait > 0:
                        try:
                            self.core.log("auth attempts throttled",
                                          str(self.client_address[0]) if self.client_address else "-",
                                          path)
                        except Exception:
                            pass
                        self._send_json({"ok": False, "throttled": True,
                                         "retry_after": wait,
                                         "error": f"Too many failed attempts, retry in {wait}s"},
                                        429)
                        return
                result = self.api.dispatch(self, method, path, query, body)
                if gate:
                    _AUTH_LIMITER.record(gate, ok=True)
                self._send_json(result if isinstance(result, dict) else {"data": result})
                return
            # Static assets
            if path == "/":
                path = "/index.html"
            # Windows ntpath.normpath('/x') keeps backslashes, so normalise to forward slashes,
            # or os.path.join treats the request as a drive root, returns {"error":"forbidden"} and the UI goes blank.
            safe = os.path.normpath(path).replace("\\", "/").lstrip("/")
            web_root = os.path.abspath(self.web_dir)
            full = os.path.abspath(os.path.join(web_root, safe))
            try:
                inside = os.path.commonpath([web_root, full]) == web_root
            except ValueError:
                inside = False       # Windows cross-drive commonpath raises ValueError
            if not inside:
                self._send_json({"ok": False, "error": "forbidden"}, 403)
                return
            if os.path.isdir(full):
                full = os.path.join(full, "index.html")
            self._send_file(full)
        except IdentityError as e:
            # Failures on auth endpoints count toward throttling; the success path
            # above clears the counter.
            if gate:
                _AUTH_LIMITER.record(gate, ok=False)
            status = int(getattr(e, "status", 0) or 400)
            self._send_json({"ok": False, "error": str(e),
                              "expired": bool(getattr(e, "expired", False))}, status)
        except Exception as e:
            traceback.print_exc()
            self._send_json({"ok": False, "error": "Internal server error, please check the server log"}, 500)


def serve(core: Core, web_dir: str, host: str = "127.0.0.1", port: int = 8088):
    Handler.api = Api(core, web_dir)
    Handler.core = core
    Handler.web_dir = os.path.abspath(web_dir)

    class _Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        request_queue_size = 128  # Default 5; the kernel resets easily under concurrent handshakes

        def server_bind(self):
            # Skip socket.getfqdn(host) in http.server.HTTPServer.server_bind:
            # cloud/trimmed Windows (embeddable Python, non-ASCII hostname or broken reverse DNS)
            # raises LookupError(unknown encoding: idna)/gaierror inside getfqdn, so the UI port bind fails and
            # the health check exits 1 after 45s (measured on a cloud Windows instance). server_name is only
            # used for logs; the local UI only reaches 127.0.0.1, so use the bind address without DNS resolution.
            import socketserver
            socketserver.TCPServer.server_bind(self)
            bound_host, bound_port = self.server_address[:2]
            self.server_name = bound_host
            self.server_port = bound_port

    httpd = _Server((host, port), Handler)
    core.log(f"UI address http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        core.stop()
