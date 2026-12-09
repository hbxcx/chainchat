"""Native facade over the existing Python core.

The facade exposes capability-level methods that native UI clients call over
the local RPC bridge. It keeps the existing Core / AccountManager / Node
behavior untouched and only translates HTTP-style handlers into plain method
calls. All user-facing strings raised here are English.

File transfer (manifest / chunk / complete / saved / reject) is wired in a
later phase; the P0 surface covers authentication, account, chat, friends,
directory, coins, node, groups, asset backup, certificates, slots, settings
and update metadata.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from .core import Core
from .identity import IdentityError
from . import edition as ED
from .rpc.protocol import (
    RpcError,
    ERR_BUSINESS,
    ERR_IDENTITY,
    ERR_INVALID_PARAMS,
    ERR_PERMISSION,
    ERR_UNAUTHORIZED,
    METHOD_NOT_FOUND,
)


class CoreService:
    """Thin session-aware wrapper around a started :class:`Core`."""

    def __init__(self, core: Core):
        self.core = core
        self.methods: Dict[str, Callable] = {
            # auth / bootstrap
            "auth.bootstrap": self.bootstrap,
            "auth.register": self.register,
            "auth.admin_init": self.admin_init,
            "auth.login": self.login,
            "auth.logout": self.logout,
            # account
            "account.me": self.me,
            "account.update_profile": self.update_profile,
            "account.prefs": self.prefs,
            # chat
            "chat.send": self.send_message,
            "chat.group_send": self.send_group_message,
            "chat.messages": self.messages,
            "chat.mark_read": self.mark_read,
            "chat.clear": self.clear_chat,
            # friends / directory
            "friends.list": self.friends_list,
            "friends.add": self.friend_add,
            "friends.accept": self.friend_accept,
            "friends.remove": self.friend_remove,
            "friends.block": self.friend_block,
            "friends.unblock": self.friend_unblock,
            "directory.search": self.search,
            "directory.online": self.online,
            # coins
            "coins.view": self.coins_view,
            "coins.transfer": self.coins_transfer,
            "coins.claim": self.coins_claim,
            # node
            "node.view": self.node_view,
            "node.settings": self.node_settings,
            "node.claim": self.node_claim,
            "node.peers": self.node_peers,
            # groups
            "groups.create": self.group_create,
            "groups.delete": self.group_delete,
            "groups.disband": self.group_disband,
            # asset backup / certificates / slots
            "asset.backup": self.asset_backup,
            "asset.status": self.asset_status,
            "cert.export": self.cert_export,
            "cert.import": self.cert_import,
            "cert.list": self.cert_list,
            "backup.export": self.backup_export,
            "backup.import": self.backup_import,
            "password.change": self.password_change,
            "password.add": self.password_add,
            # admin
            "admin.settings": self.admin_settings,
            "admin.stats": self.admin_stats,
            "admin.reset": self.admin_reset,
            "admin.user": self.admin_user,
            # updates / network / logs
            "updates.check": self.updates_check,
            "updates.files": self.updates_files,
            "network.join": self.network_join,
            "network.rejoin": self.network_rejoin,
            "network.list": self.network_list,
            "logs.view": self.logs_view,
            # subchains / reputation
            "subchain.view": self.subchain_view,
            "subchain.create": self.subchain_create,
            "subchain.delete": self.subchain_delete,
            "subchain.anchor": self.subchain_anchor,
            "rep.view": self.rep_view,
            "rep.announce": self.rep_announce,
            "rep.endorse": self.rep_endorse,
            # file transfer
            "files.manifest": self.file_manifest,
            "files.chunk_upload": self.file_chunk_upload,
            "files.chunk_download": self.file_chunk_download,
            "files.chunks_download": self.file_chunks_download,
            "files.reject": self.file_reject,
            "files.cancel": self.file_cancel,
            "files.saved": self.file_saved,
            "files.complete": self.file_complete,
            # resolve / node network
            "resolve.global": self.resolve_global,
            "node.network": self.node_network,
            # update source / admin update packages
            "update.source": self.update_source,
            "update.proxy": self.update_proxy,
            "admin.update_files": self.admin_update_files,
            "admin.update_delete": self.admin_update_delete,
            "admin.update_upload": self.admin_update_upload,
            # mainnet descriptor
            "mainnet.get": self.mainnet_get,
            "mainnet.set": self.mainnet_set,
            # lifecycle
            "app.closing": self.app_closing,
        }

    # ---------------- dispatch ----------------

    def dispatch(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        handler = self.methods.get(method)
        if handler is None:
            raise RpcError(METHOD_NOT_FOUND, "Method not found")
        return handler(params or {})

    # ---------------- helpers ----------------

    @staticmethod
    def _str(value: Any, field: str) -> str:
        if value is None:
            return ""
        if isinstance(value, str):
            return value
        raise RpcError(ERR_INVALID_PARAMS, f"{field} must be a string")

    @staticmethod
    def _int(value: Any, field: str, default: int = 0,
             lo: Optional[int] = None) -> int:
        if value is None or value == "":
            return default
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise RpcError(ERR_INVALID_PARAMS, f"{field} must be a number")
        if lo is not None and n < lo:
            raise RpcError(ERR_INVALID_PARAMS, f"{field} must be >= {lo}")
        return n

    @staticmethod
    def _obj(value: Any, field: str) -> Dict[str, Any]:
        if not isinstance(value, dict):
            raise RpcError(ERR_INVALID_PARAMS, f"{field} must be an object")
        return value

    def _session(self, token: str, active: bool = True,
                 admin: bool = False) -> Dict[str, Any]:
        sess = self.core.accounts.session(token or "", touch_active=active)
        if not sess:
            raise RpcError(ERR_UNAUTHORIZED,
                           "Your session has expired; sign in again", expired=True)
        if admin:
            role = self.core.chain.registry.get(
                sess["user_id"], {}).get("role")
            if role != "admin":
                raise RpcError(ERR_PERMISSION,
                                "You do not have permission to access this feature")
        return sess

    @staticmethod
    def _wrap(fn, *args, **kwargs) -> Any:
        """Run a core call, translating IdentityError into RpcError."""
        try:
            return fn(*args, **kwargs)
        except IdentityError as exc:
            raise RpcError(ERR_IDENTITY, str(exc), expired=getattr(exc, "expired", False))

    # ---------------- auth / bootstrap ----------------

    def bootstrap(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        from .version import APP_VERSION
        st = self.core.settings()
        sess = self.core.accounts.session("", touch_active=False)
        is_admin = bool(sess and self.core.is_admin(sess["user_id"]))
        all_certs = self.core.accounts.list_certs()
        certs = all_certs if is_admin else [
            c for c in all_certs if c.get("role") != "admin"]
        mainnet = self.core.mainnet_status()
        out: Dict[str, Any] = {
            "system_name": st["system_name"],
            "node_id": self.core.node.node_id,
            "edition": ED.EDITION,
            "version": APP_VERSION,
            "update": self.core.update_status(),
            "system_admin_exists": bool(st["admin_initialized"]),
            "network_id": self.core.network_id,
            "no_rejoin": self.core.no_rejoin_status(),
            "mainnet": mainnet,
            "mainnet_valid": mainnet.get("valid", False),
            "network_catalog": self.core.network_catalog(
                available_only=ED.IS_USER_EDITION),
            "needs_mainnet": bool(ED.IS_USER_EDITION and not mainnet.get("present")),
            "p2p_port": self.core.p2p_port,
            "relay": self.core.node.relay_status(),
            "height": self.core.chain.height,
            "network_ready": bool(self.core.chain.has_admin() or all_certs),
            "users": self.core.public_user_count(),
            "online": len(self.core.online_users()),
            "certs": certs,
            "needs_admin_init": (bool(st["admin_initialized"]) is False
                                 and not self.core.accounts.has_admin_cert()
                                 and ED.ALLOW_ADMIN_INIT),
            "settings": self.core.public_settings(),
            "test_mode": st["test_mode"],
            "peers": len(self.core.node.peer_addrs()),
        }
        if is_admin:
            out["admin_initialized"] = True
            out["admin_id"] = st["admin_id"]
        return out

    def register(self, params: Dict[str, Any]) -> Dict[str, Any]:
        if ED.IS_USER_EDITION and not self.core.chain.has_admin():
            raise RpcError(ERR_IDENTITY,
                           "The network is not fully synced; registration is "
                           "temporarily unavailable. Retry later or choose another network")
        role = str(params.get("role", "user"))
        if role == "admin":
            raise RpcError(ERR_IDENTITY,
                           "This registration form does not support creating this identity type")
        user_id = self._str(params.get("user_id"), "User ID").strip()
        passwords = params.get("passwords")
        if not isinstance(passwords, list):
            raise RpcError(ERR_INVALID_PARAMS, "Passphrases must be a list")
        profile = params.get("profile") or {}
        if not isinstance(profile, dict):
            raise RpcError(ERR_INVALID_PARAMS, "Profile must be an object")
        res = self._wrap(self.core.accounts.register, user_id, passwords, profile, role=role)
        sess = self._wrap(self.core.accounts.login, user_id,
                          passwords[0]["password"], cert=res["cert"])
        self.core.publish_presence()
        return {"ok": True, "user_id": user_id, "token": sess.get("token"),
                "state": self.core.state_view(
                    self.core.accounts.session(sess.get("token", ""))),
                "cert": res["cert"], "slots": len(passwords)}

    def admin_init(self, params: Dict[str, Any]) -> Dict[str, Any]:
        if not ED.ALLOW_ADMIN_INIT:
            raise RpcError(ERR_IDENTITY, "This version does not support that operation")
        st = self.core.settings()
        if st["admin_initialized"] or self.core.accounts.has_admin_cert():
            raise RpcError(ERR_IDENTITY,
                           "An administrator already exists; only one administrator ID is allowed")
        if self.core.network_id and self.core.node.network_has_admin():
            raise RpcError(ERR_IDENTITY,
                           "The network already has a system administrator; "
                           "clear local data first to create an independent network")
        legacy_users = [uid for uid, u in self.core.chain.registry.items()
                        if u.get("role") != "admin"]
        if legacy_users:
            self.core.reset_data({}, ["chain", "state", "certs"], trusted=True)
            self.core.create_network()
        user_id = (self._str(params.get("user_id"), "User ID") or st["admin_id"])
        admin_pw = self._str(params.get("password"), "Passphrase")
        res = self._wrap(self.core.accounts.register, user_id,
                         [{"slot": 1, "password": admin_pw,
                           "label": "Administrator passphrase"}],
                         {"nickname": "Node user", "avatar": "◈"}, role="admin")
        sess = self._wrap(self.core.accounts.login, user_id, admin_pw, cert=res["cert"])
        self.core.create_network()
        self.core.publish_presence()
        return {"ok": True, "user_id": user_id, "token": sess.get("token"),
                "state": self.core.state_view(
                    self.core.accounts.session(sess.get("token", ""))),
                "cert": res["cert"], "slots": 1}

    def login(self, params: Dict[str, Any]) -> Dict[str, Any]:
        cert = None
        cert_content = params.get("cert_content")
        if cert_content is not None:
            if not isinstance(cert_content, str):
                raise RpcError(ERR_INVALID_PARAMS, "Certificate must be a JSON string")
            try:
                cert = json.loads(cert_content)
            except Exception:
                raise RpcError(ERR_INVALID_PARAMS, "Certificate is not valid JSON")
            if not isinstance(cert, dict):
                raise RpcError(ERR_INVALID_PARAMS, "Certificate must be an object")
            if (not ED.ALLOW_ADMIN_INIT
                    and str(cert.get("role") or "") == "admin"):
                raise RpcError(ERR_IDENTITY, "Unsupported certificate type")
            try:
                self.core.accounts.guard_stale_cert(cert)
            except Exception as e:
                raise RpcError(ERR_IDENTITY, str(e))
            self.core.accounts.save_cert(cert)
        elif not ED.ALLOW_ADMIN_INIT:
            local_cert = self.core.accounts.load_cert(
                self._str(params.get("user_id"), "User ID"))
            if local_cert and str(local_cert.get("role") or "") == "admin":
                raise RpcError(ERR_IDENTITY, "Unsupported certificate type")

        res = self._wrap(self.core.accounts.login,
                         self._str(params.get("user_id"), "User ID"),
                         self._str(params.get("password"), "Passphrase"), cert)
        if res.get("self_destructed"):
            return {"self_destructed": True,
                    "message": "This passphrase opens the self-destruct slot: "
                               "local data, certificates and chat history have been "
                               "erased and the account is revoked."}
        if res.get("chain_restored"):
            self.core.create_network()
        sess = self.core.accounts.session(res["token"])
        self.core.drain_mailbox(sess)
        self.core.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                       sess["identity"]["data_key"])
        import time
        self.core.presence[sess["user_id"]] = time.time()
        self.core.publish_presence()
        role = self.core.chain.registry.get(sess["user_id"], {}).get("role", "user")
        return {"token": res["token"], "slot": res["slot"], "label": res["label"],
                "role": role, "recovered": res.get("recovered", False),
                "chain_restored": res.get("chain_restored", False),
                "state": self.core.state_view(sess)}

    def logout(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False) or {}
        uid = str(sess.get("user_id") or "")
        result = self.core.accounts.logout(params.get("token", ""))
        if uid:
            self.core.presence.pop(uid, None)
            self.core.presence_nodes.pop(uid, None)
        self.core.publish_presence()
        return {"ok": True, **result}

    # ---------------- account ----------------

    def me(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        self.core.drain_mailbox(sess)
        return self.core.state_view(sess)

    def update_profile(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        patch = self._obj(params.get("profile"), "Profile")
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

    def prefs(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        patch = params.get("prefs") if isinstance(params.get("prefs"), dict) else params
        if not isinstance(patch, dict):
            raise RpcError(ERR_INVALID_PARAMS, "Preferences must be an object")
        if "clear_on_logout" in patch:
            sess["state"].setdefault("prefs", {})["clear_on_logout"] = bool(
                patch["clear_on_logout"])
            self.core.accounts.write_state(sess["user_id"], sess["slot"],
                                            sess["state"], sess["identity"]["data_key"])
        return {"ok": True,
                "prefs": dict(sess["state"].get("prefs") or {"clear_on_logout": True})}

    # ---------------- chat ----------------

    def send_message(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        to = self._str(params.get("to"), "Recipient")
        text = self._str(params.get("text"), "Message")[:4000]
        if not text.strip():
            raise RpcError(ERR_IDENTITY, "Message is empty")
        res = self._wrap(self.core.send_message, sess, to, text)
        return {"ok": True, "message": res, "state": self.core.state_view(sess)}

    def send_group_message(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        gid = self._str(params.get("gid"), "Group")
        text = self._str(params.get("text"), "Message")[:4000]
        if not text.strip():
            raise RpcError(ERR_IDENTITY, "Message is empty")
        res = self._wrap(self.core.send_group_message, sess, gid, text)
        return {"ok": True, "sent": len(res), "state": self.core.state_view(sess)}

    def messages(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        self.core.drain_mailbox(sess)
        conv = self._str(params.get("conv"), "Conversation")
        return {"messages": sess["state"].get("messages", {}).get(conv, [])}

    def mark_read(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        return self.core.mark_conversation_read(
            sess, self._str(params.get("conv"), "Conversation"))

    def clear_chat(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        self.core.clear_conversation(
            sess, self._str(params.get("conv"), "Conversation"))
        return {"ok": True, "state": self.core.state_view(sess)}

    # ---------------- friends / directory ----------------

    def friends_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        view = self.core.state_view(
            self._session(params.get("token", ""), active=False))
        return {"friends": view["friends"], "requests": view["requests"],
                "blocked": view["blocked"]}

    def friend_add(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        if not self.core.settings()["allow_add_friend"]:
            raise RpcError(ERR_IDENTITY, "Friend requests are currently disabled")
        return self._wrap(self.core.friend_request, sess,
                          self._str(params.get("to"), "Recipient"))

    def friend_accept(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._wrap(self.core.friend_accept,
                          self._session(params.get("token", "")),
                          self._str(params.get("to"), "Recipient"))

    def friend_remove(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._wrap(self.core.friend_remove,
                          self._session(params.get("token", "")),
                          self._str(params.get("to"), "Recipient"))

    def friend_block(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._wrap(self.core.block_user,
                          self._session(params.get("token", "")),
                          self._str(params.get("to"), "Recipient"))

    def friend_unblock(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._wrap(self.core.unblock_user,
                          self._session(params.get("token", "")),
                          self._str(params.get("to"), "Recipient"))

    def search(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        q_text = self._str(params.get("q"), "Query").lower()
        out: List[Dict[str, Any]] = []
        for uid, u in self.core.chain.registry.items():
            if self.core.is_admin(uid):
                continue
            if u.get("revoked") or uid == sess["user_id"]:
                continue
            nick = u.get("profile", {}).get("nickname", uid).lower()
            if q_text and q_text not in uid.lower() and q_text not in nick:
                continue
            rv = self.core.rep_view(uid, sess["user_id"])
            out.append({"user_id": uid,
                        "nickname": u.get("profile", {}).get("nickname", uid),
                        "avatar": u.get("profile", {}).get("avatar", "◈"),
                        "online": self.core.is_online(uid),
                        "rep": rv["score"], "i_endorsed": bool(rv.get("i_endorsed")),
                        "is_friend": uid in sess["state"].get("friends", {})})
            if len(out) >= 30:
                break
        return {"users": out}

    def online(self, params: Dict[str, Any]) -> Dict[str, Any]:
        if not self.core.settings()["allow_online_query"]:
            return {"users": [], "disabled": True, "total": 0,
                    "page": 1, "pages": 1, "limit": 24, "online": 0}
        sess = self._session(params.get("token", ""), active=False) or {}
        page = self._int(params.get("page"), "Page", default=1, lo=1)
        limit = self._int(params.get("limit"), "Limit", default=24, lo=1)
        online_only = str(params.get("filter", "all")).lower() in ("online", "1", "true")
        return self.core.network_users(sess.get("user_id", ""), page, limit,
                                       online_only=online_only)

    # ---------------- coins ----------------

    def coins_view(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self.core.coin_view(
            self._session(params.get("token", ""), active=False))

    def coins_transfer(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        return {"ok": True, "transfer": self._wrap(
            self.core.transfer_coins, sess,
            self._str(params.get("to"), "Recipient"),
            params.get("amount", 0),
            self._str(params.get("memo"), "Memo"))}

    def coins_claim(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {"ok": True, "claim": self._wrap(
            self.core.claim_coin_transfers, self._session(params.get("token", "")))}

    # ---------------- node ----------------

    def node_view(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self.core.node_view(
            self._session(params.get("token", ""), active=False))

    def node_settings(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        patch = params.get("patch") or params
        if not isinstance(patch, dict):
            raise RpcError(ERR_INVALID_PARAMS, "Settings must be an object")
        return self._wrap(self.core.update_node_settings, sess, patch)

    def node_claim(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._wrap(self.core.claim_node_rewards,
                          self._session(params.get("token", "")))

    def node_peers(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {"peers": self.core.node.peers_info(),
                "node_id": self.core.node.node_id,
                "p2p_port": self.core.p2p_port,
                "entries": self.core.entries.load_entries(
                    int(self.core.settings()["entry_ttl_sec"]))}

    # ---------------- groups ----------------

    def group_create(self, params: Dict[str, Any]) -> Dict[str, Any]:
        members = params.get("members") or []
        if not isinstance(members, list):
            raise RpcError(ERR_INVALID_PARAMS, "Members must be a list")
        return self._wrap(self.core.create_group,
                          self._session(params.get("token", "")),
                          self._str(params.get("name"), "Group name"),
                          [str(x) for x in members])

    def group_delete(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        res = self._wrap(self.core.delete_group, sess,
                         self._str(params.get("gid"), "Group"))
        res["state"] = self.core.state_view(sess)
        return res

    def group_disband(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        res = self._wrap(self.core.disband_group, sess,
                         self._str(params.get("gid"), "Group"))
        res["state"] = self.core.state_view(sess)
        return res

    # ---------------- asset backup / certificates / slots ----------------

    def asset_backup(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._wrap(self.core.backup_assets_to_chain,
                          self._session(params.get("token", "")))

    def asset_status(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._session(params.get("token", ""))
        return self.core.asset_backup_status()

    def cert_export(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        slot1_pw = self._str(params.get("password"), "Slot 1 passphrase")
        self.core.accounts.refresh_cert_backup(sess["user_id"],
                                               sess["identity"], sess["slot"])
        bundle = self.core.accounts.export_cert_bundle(sess["user_id"], slot1_pw)
        if not bundle:
            raise RpcError(ERR_IDENTITY, "Certificate does not exist")
        return {"bundle": base64.b64encode(bundle).decode("ascii"),
                "filename": f"{sess['user_id']}.ccert"}

    def cert_import(self, params: Dict[str, Any]) -> Dict[str, Any]:
        encoded = params.get("bundle")
        if encoded is None:
            encoded = params.get("content", "")
        if not isinstance(encoded, str) or not encoded.strip():
            raise RpcError(ERR_INVALID_PARAMS, "Certificate file must be selected")
        password = str(params.get("password") or "")
        try:
            raw = base64.b64decode(encoded.strip(), validate=False)
        except Exception:
            raw = encoded.encode("utf-8")
        if not ED.ALLOW_ADMIN_INIT:
            try:
                probe = json.loads(raw.decode("utf-8"))
                if str(probe.get("role") or "") == "admin":
                    raise RpcError(ERR_IDENTITY, "Unsupported certificate type")
            except RpcError:
                raise
            except Exception:
                pass
        return self._wrap(self.core.accounts.import_cert_bundle, raw, password)

    def cert_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        all_certs = self.core.accounts.list_certs()
        if self.core.is_admin(sess["user_id"]):
            return {"certs": all_certs}
        return {"certs": [c for c in all_certs if c.get("role") != "admin"]}

    def backup_export(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        pw = self._str(params.get("password"), "Backup passphrase")
        bundle = self.core.export_state_backup(sess, pw)
        return {"bundle": base64.b64encode(bundle).decode("ascii"),
                "filename": f"{sess['user_id']}.ccbak"}

    def backup_import(self, params: Dict[str, Any]) -> Dict[str, Any]:
        encoded = params.get("bundle")
        if encoded is None:
            encoded = params.get("content", "")
        if not isinstance(encoded, str) or not encoded.strip():
            raise RpcError(ERR_INVALID_PARAMS, "Backup file must be selected")
        password = str(params.get("password") or "")
        try:
            raw = base64.b64decode(encoded.strip(), validate=False)
        except Exception:
            raw = encoded.encode("utf-8")
        return self._wrap(self.core.import_state_backup, raw, password)

    def password_change(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        return self._wrap(self.core.accounts.change_password,
                          sess["user_id"],
                          self._str(params.get("old"), "Current passphrase"),
                          self._str(params.get("new"), "New passphrase"),
                          sess["slot"])

    def password_add(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        return self._wrap(self.core.accounts.add_password_slot,
                          sess["user_id"],
                          self._str(params.get("current"), "Current passphrase"),
                          self._str(params.get("new"), "New passphrase"),
                          self._str(params.get("label"), "Label"))

    # ---------------- admin ----------------

    def admin_settings(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), admin=True)
        patch = self._obj(params.get("patch"), "Settings")
        st = self.core.update_settings(patch, sess["identity"]["ed_seed"],
                                       sess["user_id"])
        return {"ok": True, "settings": st}

    def admin_stats(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._session(params.get("token", ""), admin=True, active=False)
        return self.core.admin_stats()

    def admin_reset(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), admin=True)
        confirm = str(params.get("confirm") or "").strip().upper()
        if confirm != "RESET":
            raise RpcError(ERR_IDENTITY, "Enter RESET to confirm the data reset")
        items = params.get("items") or []
        if not isinstance(items, list):
            raise RpcError(ERR_INVALID_PARAMS, "Reset items must be a list")
        return self._wrap(self.core.reset_data, sess, items)

    def admin_user(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), admin=True)
        from .chain import make_tx
        target = self._str(params.get("user_id"), "User ID")
        if target not in self.core.chain.registry:
            raise RpcError(ERR_IDENTITY, "User does not exist")
        patch: Dict[str, Any] = {}
        if params.get("revoked") is not None:
            patch["revoked"] = bool(params["revoked"])
        if params.get("profile"):
            if not isinstance(params["profile"], dict):
                raise RpcError(ERR_INVALID_PARAMS, "Profile must be an object")
            patch["profile"] = params["profile"]
        tx = make_tx("admin_user", sess["user_id"],
                     {"user_id": target, **patch},
                     sess["identity"]["ed_seed"], slot=0)
        self.core.chain.add_tx(tx)
        self.core.chain.mine()
        self.core.node.broadcast_tx(tx)
        return {"ok": True}

    # ---------------- updates / network / logs ----------------

    def updates_check(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return self.core.update_status()

    def updates_files(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return self.core.update_files()

    def network_join(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._wrap(self.core.join_network,
                          self._str(params.get("code"), "Network code"))

    def network_rejoin(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return self.core.rejoin_mainnet()

    def network_list(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return {"networks": self.core.network_catalog(
                    available_only=ED.IS_USER_EDITION),
                "network_id": self.core.network_id,
                "no_rejoin": self.core.no_rejoin_status()}

    def logs_view(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._session(params.get("token", ""), admin=True)
        since = self._int(params.get("since"), "Since", lo=0)
        return {"logs": self.core.get_logs(since)}

    # ---------------- subchains ----------------

    def subchain_view(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        return self.core.subchain_view(sess["user_id"], sess)

    def subchain_create(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        name = self._str(params.get("name"), "Subchain name")
        return {"ok": True,
                "subchain": self._wrap(self.core.create_subchain, sess, name)}

    def subchain_delete(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        chain_id = self._str(params.get("chain_id"), "Subchain ID")
        return {"ok": True,
                "deleted": self._wrap(self.core.delete_subchain, sess, chain_id)}

    def subchain_anchor(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        chain_id = self._str(params.get("chain_id"), "Subchain ID")
        return {"ok": True,
                "anchor": self._wrap(self.core.anchor_subchain, sess, chain_id)}

    # ---------------- reputation ----------------

    def rep_view(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        target = self._str(params.get("target"), "Target")
        return self.core.rep_view(target, sess["user_id"])

    def rep_announce(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        return {"ok": True, "rep": self._wrap(self.core.publish_reputation, sess)}

    def rep_endorse(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        target = self._str(params.get("target"), "Target user")
        active = params.get("active", True)
        if isinstance(active, str):
            active = active.lower() in ("1", "true", "on", "yes")
        return {"ok": True, "rep": self._wrap(
            self.core.endorse_user, sess, target, bool(active))}

    # ---------------- file transfer ----------------

    def file_manifest(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        return self._wrap(
            self.core.file_manifest, sess,
            self._str(params.get("to"), "Recipient"),
            self._str(params.get("name", "file"), "File name"),
            self._int(params.get("size", 0), "File size", lo=0),
            self._int(params.get("chunks", 0), "Chunk count", lo=0),
            self._str(params.get("sha256"), "Checksum"),
            self._str(params.get("fid"), "File ID"))

    def file_chunk_upload(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        return self._wrap(
            self.core.upload_chunk, sess,
            self._str(params.get("fid"), "File ID"),
            self._str(params.get("to"), "Recipient"),
            self._int(params.get("idx", 0), "Chunk index", lo=0),
            self._str(params.get("data"), "Chunk data"))

    def file_chunk_download(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        fid = self._str(params.get("fid"), "File ID")
        holder = self._str(params.get("holder"), "Holder")
        to = self._str(params.get("to"), "Sender")
        idx = self._int(params.get("idx", 0), "Chunk index", lo=0)
        data = self.core.download_chunk(sess, fid, holder, to, idx)
        if data is None:
            return {"ok": False, "missing": True}
        st = sess["state"].setdefault("files", {}).setdefault(
            fid, {"received": []})
        received = set(st.get("received", []))
        received.add(idx)
        st["received"] = sorted(received)
        self.core.accounts.write_state(
            sess["user_id"], sess["slot"], sess["state"],
            sess["identity"]["data_key"])
        return {"ok": True, "idx": idx, "data": data}

    def file_chunks_download(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""), active=False)
        fid = self._str(params.get("fid"), "File ID")
        to = self._str(params.get("to"), "Sender")
        raw = params.get("idxs") or params.get("idx") or []
        idxs: List[int] = []
        for item in raw:
            try:
                idx = int(item)
            except (TypeError, ValueError):
                continue
            if idx >= 0:
                idxs.append(idx)
            if len(idxs) >= 32:
                break
        if not idxs:
            raise RpcError(ERR_INVALID_PARAMS, "No chunk index")
        got = self.core.download_chunks(sess, fid, "", to, idxs)
        st = sess["state"].setdefault("files", {}).setdefault(
            fid, {"received": []})
        received = set(st.get("received", []))
        received.update(got.keys())
        st["received"] = sorted(received)
        self.core.accounts.write_state(
            sess["user_id"], sess["slot"], sess["state"],
            sess["identity"]["data_key"])
        return {"ok": True,
                "items": [{"idx": i, "data": d}
                          for i, d in sorted(got.items())],
                "missing": [i for i in idxs if i not in got]}

    def file_reject(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        fid = self._str(params.get("fid"), "File ID")
        frm = self._str(params.get("from"), "Sender")
        return self._wrap(
            self.core.reject_file, sess, fid, frm,
            accept=bool(params.get("accept")))

    def file_cancel(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        fid = self._str(params.get("fid"), "File ID")
        to = self._str(params.get("to"), "Recipient")
        return self._wrap(self.core.cancel_outgoing_file, sess, fid, to)

    def file_saved(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        fid = self._str(params.get("fid"), "File ID")
        path = str(params.get("path") or "")[:512]
        return self.core.mark_file_saved(sess, fid, path)

    def file_complete(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        fid = self._str(params.get("fid"), "File ID")
        st = sess["state"].setdefault("files", {}).setdefault(fid, {})
        st.update({
            "name": self._str(params.get("name"), "File name"),
            "size": self._int(params.get("size", 0), "File size", lo=0),
            "chunks": self._int(params.get("chunks", 0), "Chunk count", lo=0),
            "received": sorted(set(st.get("received", [])))
        })
        return {"ok": True}

    # ---------------- resolve / node network ----------------

    def resolve_global(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self.core.resolve_global_id(self._str(params.get("q"), "Query"))

    def node_network(self, params: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._session(params.get("token", ""))
        return self.core.set_node_network(
            sess, bool(params.get("enabled")))

    # ---------------- update source / admin packages ----------------

    def update_source(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = self._str(params.get("name"), "File name").strip()
        if not name or "/" in name or "\\" in name or name.startswith("."):
            return {"ok": False, "error": "Bad file name", "source": "none"}
        try:
            source = self.core.node.upd_source_hint(name)
        except Exception:
            source = "none"
        if source == "none" and self._has_direct_link(name):
            source = "direct"
        return {"ok": True, "source": source}

    def admin_update_files(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._session(params.get("token", ""), admin=True, active=False)
        return self.core.update_files(raw=True)

    def update_proxy(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Return an update package as base64 over RPC.

        Source order mirrors the HTTP proxy: local cache -> configured direct
        link -> live neighbor session chunks -> public rendezvous relay. The
        fetched package is verified against the announced size/hash and cached
        locally so the next call hits the local copy.
        """
        self._session(params.get("token", ""), active=False)
        name = self._str(params.get("name"), "File name").strip()
        if not name or "/" in name or "\\" in name or name.startswith("."):
            raise RpcError(ERR_INVALID_PARAMS, "Bad file name")
        core = self.core
        lock = core.upd_proxy_lock(name)
        if not lock.acquire(blocking=False):
            raise RpcError(ERR_BUSINESS,
                           "This package is already being downloaded; wait for "
                           "the current download to finish")
        try:
            return self._update_proxy_inner(name)
        finally:
            try:
                lock.release()
            except Exception:
                pass

    def _update_proxy_inner(self, name: str) -> Dict[str, Any]:
        core = self.core
        ann = core.update_announce(name) or {}
        ann_size = int(ann.get("size") or 0)
        ann_sha = str(ann.get("sha256") or "").strip().lower()
        ann_src = str(ann.get("source") or "")
        local_path = os.path.join(core.updates_dir, name)
        entries = {f["name"]: f for f in core.upd_manifest()}
        local_ent = entries.get(name, {})

        # Whether the local cache can serve as the download source: only with a matching hash/length against the authoritative entry.
        use_local = False
        if os.path.isfile(local_path):
            local_sha = str(local_ent.get("sha256") or "").strip().lower()
            local_size = int(local_ent.get("size") or 0)
            if ann_src == "peer-repair":
                use_local = False
            elif ann_sha and local_sha:
                use_local = local_sha == ann_sha
            elif ann_size:
                use_local = local_size == ann_size
            else:
                use_local = True
        if use_local:
            with open(local_path, "rb") as handle:
                data = handle.read()
            return {"ok": True, "name": name, "size": len(data),
                    "sha256": str(local_ent.get("sha256") or ann_sha),
                    "source": "local",
                    "data": base64.b64encode(data).decode("ascii")}

        total = ann_size
        direct = self._update_direct_url(name)
        if direct:
            try:
                data = self._fetch_direct(direct)
                if data and (not total or len(data) == total):
                    return self._proxy_finish(name, data, ann_size, ann_sha,
                                              "direct", local_path)
            except Exception as de:
                core.log("update direct link failed " + name + ": " + str(de))

        if total <= 0:
            got = None
            try:
                got = core.node.fetch_update_chunk(name, 0, 64 * 1024, timeout=20.0)
            except Exception:
                got = None
            if got and got[1]:
                total = int(got[1])
            elif got and got[0]:
                total = len(got[0])
            if total <= 0:
                hint = ""
                try:
                    hint = core.node.upd_source_hint(name)
                except Exception:
                    hint = ""
                if hint == "none":
                    raise RpcError(ERR_BUSINESS,
                                   "This update package currently has no source: "
                                   "the publishing node may be offline, or this "
                                   "device has not received its manifest yet.")
                raise RpcError(ERR_BUSINESS,
                               "Neither this device nor its neighbors can fetch "
                               "the package: the publishing node may be offline, "
                               "or both sides are behind carrier-grade NAT.")

        hint = ""
        try:
            hint = core.node.upd_source_hint(name)
        except Exception:
            hint = ""
        buf = bytearray()
        sink = lambda b: buf.extend(b)
        if hint == "peer":
            try:
                core.node.stream_update_peer(name, 0, total, sink,
                                             chunk=128 * 1024)
            except Exception as pe:
                core.log("update peer stream failed " + name + ": " + str(pe))
                core.node.stream_update_public(name, 0, total, sink,
                                               chunk=64 * 1024)
        else:
            core.node.stream_update_public(name, 0, total, sink,
                                           chunk=64 * 1024)
        data = bytes(buf)
        if total and len(data) != total:
            raise RpcError(ERR_BUSINESS,
                           "Downloaded package length does not match the "
                           "announced size; please retry")
        return self._proxy_finish(name, data, ann_size, ann_sha,
                                  hint or "public", local_path)

    def _update_direct_url(self, name: str) -> str:
        try:
            links = self.core.settings().get("update_direct_links") or {}
            if not isinstance(links, dict):
                return ""
            url = str(links.get(name) or "").strip()
            if not url:
                alias = ""
                try:
                    alias = self.core.upd_direct_alias(name) or ""
                except Exception:
                    alias = ""
                if alias:
                    url = str(links.get(alias) or "").strip()
        except Exception:
            return ""
        if url.startswith(("http://", "https://")):
            return url.split("#")[0]
        return ""

    def _fetch_direct(self, url: str) -> bytes:
        req = urllib.request.Request(url, headers={
            "Accept-Encoding": "identity",
            "User-Agent": "ChainChat-Update/1",
        })
        parts: List[bytes] = []
        total = 0
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            while True:
                blk = resp.read(64 * 1024)
                if not blk:
                    break
                total += len(blk)
                if total > 600 * 1024 * 1024:
                    raise RpcError(ERR_BUSINESS, "File too large (max 600MB)")
                parts.append(blk)
        return b"".join(parts)

    def _proxy_finish(self, name: str, data: bytes, ann_size: int,
                      ann_sha: str, source: str, local_path: str) -> Dict[str, Any]:
        core = self.core
        if ann_size and len(data) != ann_size:
            raise RpcError(ERR_BUSINESS,
                           "Downloaded package length does not match the "
                           "announced size; please retry")
        sha = hashlib.sha256(data).hexdigest()
        if ann_sha and sha != ann_sha:
            raise RpcError(ERR_BUSINESS,
                           "Downloaded package hash does not match the "
                           "announced value; please retry")
        try:
            tmp = local_path + ".rpcpart"
            with open(tmp, "wb") as handle:
                handle.write(data)
            core.upd_commit(name, tmp, len(data))
        except Exception as e:
            core.log(f"update rpc cache save failed {name}: {e}")
            try:
                if os.path.isfile(local_path + ".rpcpart"):
                    os.remove(local_path + ".rpcpart")
            except Exception:
                pass
        return {"ok": True, "name": name, "size": len(data),
                "sha256": ann_sha or sha, "source": source,
                "data": base64.b64encode(data).decode("ascii")}

    def admin_update_upload(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Publish a local installer so every node on the network can fetch it."""
        self._session(params.get("token", ""), admin=True)
        name = self._str(params.get("name"), "File name")
        raw = params.get("data")
        if not isinstance(raw, str) or not raw:
            raise RpcError(ERR_INVALID_PARAMS, "Package data is required")
        try:
            data = base64.b64decode(raw, validate=True)
        except Exception:
            raise RpcError(ERR_INVALID_PARAMS, "Package data must be base64")
        files = self._wrap(self.core.upd_publish, name, data)
        try:
            self.core.node.broadcast_upd_sync()
        except Exception:
            pass
        return {"ok": True, "files": files}

    def admin_update_delete(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._session(params.get("token", ""), admin=True)
        name = self._str(params.get("name"), "name")
        self.core.upd_delete(name)
        try:
            self.core.node.broadcast_upd_sync()
        except Exception:
            pass
        return {"ok": True, "files": self.core.upd_manifest()}

    def _has_direct_link(self, name: str) -> bool:
        try:
            links = self.core.settings().get("update_direct_links") or {}
            if not isinstance(links, dict):
                return False
            if str(links.get(name) or "").startswith(("http://", "https://")):
                return True
            alias = self.core.upd_direct_alias(name) or ""
            return bool(alias and str(links.get(alias) or "")
                        .startswith(("http://", "https://")))
        except Exception:
            return False

    # ---------------- mainnet descriptor ----------------

    def mainnet_get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._session(params.get("token", ""), admin=True, active=False)
        return {"mainnet": self.core.mainnet,
                "status": self.core.mainnet_status(),
                "network_id": self.core.network_id}

    def mainnet_set(self, params: Dict[str, Any]) -> Dict[str, Any]:
        self._session(params.get("token", ""), admin=True)
        if not self.core.chain.has_admin():
            raise RpcError(ERR_IDENTITY,
                           "No administrator exists yet; the mainnet "
                           "descriptor cannot be generated")
        from . import mainnet as MN
        info = dict(self.core.mainnet or MN.build_mainnet(
            self.core.chain, self.core.network_id,
            self.core.settings().get("system_name", "ChainChat Mainnet")))
        if "name" in params:
            info["name"] = str(params.get("name") or "")[:80]
        if "seeds" in params:
            info["seeds"] = MN.normalize_seeds(params.get("seeds"))
        info["network_id"] = self.core.network_id
        info["genesis"] = self.core.chain.blocks[0].hash
        info["params_version"] = self.core.chain.height
        self.core.mainnet = MN.save_mainnet(self.core.data_dir, info)
        return {"ok": True, "mainnet": self.core.mainnet,
                "status": self.core.mainnet_status()}

    # ---------------- lifecycle ----------------

    def app_closing(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        self.core.close_cleanup()
        return {"ok": True}
