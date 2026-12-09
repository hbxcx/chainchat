"""Administrator-only HTTP routes and update-package upload handler.

Registered lazily by server.py only for the administrator edition (edition=admin).
The whole file is stripped from public packages by the build scripts, so a public
build contains no ``/api/admin/*`` endpoint and no admin console front end. Even if
the public front end is reversed, these back-end endpoints cannot be reached.
"""
from __future__ import annotations

import os
import socket
import traceback
import urllib.parse

from . import edition as ED
from . import mainnet as MN
from .identity import IdentityError


def register(api, route):
    """Attach administrator routes to the Api instance.

    ``api`` is the ``Api`` instance in server.py; ``route`` is its internal
    route decorator factory.
    """
    core = api.core

    @route("POST", "/api/admin/update/delete")
    def admin_update_delete(h, q, body):
        h.require(admin=True)
        name = h._str(body.get("name"), "name")
        core.upd_delete(name)
        try:
            core.node.broadcast_upd_sync()
        except Exception:
            pass
        return {"ok": True, "files": core.upd_manifest()}

    @route("GET", "/api/admin/update/files")
    def admin_update_files(h, q, body):
        """Admin backend only: returns the full local manifest (no old-version dedup) to see and delete old packages."""
        h.require(admin=True, active=False)
        return core.update_files(raw=True)

    @route("POST", "/api/admin/init")
    def admin_init(h, q, body):
        if not ED.ALLOW_ADMIN_INIT:
            raise IdentityError("This version does not support that operation")
        st = core.settings()
        if st["admin_initialized"] or core.accounts.has_admin_cert():
            raise IdentityError("An administrator already exists; only one administrator ID is allowed")
        if core.network_id and core.node.network_has_admin():
            raise IdentityError(
                f"Network {core.network_id} already has a system "
                "administrator; re-initialization is not allowed. To create "
                "an independent network, clear local data first")
        # No administrator but old ordinary users left on the chain: leftover from an old chain. First-administrator
        # initialisation clears the old chain, so the new network stops showing old users; a new network code is generated too.
        legacy_users = [uid for uid, u in core.chain.registry.items()
                        if u.get("role") != "admin"]
        if legacy_users:
            core.reset_data({}, ["chain", "state", "certs"], trusted=True)
            core.create_network()
        user_id = h._str(body.get("user_id")) or core.settings()["admin_id"]
        admin_pw = h._str(body.get("password"), "Passphrase")
        res = core.accounts.register(
            user_id,
            [{"slot": 1, "password": admin_pw,
              "label": "Administrator passphrase"}],
            {"nickname": "Node user", "avatar": "◈"}, role="admin")
        sess = core.accounts.login(user_id, admin_pw, cert=res["cert"])
        core.create_network()
        core.publish_presence()
        return {"ok": True, "user_id": user_id, "token": sess.get("token"),
                "state": core.state_view(
                    core.accounts.session(sess.get("token", ""))),
                "cert": res["cert"], "slots": 1}

    @route("GET", "/api/logs")
    def logs(h, q, body):
        h.require(admin=True)
        since = h._int(q.get("since", ["0"])[0], "Since", lo=0)
        return {"logs": core.get_logs(since)}

    @route("POST", "/api/admin/settings")
    def admin_settings(h, q, body):
        sess = h.require(admin=True)
        patch = body.get("patch") or {}
        if not isinstance(patch, dict):
            raise IdentityError("Settings must be an object")
        st = core.update_settings(patch, sess["identity"]["ed_seed"],
                                 sess["user_id"])
        return {"ok": True, "settings": st}

    @route("POST", "/api/admin/reset")
    def admin_reset(h, q, body):
        sess = h.require(admin=True)
        confirm = str(body.get("confirm") or "").strip().upper()
        if confirm != "RESET":
            raise IdentityError("Enter RESET to confirm the data reset")
        items = body.get("items") or []
        if not isinstance(items, list):
            raise IdentityError("Reset items must be a list")
        return core.reset_data(sess, items)

    @route("GET", "/api/admin/mainnet")
    def admin_mainnet_get(h, q, body):
        h.require(admin=True, active=False)
        return {"mainnet": core.mainnet,
                "status": core.mainnet_status(),
                "network_id": core.network_id}

    @route("POST", "/api/admin/mainnet")
    def admin_mainnet_set(h, q, body):
        h.require(admin=True)
        if not core.chain.has_admin():
            raise IdentityError("No administrator exists yet; the mainnet descriptor cannot be generated")
        info = dict(core.mainnet or MN.build_mainnet(
            core.chain, core.network_id,
            core.settings().get("system_name", "ChainChat Mainnet")))
        if "name" in body:
            info["name"] = str(body.get("name") or "")[:80]
        if "seeds" in body:
            info["seeds"] = MN.normalize_seeds(body.get("seeds"))
        info["network_id"] = core.network_id
        info["genesis"] = core.chain.blocks[0].hash
        info["params_version"] = core.chain.height
        core.mainnet = MN.save_mainnet(core.data_dir, info)
        return {"ok": True, "mainnet": core.mainnet,
                "status": core.mainnet_status()}

    @route("GET", "/api/admin/stats")
    def admin_stats(h, q, body):
        h.require(admin=True, active=False)
        # Short-TTL cache plus background refresh, so polling at chain-sync peaks does not pile up and
        # trip the front end's 12s timeout with "Fetch is aborted".
        return core.admin_stats_cached()

    @route("GET", "/api/admin/users")
    def admin_users(h, q, body):
        # Light user list: on-chain registered users + network-wide directory (including those whose registration block has not synced),
        # without transactions/chain checks/logging, so the user table never times out while the chain lock is busy.
        h.require(admin=True, active=False)

        def _q(name, default=""):
            v = q.get(name) if isinstance(q, dict) else None
            if isinstance(v, list) and v:
                return str(v[0])
            return str(v) if v else default

        all_users = core.admin_users()
        total_users = len(all_users)
        online_all = len(core.online_users(include_admin=False))

        kw = _q("q").strip().lower()
        if kw:
            all_users = [u for u in all_users
                         if kw in str(u.get("user_id", "")).lower()
                         or kw in str(u.get("nickname", "")).lower()]

        status_filter = _q("filter", "all").lower()
        if status_filter == "online":
            all_users = [u for u in all_users if u.get("online")]
        elif status_filter == "offline":
            all_users = [u for u in all_users if not u.get("online")]

        sort_by = _q("sort", "online").lower()
        if sort_by == "nickname":
            all_users = sorted(all_users, key=lambda u: str(u.get("nickname", "")).lower())
        elif sort_by == "user_id":
            all_users = sorted(all_users, key=lambda u: str(u.get("user_id", "")).lower())

        filtered = len(all_users)
        try:
            page = max(1, int(_q("page", "1") or 1))
        except (TypeError, ValueError):
            page = 1
        try:
            limit = int(_q("limit", "") or _q("per_page", "0") or 0)
        except (TypeError, ValueError):
            limit = 0
        pages = 1
        if limit > 0:
            pages = max(1, (filtered + limit - 1) // limit)
            page = min(page, pages)
            all_users = all_users[(page - 1) * limit:page * limit]

        return {"users": all_users,
                "online": online_all,
                "total_users": total_users,
                "total": filtered, "page": page, "pages": pages,
                "limit": limit, "filter": status_filter, "sort": sort_by}

    @route("POST", "/api/admin/user")
    def admin_user(h, q, body):
        sess = h.require(admin=True)
        from .chain import make_tx
        target = h._str(body.get("user_id"), "User ID")
        if target not in core.chain.registry:
            raise IdentityError("User does not exist")
        patch = {}
        if body.get("revoked") is not None:
            patch["revoked"] = bool(body["revoked"])
        if body.get("profile"):
            if not isinstance(body["profile"], dict):
                raise IdentityError("Profile must be an object")
            patch["profile"] = body["profile"]
        tx = make_tx("admin_user", sess["user_id"],
                     {"user_id": target, **patch}, sess["identity"]["ed_seed"], slot=0)
        core.chain.add_tx(tx)
        core.chain.mine()
        core.node.broadcast_tx(tx)
        return {"ok": True}


def handle_update_upload(self):
    """POST /api/admin/update/upload: administrator uploads an installer (streamed to disk in blocks).

    ``self`` is the HTTP handler. X-File-Name is encodeURIComponent-encoded by the
    front end (non-ASCII names must be decoded; the old implementation did not, so
    packages with non-ASCII names/spaces failed the filename check).
    """
    core = self.core
    try:
        sess = self.require(admin=True)
        name = urllib.parse.unquote(self.headers.get("X-File-Name") or "").strip()
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise IdentityError("Empty upload")
        if length > 600 * 1024 * 1024:
            raise IdentityError("File too large (max 600MB)")
        name, tmp = core.upd_temp_path(name)
        # A client that disconnects or half-sends must not block forever: 60 seconds max per block read,
        # then the temp file is removed and an error returned, so the handler thread is not held.
        try:
            self.connection.settimeout(60)
        except Exception:
            pass
        received = 0
        try:
            with open(tmp, "wb") as f:
                while received < length:
                    blk = self.rfile.read(min(1024 * 1024, length - received))
                    if not blk:
                        break
                    f.write(blk)
                    received += len(blk)
        except (socket.timeout, TimeoutError, ConnectionError):
            try:
                if os.path.isfile(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            raise IdentityError("Upload timed out or the connection was "
                                "interrupted; please retry")
        except Exception:
            try:
                if os.path.isfile(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            raise
        if received != length:
            try:
                if os.path.isfile(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            raise IdentityError(
                f"Upload interrupted: received {received} / {length} bytes")
        files = core.upd_commit(name, tmp, received)
        core.log(f"admin {sess['user_id'][:8]}… uploaded update file "
                 f"{name} ({received} bytes)")
        # Push the new manifest to online neighbours at once, without waiting for the next handshake or cycle.
        try:
            core.node.broadcast_upd_sync()
        except Exception:
            pass
        self._send_json({"ok": True, "files": files})
    except IdentityError as e:
        self._send_json({"ok": False, "error": str(e),
                          "expired": bool(getattr(e, "expired", False))}, 400)
    except Exception:
        traceback.print_exc()
        self._send_json({"ok": False, "error": "Internal server error, please check the server log"}, 500)
