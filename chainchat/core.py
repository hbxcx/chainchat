"""Application core: ties chain, network, identity, messages, shards and coins together"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import zlib
import threading
import time
from typing import Dict, List, Optional

from . import settings as S
from . import atrest as AR
from . import edition as ED
from . import mainnet as MN
from . import update as U
from .iplimit import is_blocked as _ip_is_blocked
from .version import APP_VERSION, normalize_version, version_key
from .chain import b64d, b64e, make_tx, sha256, verify_tx
from .crypto import (aead_decrypt, aead_encrypt, aead_encrypt_fast, hkdf,
                     x25519_shared, ed25519_sign, ed25519_verify)
from .identity import (AccountManager, EntryManager, IdentityError,
                           default_state, level_progress)
from urllib.parse import quote
from .chain import Blockchain
from .net import Node
from .shamir import combine, split_bytes
from . import reputation as REP


class Core:
    # Local preferences: stored in the local data directory only, never committed or broadcast; a value here overrides the on-chain global setting.
    NODE_PREF_STORAGE_KEYS = ("node_storage_enabled", "node_max_storage_mb",
                              "ui_lan_access")
    # The public rendezvous host/port is set by the administrator in the console and delivered on-chain, so it is not a local preference;
    # this device keeps only the relay switch, the rendezvous switch and this device's relay announcement address.
    NODE_PREF_NETWORK_KEYS = ("relay_server_enabled", "public_relay_enabled")
    # Rendezvous host/port that used to be persisted as a local preference; from this build on the on-chain global settings decide.
    DEPRECATED_NODE_PREF_KEYS = ("public_relay_host", "public_relay_port",
                                 "relay_advertise_host")

    def __init__(self, data_dir: str, p2p_port: int | None = None,
                 discovery_port: int | None = None, ui_port: int | None = None,
                 host: str = "127.0.0.1"):
        self.data_dir = data_dir
        os.makedirs(os.path.join(data_dir, "entry"), exist_ok=True)
        # Local data encryption master key (held by the system keychain / DPAPI, see the atrest module)
        self._key = AR.load_or_create_key(data_dir)
        self._raw_settings = dict(S.DEFAULT_SETTINGS)
        self._settings_lock = threading.RLock()
        self.logs: List[dict] = []
        self._logs_lock = threading.Lock()
        self.p2p_port = p2p_port or int(self._raw_settings["p2p_port"])
        self.discovery_port = discovery_port or int(self._raw_settings["discovery_port"])
        self.ui_port = ui_port or int(self._raw_settings["ui_port"])
        self.host = host
        self.chain = Blockchain(os.path.join(data_dir, "chain"),
                                int(self._raw_settings["pow_difficulty"]),
                                int(self._raw_settings["block_max_txs"]),
                                key=self._key)
        self.network_file = os.path.join(data_dir, "network.json")
        self._network = self._load_network()
        # "Forbid automatic re-join" marker: written after a self-destruct (passphrase slot 3) so the public edition does not
        # re-join from the bundled mainnet description on the next start and sync the old chain back. The file is not in the wipe list,
        # so data clearing keeps it; the user can clear it explicitly with "re-join mainnet" on the sign-in page.
        self.no_rejoin_file = os.path.join(data_dir, "no_rejoin.json")
        self._no_rejoin = self._load_no_rejoin()
        self.mainnet = MN.load_mainnet(data_dir, self._key)
        if (ED.IS_USER_EDITION and self.mainnet.get("network_id")
                and not self.network_id and not self.no_rejoin_enabled()):
            self._network = {"id": self.mainnet["network_id"],
                             "created_at": int(time.time()), "pinned": True}
            self._save_network(self.mainnet["network_id"])
        self._catalogs: Dict[str, dict] = {}
        self._node_stats = self._load_node_stats()
        # Throttle state for on-chain asset shards: signature + last backup time
        self._asset_sig: Dict[str, tuple] = {}
        self._asset_last: Dict[str, float] = {}
        self._node_stats_lock = threading.RLock()
        # Short-TTL cache for the admin /api/admin/stats endpoint: the front end polls every 12s, and during chain sync
        # peaks admin_stats carries heavy fields such as node_view/relay/chain checks, so concurrent polls would
        # pile up to 20-40s timeouts and pop "Fetch is aborted". Cache for 5s; once stale, return the previous
        # snapshot first and refresh in a background thread, so the endpoint always answers in milliseconds.
        self._stats_cache: Optional[dict] = None
        self._stats_cache_ts = 0.0
        self._stats_refreshing = False
        self._stats_cache_lock = threading.Lock()
        # Merge lock for background presence broadcasts: only one background thread may broadcast online status from sign-in/tick.
        self._presence_guard = threading.Lock()
        # Network-wide user directory: caches registration-transaction copies forwarded by other nodes (each transaction
        # carries the user's ed25519 self-signature with x_pub/slot_keys). When the local chain has not synced a user's
        # registration block (cross-network snapshots were throttled), the directory still reveals the user and allows encrypted messaging.
        # Read-only directory: never writes the on-chain registry and never touches shard storage.
        self.userdir_file = os.path.join(data_dir, "userdir.json")
        self._userdir_lock = threading.Lock()
        self.remote_identities: Dict[str, dict] = self._load_userdir()
        self._userdir_cache: Dict[str, dict] = {}
        self._userdir_cache_sig = ""
        self._userdir_rot = 0
        self._userdir_last_pub = 0.0
        self._userdir_last_req = 0.0
        self._userdir_req_seen: Dict[str, float] = {}
        self._userdir_import_lock = threading.Lock()
        self._userdir_import_running = False
        self._userdir_import_dirty = False
        # Cross-network card: an explicitly addressable identity of the form userID@networkCode. The card is signed by
        # the owner with their ed25519 key inside a signed-in session (the signature covers the net field), so users on other
        # networks can verify the uid-to-key binding without joining or syncing that chain; it is returned only when queried.
        self.gcard_file = os.path.join(data_dir, "gcards.json")
        self._gcard_lock = threading.Lock()
        self.cross_identities: Dict[str, dict] = self._load_gcards()
        self._gcard_last_save = 0.0
        self._gcard_last_pub = 0.0
        self._gcard_req_seen: Dict[str, float] = {}
        self.node_prefs_file = os.path.join(data_dir, "node_prefs.json")
        self._node_prefs = self._load_node_prefs()
        # Clean up legacy local rendezvous host/port values: from this build on the on-chain administrator config decides,
        # so a stale on-disk value can no longer keep overriding the delivered global one.
        for _k in self.DEPRECATED_NODE_PREF_KEYS:
            self._node_prefs.pop(_k, None)
        self._save_node_prefs()
        self.pending_admin_file = os.path.join(data_dir, "admin_id.txt")
        self._pending_admin_id = self._load_or_make_admin_id()
        # Even without an administrator yet, the admin edition must have a network code before starting P2P:
        # otherwise, with an empty network_id, the device does not refuse old neighbours and the old chain/users get
        # synced in before initialization. An existing administrator's code is derived from genesis so reinstalls recover it.
        if not self.network_id and not ED.IS_USER_EDITION:
            self.create_network()
        self.node = Node(data_dir, self.p2p_port, self.discovery_port,
                         self.settings, self.chain,
                         on_message=self._on_envelope, on_chain=self._on_chain,
                         on_presence=self._on_presence, on_control=self._on_control, log=self.log,
                         key=self._key)
        self.node.network_id_fn = lambda: self.network_id
        self.node.network_info_fn = lambda: self._network_info()
        self.node.catalog_fn = self.network_catalog
        self.node.on_catalog = self._on_catalog
        self.node.on_file_reject = self._on_file_reject
        self.node.on_file_receipt = self._on_file_receipt
        self.node.core = self
        self.entries = EntryManager(data_dir, self.p2p_port, key=self._key)
        self.node.entry_manager = self.entries
        self.accounts = AccountManager(data_dir, self.chain, self.settings, self.node,
                                       key=self._key)
        self.accounts.idle_guard = self.idle_exempt_active
        self.accounts.recover_fn = self.recover_shards
        self.accounts.asset_merge_fn = self.merge_assets_into_state
        self.start_ts = time.time()
        self.chain.on_mined = self._on_mined
        self._running = False
        self._threads: List[threading.Thread] = []
        self.presence: Dict[str, float] = {}
        self._shard_state: Dict[str, dict] = {}
        self.presence_nodes: Dict[str, str] = {}
        # Cross-network shard relaying: file_req/file_data travel in encrypted envelopes (MQTT + TCP);
        # the requester waits here for the shard ciphertext the peer returns through the envelope.
        self._file_relay_pend: Dict[str, dict] = {}
        self._file_relay_lock = threading.Lock()
        # Update downloads: same-name packages are serialised so two requests never write the same .part file.
        self._upd_proxy_locks: Dict[str, threading.Lock] = {}
        self._upd_proxy_locks_guard = threading.Lock()
        self._last_tick = time.time()

    # ---------------- First administrator ID ----------------
    def _load_or_make_admin_id(self) -> str:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        code = "".join(str(AR.load_text(self._key, self.pending_admin_file,
                                        b"admin_id", "")).upper().split())
        if 4 <= len(code) <= 8:
            return code
        code = "".join(secrets.choice(alphabet) for _ in range(5))
        try:
            AR.save_text(self._key, self.pending_admin_file, b"admin_id", code)
        except Exception:
            pass
        return code

    # ---------------- System network code ----------------
    def _load_network(self) -> dict:
        data = AR.load_json(self._key, self.network_file, b"network", None)
        return data if isinstance(data, dict) else {}

    @property
    def network_id(self) -> str:
        return str(self._network.get("id") or "")

    def _save_network(self, code: str) -> None:
        self._network = {"id": code, "created_at": int(time.time())}
        AR.save_json(self._key, self.network_file, b"network", self._network)

    # ------------- Forbid automatic re-join marker -------------
    def _load_no_rejoin(self) -> dict:
        data = AR.load_json(self._key, self.no_rejoin_file, b"no_rejoin", None)
        return data if isinstance(data, dict) else {}

    def no_rejoin_enabled(self) -> bool:
        return bool(self._no_rejoin.get("enabled"))

    def no_rejoin_status(self) -> dict:
        return {"enabled": self.no_rejoin_enabled(),
                "since": int(self._no_rejoin.get("since") or 0),
                "reason": str(self._no_rejoin.get("reason") or "")}

    def set_no_rejoin(self, enabled: bool, reason: str = "") -> dict:
        """Write/clear the \"forbid automatic re-join\" marker (ciphertext on disk, kept when data is cleared)."""
        if enabled:
            self._no_rejoin = {"enabled": True,
                               "since": int(self._no_rejoin.get("since") or time.time()),
                               "reason": reason}
            AR.save_json(self._key, self.no_rejoin_file, b"no_rejoin", self._no_rejoin)
        else:
            self._no_rejoin = {}
            try:
                os.remove(self.no_rejoin_file)
            except OSError:
                pass
        return self.no_rejoin_status()

    def rejoin_mainnet(self) -> dict:
        """Explicit re-join from the user: clear the forbid marker, restore the network code from the mainnet description and restart the node.

        The reset_floor chain watermark written at self-destruct is cleared too, otherwise the old mainnet chain
        (transactions older than the self-destruct moment) would be blocked by the watermark forever; re-joining is
        the user explicitly accepting that chain.
        """
        if not ED.IS_USER_EDITION:
            raise IdentityError("Only the public edition can re-join the mainnet")
        code = str((self.mainnet or {}).get("network_id") or "")
        if not code:
            raise IdentityError("Mainnet descriptor is missing; restore mainnet.json or reinstall")
        try:
            self.node.stop()
        except Exception:
            pass
        self.set_no_rejoin(False)
        self._save_network(code)
        try:
            os.remove(os.path.join(self.data_dir, "chain", "reset_floor"))
        except OSError:
            pass
        try:
            self.chain.reset_floor = 0
        except Exception:
            pass
        try:
            self.node.start()
        except Exception as e:
            self.log("Node restart after rejoin failed", e)
        self.publish_presence()
        self.log(f"Re-joined mainnet {code} after self-destruct")
        return {"ok": True, "network_id": code,
                "mainnet": self.mainnet_status(),
                "no_rejoin": self.no_rejoin_status()}


    @staticmethod
    def normalize_network_code(code: str) -> str:
        code = "".join(str(code or "").upper().split())
        if code and not code.startswith("CC-"):
            code = "CC-" + code
        return code

    def create_network(self) -> str:
        """Generate the system network code on first administrator initialization; restoring the same chain keeps the same code."""
        if self.network_id:
            return self.network_id
        if ED.IS_USER_EDITION:
            # The public edition cannot create a mainnet and only adopts the bundled or existing mainnet description.
            code = str((self.mainnet or {}).get("network_id") or "")
            if not code:
                raise IdentityError("The public edition is missing mainnet.json and cannot create an independent network")
            self._save_network(code)
            self.log(f"Public build bound to mainnet {code}")
            return code
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        if self.chain.has_admin():
            # Derived deterministically from genesis: restoring the same chain after a reinstall keeps the network code
            genesis = str(self.chain.blocks[0].hash or "")
            admins = sorted(uid for uid, u in self.chain.registry.items()
                            if u.get("role") == "admin")
            seed = genesis + "|" + "|".join(admins)
            digest = hashlib.sha256(("chainchat-network|" + seed).encode()).digest()
            code = "CC-" + "".join(alphabet[digest[i] % len(alphabet)] for i in range(8))
        else:
            code = "CC-" + "".join(secrets.choice(alphabet) for _ in range(8))
        self._save_network(code)
        self._save_mainnet_descriptor()
        self.log(f"System network code created {code}")
        return code

    def _save_mainnet_descriptor(self) -> dict:
        """The admin edition writes mainnet.json after creating the mainnet; the public edition never changes it."""
        seeds = self._raw_settings.get("bootstrap_peers") or []
        info = MN.build_mainnet(self.chain, self.network_id,
                                self._raw_settings.get("system_name", "ChainChat Mainnet"),
                                seeds)
        if self.mainnet:
            info["seeds"] = MN.normalize_seeds(
                list(info.get("seeds") or []) + list(self.mainnet.get("seeds") or []))
            info["name"] = self.mainnet.get("name") or info["name"]
        self.mainnet = MN.save_mainnet(self.data_dir, info, self._key)
        return self.mainnet

    def mainnet_status(self) -> dict:
        if not self.mainnet:
            return {"present": False, "valid": not ED.IS_USER_EDITION,
                    "reason": "Missing mainnet.json; the client edition requires "
                              "the bundled mainnet descriptor",
                    "network_id": self.network_id}
        out = MN.verify_mainnet(self.chain, self.network_id, self.mainnet)
        out["present"] = True
        out["name"] = self.mainnet.get("name", "")
        out["seeds"] = list(self.mainnet.get("seeds") or [])
        out["admin_fingerprint"] = MN.pub_fingerprint(self.mainnet.get("admin_pub", ""))
        return out

    def _network_info(self) -> dict:
        """Mainnet information shown in the node directory / chain-code table without leaking the administrator ID."""
        st = self.settings()
        return {
            "network_id": self.network_id,
            "name": self.mainnet.get("name") or st.get("system_name", "ChainChat"),
            "admin_fingerprint": MN.pub_fingerprint((self.mainnet or {}).get("admin_pub", "")),
            "genesis": (self.chain.blocks[0].hash if self.chain.blocks else ""),
            "height": self.chain.height,
            "ready": bool(self.chain.has_admin()),
            "online": len(self.online_users(include_admin=True)),
            "peers": len(self.node.peer_addrs()),
            "edition": ED.EDITION,
            "relay_ep": self.node._relay_endpoint(),
            "params_version": self.chain.height,
            "last_seen": int(time.time()),
        }

    def _on_catalog(self, networks: List[dict]) -> None:
        for info in networks or []:
            if not isinstance(info, dict):
                continue
            nid = str(info.get("network_id") or "")
            if not nid:
                continue
            info = dict(info)
            info["last_seen"] = int(time.time())
            self._catalogs[nid] = info

    def network_catalog(self, available_only: bool = False) -> List[dict]:
        """Chain-code table. available=True means the network has a chain that can still be discovered automatically.

        The public dropdown takes only available entries, so codes that are merely built in and have not
        produced a chain are not listed. When merging local info with neighbour reports, the larger chain height wins,
        the newer discovery time wins, and the local online/neighbour counts stay authoritative.
        """
        now = int(time.time())
        out: dict[str, dict] = {}
        fresh_chain: dict[str, bool] = {}
        for info in [self._network_info()] + list(self._catalogs.values()):
            if not isinstance(info, dict):
                continue
            nid = str(info.get("network_id") or "")
            if not nid:
                continue
            try:
                height = int(info.get("height", 0) or 0)
                seen = int(info.get("last_seen", 0) or 0)
            except (TypeError, ValueError):
                height, seen = 0, 0
            if height > 0 and seen and now - seen <= 900:
                fresh_chain[nid] = True
            if nid not in out:
                out[nid] = dict(info)
                continue
            cur = out[nid]
            if height > int(cur.get("height", 0) or 0):
                cur["height"] = height
            if seen > int(cur.get("last_seen", 0) or 0):
                cur["last_seen"] = seen
            for key in ("name", "admin_fingerprint", "genesis", "edition"):
                if not cur.get(key) and info.get(key):
                    cur[key] = info[key]
            if info.get("ready"):
                cur["ready"] = True
        for nid, info in out.items():
            info["available"] = bool(fresh_chain.get(nid) and info.get("ready", True))
        items = [n for n in out.values() if n.get("network_id")]
        if available_only:
            items = [n for n in items if n.get("available")]
        return sorted(items, key=lambda x: (not bool(x.get("available")),
                                            -int(x.get("online", 0) or 0),
                                            str(x.get("network_id", ""))))

    # ---------------- Subchains: main-chain anchoring + global ID routing ----------------
    def subchain_catalog(self, include_deleted: bool = False) -> List[dict]:
        subs = self.chain.state.get("subchains", {}) or {}
        items = []
        for v in subs.values():
            if v.get("deleted") and not include_deleted:
                continue
            item = dict(v, parent=v.get("parent") or self.network_id)
            items.append(item)
        return sorted(items,
                      key=lambda x: (-int(x.get("updated", 0)), str(x.get("chain_id", ""))))

    def subchain_quota(self, sess: dict) -> dict:
        st = self.settings()
        owner = sess["user_id"]
        created = int((self.chain.state.get("subchain_counts", {}) or {}).get(owner, 0))
        free_count = int(st["subchain_free_count"])
        lv = level_progress(float(sess["state"].get("exp", 0)), int(st["level_base_exp"]),
                            float(st["level_growth"]))["level"]
        coins = max(0.0, float(sess["state"].get("coins", 0)))
        needs_paid = created >= free_count
        cost = float(st["subchain_extra_coins"]) if needs_paid else 0.0
        min_level = int(st["subchain_extra_min_level"]) if needs_paid else 1
        min_rep = max(0, int(st["subchain_min_rep"]))
        my_rep = self.rep_view(owner)["score"]
        rep_ok = my_rep >= min_rep
        can_create = bool(st["allow_subchain"]) and rep_ok and (not needs_paid or (
            lv >= min_level and coins + 1e-9 >= cost))
        return {
            "created_total": created, "free_count": free_count,
            "remaining_free": max(0, free_count - created),
            "next_is_paid": needs_paid, "next_cost": round(cost, 2),
            "next_min_level": min_level, "level": lv, "coins": round(coins, 2),
            "allow_subchain": bool(st["allow_subchain"]),
            "min_rep": min_rep, "my_rep": my_rep, "rep_ok": rep_ok,
            "coin_name": st["coin_name"], "can_create": can_create,
        }

    def subchain_view(self, user_id: str, sess: dict | None = None) -> dict:
        subs = self.subchain_catalog()
        mine = [s for s in subs if s.get("owner") == user_id]
        deleted = [s for s in self.subchain_catalog(include_deleted=True)
                   if s.get("owner") == user_id and s.get("deleted")]
        out = {
            "network_id": self.network_id,
            "chain_id": self.network_id,
            "mainnet_anchored": bool(self.chain.has_admin()),
            "subchains": subs,
            "mine": mine,
            "mine_deleted": deleted,
            "global_id": self.global_id_for(user_id),
        }
        if sess is not None:
            out.update(self.subchain_quota(sess))
        return out

    def global_id_for(self, user_id: str, chain_id: Optional[str] = None) -> str:
        if not user_id:
            return ""
        return f"{user_id}@{chain_id or self.network_id}"

    def resolve_global_id(self, value: str) -> dict:
        """Parse user@chainCode; the code must be the mainnet or an anchored subchain."""
        raw = str(value or "").strip()
        if "@" not in raw:
            raw = f"{raw}@{self.network_id}" if self.network_id else raw
        user_id, chain_id = raw.split("@", 1)
        user_id, chain_id = user_id.strip(), chain_id.strip().upper()
        if not user_id or not chain_id or "@" in user_id or "@" in chain_id:
            raise IdentityError("Global ID must be in the form userID@chaincode")
        external = self._is_external_net(chain_id)
        if external:
            # Different network codes: only explicit ID@networkCode addressing, verified with the self-signed card.
            if not self.gcard_for(user_id, chain_id):
                try:
                    self.request_gcard(user_id, chain_id)
                except Exception:
                    pass
                raise IdentityError(
                    f"Requesting the identity card of this user from network {chain_id}, please retry shortly")
        elif chain_id != self.network_id:
            sc = self.chain.state.get("subchains", {}).get(chain_id)
            if not sc or sc.get("deleted"):
                raise IdentityError(f"Chain code {chain_id} is not anchored "
                                "to the main chain or has been deleted")
            if user_id not in self.chain.registry and user_id not in self.remote_identities:
                try:
                    self.request_userdir(force=True)
                except Exception:
                    pass
                raise IdentityError("Syncing that user\'s identity public key; please retry shortly")
        else:
            if user_id not in self.chain.registry and user_id not in self.remote_identities:
                # When the local chain lacks the registration block, the directory may not have it yet either: ask a neighbour once.
                try:
                    self.request_userdir(force=True)
                except Exception:
                    pass
                raise IdentityError("Syncing that user\'s identity public key; please retry shortly")
        return {"user_id": user_id, "chain_id": chain_id,
                "global_id": f"{user_id}@{chain_id}"}

    def create_subchain(self, sess: dict, name: str = "") -> dict:
        if self.is_admin(sess["user_id"]):
            raise IdentityError("The administrator only maintains the main chain and cannot create subchains")
        if not self.chain.has_admin():
            raise IdentityError("The main chain is not initialized; subchains cannot be anchored yet")
        st = self.settings()
        if not st["allow_subchain"]:
            raise IdentityError("Subchains are disabled by the administrator")
        owner = sess["user_id"]
        quota = self.subchain_quota(sess)
        if not quota["rep_ok"]:
            raise IdentityError(
                f"Creating a subchain requires reputation >= "
                f"{quota['min_rep']}; current {quota['my_rep']}")
        if quota["next_is_paid"]:
            if quota["level"] < quota["next_min_level"]:
                raise IdentityError(
                    f"The next subchain requires level {quota['next_min_level']}; "
                    f"current level {quota['level']}")
            if float(sess["state"].get("coins", 0)) + 1e-9 < quota["next_cost"]:
                raise IdentityError(
                    f"The next subchain costs {quota['next_cost']} "
                    f"{st['coin_name']}; insufficient balance")
        nm = (str(name or "").strip() or f"{owner}'s private chain")[:48]
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        chain_id = ""
        for _ in range(20):
            cid = "SC-" + "".join(secrets.choice(alphabet) for _ in range(8))
            if cid not in self.chain.state.get("subchains", {}):
                chain_id = cid
                break
        if not chain_id:
            raise IdentityError("Could not generate a subchain code; please retry")
        cost = float(quota["next_cost"])
        if cost > 0:
            sess["state"]["coins"] = round(float(sess["state"].get("coins", 0)) - cost, 4)
        ts = int(time.time())
        genesis = sha256(f"subchain|{self.network_id}|{chain_id}|{owner}|{nm}|{ts}".encode()).hex()
        tx = make_tx("subchain_register", owner,
                     {"chain_id": chain_id, "name": nm, "owner": owner,
                      "parent": self.network_id, "genesis": genesis,
                      "head": genesis, "height": 0, "cost": cost},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        if not self.chain.add_tx(tx):
            if cost > 0:
                sess["state"]["coins"] = round(float(sess["state"].get("coins", 0)) + cost, 4)
            raise IdentityError("Subchain registration transaction was rejected")
        self.chain.mine()
        self.node.broadcast_tx(tx)
        if cost > 0:
            self.accounts.write_state(owner, sess["slot"], sess["state"],
                                      sess["identity"]["data_key"])
        self.log(f"Subchain anchored to main chain {chain_id} owner={owner} cost={cost}")
        return {"chain_id": chain_id, "name": nm, "owner": owner,
                "parent": self.network_id, "genesis": genesis,
                "head": genesis, "height": 0, "created": ts,
                "cost": cost, "coin_name": st["coin_name"]}

    def delete_subchain(self, sess: dict, chain_id: str) -> dict:
        sc = self.chain.state.get("subchains", {}).get(str(chain_id or "").upper())
        if not sc or sc.get("deleted"):
            raise IdentityError("The subchain does not exist or has been deleted")
        if sc.get("owner") != sess["user_id"]:
            raise IdentityError("Only the subchain owner can delete it")
        tx = make_tx("subchain_delete", sess["user_id"],
                     {"chain_id": sc["chain_id"]},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        if not self.chain.add_tx(tx):
            raise IdentityError("Subchain deletion transaction was rejected")
        self.chain.mine()
        self.node.broadcast_tx(tx)
        self.log(f"Subchain deleted {sc['chain_id']} owner={sess['user_id']}")
        return {"chain_id": sc["chain_id"], "deleted": True}

    def anchor_subchain(self, sess: dict, chain_id: str) -> dict:
        sc = self.chain.state.get("subchains", {}).get(str(chain_id or "").upper())
        if not sc or sc.get("deleted"):
            raise IdentityError("The subchain does not exist or has been deleted")
        if sc.get("owner") != sess["user_id"]:
            raise IdentityError("Only the subchain owner can anchor it")
        height = int(sc.get("height", 0)) + 1
        head = sha256(f"anchor|{sc['chain_id']}|{sc.get('head','')}|{height}|"
                      f"{sc.get('updated',0)}|{int(time.time())}".encode()).hex()
        tx = make_tx("subchain_anchor", sess["user_id"],
                     {"chain_id": sc["chain_id"], "head": head, "height": height},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        if not self.chain.add_tx(tx):
            raise IdentityError("Subchain anchor transaction was rejected")
        self.chain.mine()
        self.node.broadcast_tx(tx)
        self.log(f"Subchain anchor updated {sc['chain_id']} height={height}")
        return {"chain_id": sc["chain_id"], "head": head, "height": height,
                "updated": int(time.time())}

    # ---------------- Chain coins: balance, transfers, offline claims ----------------
    def _coin_pending(self, sess: dict) -> List[dict]:
        if int(sess.get("slot", 1)) != 1:
            return []
        state = sess["state"]
        claimed = set(state.get("claimed_coin_txs") or [])
        out = []
        for item in self.chain.state.get("coin_ledger", []) or []:
            h = str(item.get("hash") or "")
            if item.get("to") != sess["user_id"] or h in claimed:
                continue
            out.append(dict(item))
        return out

    def coin_view(self, sess: dict) -> dict:
        st = self.settings()
        user = sess["user_id"]
        ledger = self.chain.state.get("coin_ledger", []) or []
        pending = self._coin_pending(sess)
        recent = [dict(x) for x in ledger
                  if x.get("from") == user or x.get("to") == user][-12:]
        state = sess["state"]
        cur_level = level_progress(float(state["exp"]), int(st["level_base_exp"]),
                                   float(st["level_growth"]))["level"]
        min_level = int(st["coin_trade_min_level"])
        return {
            "user_id": user, "balance": round(max(0.0, float(state.get("coins", 0))), 2),
            "coin_name": st["coin_name"],
            "allow_coins": bool(st["allow_coins"]),
            "allow_trade": bool(st["allow_coins"] and st["allow_coin_trade"]),
            "level": cur_level, "min_level": min_level,
            "min_amount": float(st["coin_trade_min"]),
            "max_amount": float(st["coin_trade_max"]),
            "pending": round(sum(float(x.get("amount", 0)) for x in pending), 2),
            "pending_count": len(pending), "recent": recent,
        }

    def _claim_coins_for_sess(self, sess: dict) -> dict:
        if int(sess.get("slot", 1)) != 1:
            raise IdentityError("Only the primary passphrase slot can claim coins")
        pending = self._coin_pending(sess)
        if not pending:
            return {"claimed": 0.0, "count": 0}
        total = round(sum(float(x.get("amount", 0)) for x in pending), 4)
        state = sess["state"]
        state["coins"] = round(float(state.get("coins", 0)) + total, 4)
        claimed = list(state.get("claimed_coin_txs") or [])
        claimed.extend(str(x.get("hash") or "") for x in pending if x.get("hash"))
        state["claimed_coin_txs"] = claimed[-5000:]
        self.accounts.write_state(sess["user_id"], sess["slot"], state,
                                  sess["identity"]["data_key"])
        return {"claimed": total, "count": len(pending)}

    def claim_coin_transfers(self, sess: dict) -> dict:
        if not self.settings()["allow_coins"]:
            raise IdentityError("The coin system is disabled by the administrator")
        return self._claim_coins_for_sess(sess)

    def transfer_coins(self, sess: dict, to_user: str, amount, memo: str = "") -> dict:
        st = self.settings()
        if not st["allow_coins"]:
            raise IdentityError("The coin system is disabled by the administrator")
        if not st["allow_coin_trade"]:
            raise IdentityError("Coin transfers are disabled by the administrator")
        if int(sess.get("slot", 1)) != 1:
            raise IdentityError("Only the primary passphrase slot can transfer coins")
        state = sess["state"]
        cur_level = level_progress(float(state["exp"]), int(st["level_base_exp"]),
                                   float(st["level_growth"]))["level"]
        min_level = int(st["coin_trade_min_level"])
        if min_level > 1 and cur_level < min_level:
            raise IdentityError(
                f"Transfer unlocks at level {min_level}; current level is {cur_level}")
        sender = sess["user_id"]
        to = str(to_user or "").strip()
        if not to or to == sender:
            raise IdentityError("Choose another user as the recipient")
        if to not in self.chain.registry:
            raise IdentityError("The recipient is not in the on-chain user table")
        if self.chain.registry.get(to, {}).get("revoked"):
            raise IdentityError("The recipient account has been revoked")
        if self.is_admin(to):
            raise IdentityError("You cannot transfer coins to the system administrator")
        try:
            amt = round(float(amount), 4)
        except (TypeError, ValueError):
            raise IdentityError("Invalid transfer amount")
        if amt < float(st["coin_trade_min"]) or amt > float(st["coin_trade_max"]):
            raise IdentityError(
                f"Transfer amount must be between {st['coin_trade_min']} "
                f"and {st['coin_trade_max']} {st['coin_name']}")
        balance = float(sess["state"].get("coins", 0))
        if balance + 1e-9 < amt:
            raise IdentityError(f"Insufficient balance; current balance {round(balance, 2)} {st['coin_name']}")
        sess["state"]["coins"] = round(balance - amt, 4)
        tx = make_tx("coin_transfer", sender,
                     {"to": to, "amount": amt, "memo": str(memo or "")[:80]},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        if not self.chain.add_tx(tx):
            sess["state"]["coins"] = round(balance, 4)
            raise IdentityError("Coin transfer transaction was rejected")
        self.chain.mine()
        self.node.broadcast_tx(tx)
        self.accounts.write_state(sender, sess["slot"], sess["state"],
                                  sess["identity"]["data_key"])
        self.log(f"Coin transfer {sender} -> {to} {amt}")
        return {"to": to, "amount": amt, "balance": sess["state"]["coins"],
                "coin_name": st["coin_name"], "tx": sha256(tx.get("sig", "").encode()).hex()[:16]}

    def _load_node_stats(self) -> dict:
        path = os.path.join(self.data_dir, "node_stats.json")
        defaults = {"uptime_seconds": 0, "served_bytes": 0, "stored_bytes": 0,
                    "shards_stored": 0, "challenges_passed": 0,
                    "challenges_failed": 0, "pending_exp": 0.0,
                    "pending_coins": 0.0, "last_ts": 0}
        data = AR.load_json(self._key, path, b"node_stats", None)
        if isinstance(data, dict):
            defaults.update({k: data[k] for k in defaults if k in data})
        defaults["last_ts"] = int(defaults.get("last_ts") or time.time())
        return defaults

    def _save_node_stats(self) -> None:
        path = os.path.join(self.data_dir, "node_stats.json")
        try:
            with self._node_stats_lock:
                AR.save_json(self._key, path, b"node_stats", self._node_stats)
        except Exception:
            pass

    def _load_node_prefs(self) -> dict:
        data = AR.load_json(self._key, self.node_prefs_file, b"node_prefs", None)
        return data if isinstance(data, dict) else {}

    def _save_node_prefs(self) -> None:
        try:
            AR.save_json(self._key, self.node_prefs_file, b"node_prefs",
                         self._node_prefs)
        except Exception:
            pass

    def node_score(self, stats: Optional[dict] = None) -> dict:
        """Composite node score: online, storage, service, reputation, level."""
        st = self.settings()
        stats = stats or self.node.storage_stats()
        uptime = max(0, int(time.time() - self.node.started_at))
        uptime_hours = uptime / 3600.0
        online_score = min(100.0, uptime_hours * 4.0)  # Fills up in about 25 hours
        cap = max(1, int(stats.get("storage_limit_bytes", 1)))
        storage_score = min(100.0, stats.get("stored_bytes", 0) / cap * 100.0)
        served_gb = stats.get("served_bytes", 0) / (1024 ** 3)
        service_score = min(100.0, served_gb * 20.0)
        passed = int(stats.get("challenges_passed", 0))
        failed = int(stats.get("challenges_failed", 0))
        challenge_rate = passed / max(1, passed + failed) * 100.0
        reputation_score = 50.0 + min(50.0, challenge_rate / 2.0 +
                                     min(25.0, stats.get("shards_stored", 0) * 2.0))
        level = 1
        try:
            sessions = list(self.accounts.sessions.values())
            if sessions:
                level = int(level_progress(float(sessions[0]["state"].get("exp", 0)),
                                           int(st["level_base_exp"]),
                                           float(st["level_growth"]))["level"])
        except Exception:
            pass
        level_score = min(100.0, level * 5.0)
        weights = {
            "uptime": float(st.get("node_score_uptime_weight", 0.30)),
            "storage": float(st.get("node_score_storage_weight", 0.25)),
            "service": float(st.get("node_score_service_weight", 0.20)),
            "reputation": float(st.get("node_score_reputation_weight", 0.15)),
            "level": float(st.get("node_score_level_weight", 0.10)),
        }
        total_w = sum(weights.values()) or 1.0
        score = (online_score * weights["uptime"] +
                 storage_score * weights["storage"] +
                 service_score * weights["service"] +
                 reputation_score * weights["reputation"] +
                 level_score * weights["level"]) / total_w
        return {
            "score": round(score, 1),
            "online_score": round(online_score, 1),
            "storage_score": round(storage_score, 1),
            "service_score": round(service_score, 1),
            "reputation_score": round(reputation_score, 1),
            "level_score": round(level_score, 1),
            "challenge_rate": round(challenge_rate, 1),
            "reputation": round(reputation_score, 1),
            "uptime_seconds": uptime,
        }

    def node_view(self, sess: Optional[dict] = None) -> dict:
        st = self.settings()
        stats = self.node.storage_stats()
        score = self.node_score(stats)
        user_id = (sess or {}).get("user_id", "")
        global_id = f"{user_id}@{self.network_id}" if user_id and self.network_id else user_id
        with self._node_stats_lock:
            pending_exp = float(self._node_stats.get("pending_exp", 0))
            pending_coins = float(self._node_stats.get("pending_coins", 0))
        return {
            "node_id": self.node.node_id,
            "node_running": bool(getattr(self.node, "running", False)),
            "network_id": self.network_id,
            "global_id": global_id,
            "edition": ED.EDITION,
            "version": APP_VERSION,
            "uptime_seconds": score["uptime_seconds"],
            "peers": len(self.node.peer_addrs()),
            "storage_enabled": stats["storage_enabled"],
            "storage_limit_bytes": stats["storage_limit_bytes"],
            "stored_bytes": stats["stored_bytes"],
            "shards_stored": stats["shards_stored"],
            "served_bytes": stats["served_bytes"],
            "shard_puts": stats["shard_puts"],
            "shard_gets": stats["shard_gets"],
            "challenges_passed": stats["challenges_passed"],
            "challenges_failed": stats["challenges_failed"],
            "score": score,
            "pending_exp": round(pending_exp, 1),
            "pending_coins": round(pending_coins, 2),
            "coin_name": st["coin_name"],
            "rewards": {
                "exp_per_hour": st["node_exp_per_hour"],
                "coins_per_gb_hour": st["node_coins_per_gb_hour"],
                "coins_per_served_gb": st["node_coins_per_served_gb"],
            },
            "mainnet": self.mainnet_status(),
            "relay": self.node.relay_status(),
            "network_prefs": {
                k: {"local": self._node_prefs.get(k), "effective": st.get(k)}
                for k in self.NODE_PREF_NETWORK_KEYS
            },
            "ui_lan_access": bool(self._node_prefs.get("ui_lan_access", False)),
            "shard_host": {
                "mode": self._node_prefs.get("shard_host_mode", "auto"),
                "choices": list(self._node_prefs.get("shard_host_choices", []) or []),
                "peers": self.node.peers_info(),
            },
            "catalog": self.network_catalog(),
            "subchains": self.subchain_catalog(),
        }

    def update_node_settings(self, sess: dict, patch: dict) -> dict:
        allowed = ({"node_storage_enabled", "node_max_storage_mb",
                    "shard_host_mode", "shard_host_choices", "ui_lan_access"}
                   | set(self.NODE_PREF_NETWORK_KEYS))
        # The announcement address is now detected automatically: any manual submission or historical override is cleared.
        self._node_prefs.pop("relay_advertise_host", None)
        for key in allowed:
            if key not in patch:
                continue
            value = patch[key]
            if key == "node_storage_enabled":
                value = bool(value)
            elif key == "ui_lan_access":
                if isinstance(value, str):
                    value = value.lower() in ("1", "true", "on", "yes")
                value = bool(value)
            elif key == "node_max_storage_mb":
                try:
                    value = max(64, min(1024 * 1024, int(float(value))))
                except (TypeError, ValueError):
                    raise IdentityError("Storage limit must be a number")
            elif key == "shard_host_mode":
                value = str(value or "auto").strip()
                if value not in ("auto", "manual"):
                    raise IdentityError("Shard host mode must be auto or manual")
            elif key == "shard_host_choices":
                if not isinstance(value, list):
                    raise IdentityError("Shard host choices must be a list")
                cleaned: list = []
                for item in value[:12]:
                    if isinstance(item, str) and item.strip():
                        cleaned.append(item.strip()[:48])
                value = list(dict.fromkeys(cleaned))
            elif key in ("relay_server_enabled", "public_relay_enabled"):
                if isinstance(value, str):
                    value = value.lower() in ("1", "true", "on", "yes")
                value = bool(value)
            elif key == "relay_advertise_host":
                # The announcement address is detected automatically and manual entry is no longer accepted; clean up legacy overrides.
                self._node_prefs.pop(key, None)
                continue
            self._node_prefs[key] = value
        self._save_node_prefs()
        # Update the node storage capacity (read by Node through get_settings)
        self.log("Node settings updated", self._node_prefs)
        return self.node_view(sess)

    def set_node_network(self, sess: dict, enabled: bool) -> dict:
        """Toggle only this device\'s P2P / public rendezvous node; chain data, certificates and chat history are kept."""
        enabled = bool(enabled)
        try:
            if enabled:
                if not getattr(self.node, "running", False):
                    self.node.start()
                self._node_prefs["network_enabled"] = True
            else:
                if getattr(self.node, "running", False):
                    self.node.stop()
                self._node_prefs["network_enabled"] = False
            self._save_node_prefs()
            self.log("Node network", "enabled" if enabled else "disabled")
        except Exception as e:
            self.log("Node network toggle failed", str(e))
            return {"ok": False, "error": str(e), "node_running":
                    bool(getattr(self.node, "running", False))}
        return self.node_view(sess)

    def claim_node_rewards(self, sess: dict) -> dict:
        with self._node_stats_lock:
            exp = float(self._node_stats.get("pending_exp", 0))
            coins = float(self._node_stats.get("pending_coins", 0))
            self._node_stats["pending_exp"] = 0.0
            self._node_stats["pending_coins"] = 0.0
        if exp or coins:
            state = sess["state"]
            state["exp"] = float(state.get("exp", 0)) + exp
            if self.settings()["allow_coins"]:
                state["coins"] = max(0.0, float(state.get("coins", 0)) + coins)
                if self.settings().get("coin_reward_onchain", True) and coins > 0:
                    state["_unsettled_coins"] = float(
                        state.get("_unsettled_coins", 0) or 0) + coins
            self.accounts.write_state(sess["user_id"], sess["slot"], state,
                                      sess["identity"]["data_key"])
            self._save_node_stats()
        return {"ok": True, "exp": round(exp, 1), "coins": round(coins, 2),
                "state": self.state_view(sess)}

    def _node_reward_eligible(self) -> bool:
        """With a relay on but no usable announced endpoint, online/storage rewards are not counted, so fake addresses cannot farm rewards."""
        try:
            st = self.settings()
            if not st.get("relay_server_enabled", True) or self.node.local_only:
                return True
            return bool(self.node.endpoint_reachable())
        except Exception:
            return True

    def _accrue_node_stats(self, seconds: int) -> dict:
        """Accumulate node online/storage/service contribution and convert it into unclaimed EXP and coins."""
        st = self.settings()
        stats = self.node.storage_stats()
        eligible = self._node_reward_eligible()
        with self._node_stats_lock:
            self._node_stats["uptime_seconds"] = int(
                self._node_stats.get("uptime_seconds", 0)) + max(0, seconds)
            self._node_stats["stored_bytes"] = int(stats["stored_bytes"])
            self._node_stats["shards_stored"] = int(stats["shards_stored"])
            self._node_stats["served_bytes"] = int(stats["served_bytes"])
            self._node_stats["challenges_passed"] = int(stats["challenges_passed"])
            self._node_stats["challenges_failed"] = int(stats["challenges_failed"])
            hours = max(0.0, seconds / 3600.0)
            if eligible and st.get("allow_exp") and self._node_stats.get("uptime_seconds", 0) > 0:
                self._node_stats["pending_exp"] = float(
                    self._node_stats.get("pending_exp", 0)) + \
                    float(st.get("node_exp_per_hour", 0)) * hours
            if eligible and st.get("allow_coins"):
                gb = stats["stored_bytes"] / (1024 ** 3)
                self._node_stats["pending_coins"] = float(
                    self._node_stats.get("pending_coins", 0)) + \
                    float(st.get("node_coins_per_gb_hour", 0)) * gb * hours
            # Service actually taken from this node by neighbours is real contribution and is counted even when the endpoint is unreachable.
            if st.get("allow_coins"):
                last_served = int(self._node_stats.get("_last_served_bytes", 0))
                delta = max(0, int(stats["served_bytes"]) - last_served)
                self._node_stats["_last_served_bytes"] = int(stats["served_bytes"])
                self._node_stats["pending_coins"] += \
                    float(st.get("node_coins_per_served_gb", 0)) * delta / (1024 ** 3)
            self._node_stats["last_ts"] = int(time.time())
        self._save_node_stats()
        return self.node_score(stats)

    def join_network(self, code: str) -> dict:
        code = self.normalize_network_code(code)
        if not code or len(code) < 8 or len(code) > 24:
            raise IdentityError("Invalid network code; choose an available network from the list")
        if ED.IS_USER_EDITION:
            # The public edition allows switching between discovered networks on the sign-in page. Switching must clear the old network's chain and
            # certificates, otherwise old administrators/users would be mistaken for users of the new network.
            if not self.network_id and not self.chain.has_admin():
                self._save_network(code)
                self.publish_presence()
                self.log(f"Joined network {code}; waiting for network sync")
                return {"ok": True, "network_id": code, "switched": False,
                        "admin_initialized": self.chain.has_admin(),
                        "mainnet_valid": self.mainnet_status().get("valid", False),
                        "mainnet_reason": self.mainnet_status().get("reason", "")}
            return self.switch_public_network(code)
        if self.chain.has_admin() and self.network_id:
            raise IdentityError("This device already has a network identity; clear local data before joining another network")
        if self.network_id and self.network_id != code:
            raise IdentityError("This device already joined another network; clear local data before joining again")
        self._save_network(code)
        self.log(f"Joined network {code}; waiting for network sync")
        return {"ok": True, "network_id": code,
                "admin_initialized": self.chain.has_admin(),
                "mainnet_valid": self.mainnet_status().get("valid", False),
                "mainnet_reason": self.mainnet_status().get("reason", "")}

    def switch_public_network(self, code: str) -> dict:
        """Switch the public edition to another network: clear the old network\'s chain/session data and re-join.

        The sign-in page allows switching between any discovered networks. Certificates and chain data from the old
        network must not carry over, otherwise old users or the old administrator would appear; the certificate
        generation is kept, so after registering again the old .ccert still cannot sign in to the new network.
        """
        if not ED.IS_USER_EDITION:
            raise IdentityError("Only the public edition can switch networks")
        code = self.normalize_network_code(code)
        if not code or len(code) < 8 or len(code) > 24:
            raise IdentityError("Invalid network code; choose an available network from the list")
        if code == self.network_id and self.chain.has_admin():
            return {"ok": True, "network_id": code, "switched": False,
                    "admin_initialized": True}
        try:
            self.node.stop()
        except Exception:
            pass
        self.accounts.sessions.clear()
        self.presence.clear()
        self.presence_nodes.clear()
        self._shard_state.clear()
        data = self.data_dir
        chain_dir = os.path.join(data, "chain")
        self._rm_path(chain_dir)
        os.makedirs(chain_dir, exist_ok=True)
        self._rm_path(os.path.join(data, "state"))
        self._rm_path(os.path.join(data, "entry", "certs"))
        self._rm_path(os.path.join(data, "entry", "entries.enc"))
        self._rm_path(os.path.join(data, "mailbox.json"))
        self._network = {}
        self._save_network(code)
        self.chain = Blockchain(chain_dir,
                                int(self._raw_settings["pow_difficulty"]),
                                int(self._raw_settings["block_max_txs"]),
                                key=self._key)
        self.chain.on_mined = self._on_mined
        self.entries = EntryManager(data, self.p2p_port, key=self._key)
        self.node = Node(data, self.p2p_port, self.discovery_port,
                         self.settings, self.chain,
                         on_message=self._on_envelope, on_chain=self._on_chain,
                         on_presence=self._on_presence, on_control=self._on_control, log=self.log,
                         key=self._key)
        self.node.network_id_fn = lambda: self.network_id
        self.node.network_info_fn = lambda: self._network_info()
        self.node.catalog_fn = self.network_catalog
        self.node.on_catalog = self._on_catalog
        self.node.on_file_reject = self._on_file_reject
        self.node.on_file_receipt = self._on_file_receipt
        self.node.core = self
        self.node.entry_manager = self.entries
        self.accounts = AccountManager(data, self.chain, self.settings, self.node,
                                       key=self._key)
        self.accounts.idle_guard = self.idle_exempt_active
        self.accounts.recover_fn = self.recover_shards
        self.accounts.asset_merge_fn = self.merge_assets_into_state
        self._last_tick = time.time()
        try:
            self.node.start()
            node_error = None
        except Exception as e:
            node_error = str(e)
            self.log("Node start failed after network switch", e)
        self.log(f"Switched public network to {code}")
        return {"ok": True, "network_id": code, "switched": True,
                "admin_initialized": self.chain.has_admin(),
                "node_error": node_error,
                "mainnet_valid": self.mainnet_status().get("valid", False),
                "mainnet_reason": self.mainnet_status().get("reason", "")}

    # ---------------- Administrator initialization / data clearing ----------------
    RESET_ITEMS = {
        "chain": "Chain data (users, administrator, friends, groups, parameters and settings)",
        "certs": "Local certificates (administrator / user .ccert)",
        "state": "Local chat history and offline messages",
        "entries": "Entry and neighbor cache",
        "node_identity": "Node identity (a new node ID is generated)",
        "logs": "Runtime logs",
    }
    RESET_ALL = ("chain", "certs", "state", "entries", "node_identity", "logs")

    def _rm_path(self, path: str) -> None:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass

    def reset_data(self, sess: dict, items: List[str], trusted: bool = False) -> dict:
        """Administrator only: clear local data per the selected items; the node object is rebuilt and administrator sessions expire."""
        if not trusted and not self.is_admin(sess.get("user_id", "")):
            raise IdentityError("Only the administrator can reset local data")
        selected = set()
        for item in items or []:
            if item == "all":
                selected.update(self.RESET_ALL)
            elif item in self.RESET_ITEMS:
                selected.add(item)
        if not selected:
            raise IdentityError("Select at least one data category to clear")
        if "chain" in selected and "certs" not in selected:
            # After clearing the chain the old certificates point to non-existent users/administrators, so clearing them too is safer
            selected.add("certs")
        if "all" in (items or []):
            selected = set(self.RESET_ALL)

        with self._settings_lock:
            # Stop the network first so old neighbours cannot re-sync the old chain while files are being deleted
            try:
                self.node.stop()
            except Exception:
                pass
            self.accounts.sessions.clear()
            self.accounts.pending_states = {}
            try:
                os.remove(self.accounts.pending_backup_file)
            except OSError:
                pass
            self.presence.clear()
            self.presence_nodes.clear()
            self._shard_state.clear()

            data = self.data_dir
            if "chain" in selected:
                self._rm_path(os.path.join(data, "chain"))
            if "certs" in selected:
                # Rotate the local certificate generation: even if a user kept a copy of the old .ccert, re-importing cannot restore the old chain
                try:
                    self.accounts.rotate_cert_epoch()
                except Exception as e:
                    self.log("Certificate generation rotation failed", e)
                self._rm_path(os.path.join(data, "entry", "certs"))
            if "state" in selected:
                self._rm_path(os.path.join(data, "state"))
            if "entries" in selected:
                self._rm_path(os.path.join(data, "entry", "entries.enc"))
            if "node_identity" in selected:
                self._rm_path(os.path.join(data, "entry", "node.identity"))
            if "logs" in selected:
                self.logs.clear()

            # Rebuild the chain and node; if only chat state was cleared, the chain object is kept
            if "chain" in selected:
                self._rm_path(self.network_file)
                # Keep pending_admin_file: after clearing or re-initializing, the same administrator ID is reused,
                # and the certificate generation still rotates, so old certificates do not come back.
                self._rm_path(os.path.join(data, "mainnet.json"))
                self._network = {}
                self.mainnet = MN.load_mainnet(data, self._key)
                if not os.path.exists(self.pending_admin_file):
                    self._pending_admin_id = self._load_or_make_admin_id()
                chain_dir = os.path.join(data, "chain")
                self._rm_path(chain_dir)
                os.makedirs(chain_dir, exist_ok=True)
                # Local time gate: refuse old neighbours syncing back transactions/administrators from before the chain was cleared
                # Every transaction older than the clear moment counts as stale data, so an old neighbour cannot push the old administrator back
                AR.save_json(self._key, os.path.join(chain_dir, "reset_floor"),
                             b"reset_floor", {"ts": int(time.time())})
                self.chain = Blockchain(chain_dir,
                                        int(self._raw_settings["pow_difficulty"]),
                                        int(self._raw_settings["block_max_txs"]))
                self.chain.on_mined = self._on_mined
                # Generate a new network code right after clearing, before starting Node; otherwise, during the empty-code window,
                # an old neighbour could re-sync the cleared chain/users.
                if not ED.IS_USER_EDITION:
                    self.create_network()
            self.entries = EntryManager(data, self.p2p_port, key=self._key)
            self.node = Node(data, self.p2p_port, self.discovery_port,
                             self.settings, self.chain,
                             on_message=self._on_envelope, on_chain=self._on_chain,
                             on_presence=self._on_presence, on_control=self._on_control, log=self.log,
                         key=self._key)
            self.node.network_id_fn = lambda: self.network_id
            self.node.network_info_fn = lambda: self._network_info()
            self.node.catalog_fn = self.network_catalog
            self.node.on_catalog = self._on_catalog
            self.node.on_file_reject = self._on_file_reject
            self.node.on_file_receipt = self._on_file_receipt
            self.node.core = self
            self.node.entry_manager = self.entries
            self.accounts = AccountManager(data, self.chain, self.settings, self.node,
                                       key=self._key)
            self.accounts.idle_guard = self.idle_exempt_active
            self.accounts.recover_fn = self.recover_shards
            self.accounts.asset_merge_fn = self.merge_assets_into_state
            self._last_tick = time.time()
            node_error = None
            try:
                self.node.start()
            except Exception as e:
                node_error = str(e)
                self.log("Node start failed after reset", e)
            self.log(f"Admin data reset completed: {', '.join(sorted(selected))}")
            return {
                "ok": True,
                "items": sorted(selected),
                "chain_height": self.chain.height,
                "admin_initialized": self.chain.has_admin(),
                "node_id": self.node.node_id,
                "node_error": node_error,
                "logged_out": True,
            }

    # ---------------- Third passphrase / uninstall: wipe this device ----------------
    def erase_local_data(self) -> dict:
        """Delete all local data (chain, network code, mainnet description, node identity and master key),
        then rebuild an empty chain and an empty network.

        Third-passphrase self-destruct and \"uninstall cleanup\" share this entry point. The rebuild uses a new master key, so even a
        copy of the old ciphertext no longer has a usable key.
        """
        with self._settings_lock:
            try:
                self.node.stop()
            except Exception:
                pass
            self.accounts.sessions.clear()
            self.presence.clear()
            self.presence_nodes.clear()
            self._shard_state.clear()
            self._file_relay_pend.clear()
            self.logs.clear()
            removed = []
            try:
                removed = AR.wipe(self.data_dir, "all")
            except Exception as e:
                self.log("local data erase failed", e)
            # New master key: old ciphertext is no longer decryptable
            self._key = AR.load_or_create_key(self.data_dir)
            data = self.data_dir
            self._network = {}
            if ED.IS_USER_EDITION:
                # Public edition: after self-destruct, forbid automatic re-join from the bundled mainnet description on the next start
                # (the user can explicitly "re-join mainnet" on the sign-in page, which clears this marker)
                self.set_no_rejoin(True, "self_destruct")
            self._pending_admin_id = self._load_or_make_admin_id()
            self.mainnet = MN.load_mainnet(data, self._key)
            chain_dir = os.path.join(data, "chain")
            os.makedirs(chain_dir, exist_ok=True)
            # Watermark: while this device has no network code old neighbours may still sync, so transactions older than
            # the self-destruct moment are always rejected and the old chain cannot be quietly pushed back.
            AR.save_json(self._key, os.path.join(chain_dir, "reset_floor"),
                         b"reset_floor", {"ts": int(time.time())})
            self.chain = Blockchain(chain_dir,
                                    int(self._raw_settings["pow_difficulty"]),
                                    int(self._raw_settings["block_max_txs"]),
                                    key=self._key)
            self.chain.on_mined = self._on_mined
            self.entries = EntryManager(data, self.p2p_port, key=self._key)
            self.node = Node(data, self.p2p_port, self.discovery_port,
                             self.settings, self.chain,
                             on_message=self._on_envelope, on_chain=self._on_chain,
                             on_presence=self._on_presence, on_control=self._on_control, log=self.log,
                             key=self._key)
            self.node.network_id_fn = lambda: self.network_id
            self.node.network_info_fn = lambda: self._network_info()
            self.node.catalog_fn = self.network_catalog
            self.node.on_catalog = self._on_catalog
            self.node.on_file_reject = self._on_file_reject
            self.node.on_file_receipt = self._on_file_receipt
            self.node.core = self
            self.node.entry_manager = self.entries
            self.accounts = AccountManager(data, self.chain, self.settings, self.node,
                                           key=self._key)
            self.accounts.idle_guard = self.idle_exempt_active
            self.accounts.recover_fn = self.recover_shards
            self.accounts.asset_merge_fn = self.merge_assets_into_state
            # Admin edition: generate a new network code right after the wipe, so old neighbours cannot sync the old chain back while the code is empty
            if not ED.IS_USER_EDITION:
                try:
                    self.create_network()
                except Exception as e:
                    self.log("network recreate failed", e)
            node_error = None
            try:
                self.node.start()
            except Exception as e:
                node_error = str(e)
                self.log("Node start failed after erase", e)
            self._last_tick = time.time()
            self.log("local data erased:", len(removed), "paths")
            return {"ok": True, "removed": len(removed),
                    "node_id": self.node.node_id, "node_error": node_error}

    # ---------------- Settings ----------------
    def settings(self) -> dict:
        with self._settings_lock:
            base = dict(S.DEFAULT_SETTINGS)
            base["p2p_port"] = self.p2p_port
            base["discovery_port"] = self.discovery_port
            base["ui_port"] = self.ui_port
            for key in self.NODE_PREF_STORAGE_KEYS + self.NODE_PREF_NETWORK_KEYS:
                if key in self._node_prefs:
                    base[key] = self._node_prefs[key]
            # Admin edition: decided from the local chain only; after a wipe the initialization entry must reappear even if the network code was kept.
            # Public edition: with no local administrator, an existing one can be inferred from "joined a network and a neighbour reports an administrator".
            if ED.IS_ADMIN_EDITION:
                base["admin_initialized"] = bool(self.chain.has_admin())
            else:
                base["admin_initialized"] = bool(
                    self.chain.has_admin() or
                    (self.network_id and self.node.network_has_admin()))
            if self.mainnet:
                base["mainnet_name"] = self.mainnet.get("name", "")
                base["mainnet_admin_fingerprint"] = MN.pub_fingerprint(
                    self.mainnet.get("admin_pub", ""))
            # Old chains with an administrator: reuse the real on-chain administrator ID to avoid a mismatch with the newly derived one
            admins = [u.get("user_id") for u in self.chain.registry.values()
                      if u.get("role") == "admin" and u.get("user_id")]
            base["admin_id"] = (admins[0] if admins
                                else self._pending_admin_id) or base["admin_id"]
            merged = S.merge(base, self.chain.state.get("overrides", {}))
            # Merge the built-in mainnet seeds with the seeds configured on-chain by the administrator, de-duplicated (on-chain first).
            # While "forbid automatic re-join" is active after a self-destruct, do not attach mainnet seeds, so the node does not dial the old network.
            if self.mainnet and not self.no_rejoin_enabled():
                seeds = MN.normalize_seeds(self.mainnet.get("seeds") or [])
                merged["bootstrap_peers"] = list(dict.fromkeys(
                    list(merged.get("bootstrap_peers") or []) + seeds))[:32]
            # The local node switch is a user preference: a stale on-chain override must not push it back to off.
            for key in self.NODE_PREF_STORAGE_KEYS + self.NODE_PREF_NETWORK_KEYS:
                if key in self._node_prefs:
                    merged[key] = self._node_prefs[key]
            return merged

    def resolve_ui_host(self, cli_host: str | None) -> str:
        """Interface HTTP bind address: an explicit CLI value wins; otherwise the local preference ui_lan_access is used,
        defaulting to loopback only. P2P/discovery/relay ports are unaffected."""
        if cli_host:
            return cli_host
        try:
            lan = bool(self.settings().get("ui_lan_access", False))
        except Exception:
            lan = False
        return "0.0.0.0" if lan else "127.0.0.1"

    def ip_blocked(self, addr: str) -> bool:
        """Whether the current source IP matches an administrator-configured block range (loopback is always allowed)."""
        try:
            ranges = self.settings().get("blocked_ip_ranges") or []
        except Exception:
            ranges = []
        return _ip_is_blocked(addr, ranges)

    def ip_block_message(self) -> str:
        """Message returned when a block range matches: the administrator setting wins, empty falls back to the built-in text."""
        try:
            st = self.settings()
        except Exception:
            st = {}
        custom = str(st.get("ip_block_message") or "").strip()
        if custom:
            return custom[:200]
        return ("Your IP has been blocked by the administrator. "
                "You cannot sign in or create an identity.")

    @property
    def updates_dir(self) -> str:
        return os.path.join(self.data_dir, "updates")

    @staticmethod
    def _upd_alias_key(name: str) -> str:
        """Installer name normalisation: strip edition words and separators, keeping only letters and digits.

        Direct links typed into the console easily swallow spaces/Chinese (ChainChatAndroid-1.12.47.apk),
        which differs from the real ChainChat-Public-Android-1.12.47.apk only by the edition word; normalising
        makes both identical, which is how the same package is recognised.
        """
        s = str(name or "").lower()
        for tok in ("Public edition", "Admin edition", "Public", "Admin", "public", "admin"):
            s = s.replace(tok, "")
        return re.sub(r"[^0-9a-z]+", "", s)

    def upd_direct_alias(self, name: str) -> str:
        """Find the key name in the direct-link map by the \"same package\" relation; returns an empty string for an exact match.

        Only two aliases are accepted: the map name omits the edition, or the ?fn= filename in the link is the same
        package as the request. An admin-edition mapping never stands in for a public-edition request, so admin
        packages are not handed to ordinary users.
        """
        import urllib.parse as _up
        try:
            links = self.settings().get("update_direct_links") or {}
        except Exception:
            return ""
        if not isinstance(links, dict) or not links or name in links:
            return ""
        want = self._upd_alias_key(name)
        if not want:
            return ""
        want_ed = self._upd_edition(name)
        for k, url in links.items():
            k = str(k or "")
            if not k:
                continue
            # The ?fn= filename in a direct link is authoritative: use fn when present, otherwise fall back to the map key name.
            # Otherwise, with the edition stripped from the key name, nothing can be decided and an admin package could be borrowed by the public edition.
            cand = k
            try:
                q = _up.parse_qs(_up.urlsplit(str(url or "")).query)
                fn = str((q.get("fn") or [""])[0])
                if fn:
                    cand = _up.unquote(fn)
            except Exception:
                pass
            if self._upd_alias_key(cand) != want:
                continue
            ed = self._upd_edition(cand)
            if ed and want_ed and ed != want_ed:
                continue
            return k
        return ""

    @staticmethod
    def _upd_platform(name: str) -> str:
        n = name.lower()
        if n.endswith(".apk") or "android" in n:
            return "android"
        if n.endswith(".dmg") or n.endswith(".pkg") or "macos" in n or "mac-" in n:
            return "macos"
        if n.endswith(".exe") or "windows" in n or "win-" in n:
            return "windows"
        return "other"

    @staticmethod
    def _upd_edition(name: str) -> str:
        if "admin" in name.lower() or "Admin" in name:
            return "admin"
        if "public" in name.lower() or "Public" in name:
            return "public"
        return ""

    def upd_manifest(self) -> list:
        """Installer manifest published in this device\'s data/updates/ directory (broadcast with the handshake).

        SHA256 is cached by (filename, size, mtime) so large files are not re-hashed on every handshake.
        """
        out = []
        try:
            os.makedirs(self.updates_dir, exist_ok=True)
            cache = getattr(self, "_upd_sha_cache", None)
            if cache is None:
                cache = self._upd_sha_cache = {}
            for fn in sorted(os.listdir(self.updates_dir)):
                p = os.path.join(self.updates_dir, fn)
                if not os.path.isfile(p) or fn.startswith("."):
                    continue
                size = os.path.getsize(p)
                mtime = os.path.getmtime(p)
                key = (fn, size, mtime)
                sha = cache.get(fn)
                if not sha or sha[0] != key:
                    h = hashlib.sha256()
                    with open(p, "rb") as f:
                        for blk in iter(lambda: f.read(1024 * 1024), b""):
                            h.update(blk)
                    sha = (key, h.hexdigest())
                    cache[fn] = sha
                m = re.search(r"(\d+\.\d+\.\d+)", fn)
                out.append({
                    "name": fn,
                    "size": size,
                    "sha256": sha[1],
                    "version": m.group(1) if m else "",
                    "platform": self._upd_platform(fn),
                    "edition": self._upd_edition(fn),
                })
        except Exception:
            pass
        return out

    def upd_direct_files(self) -> list:
        """Installer entries whose bytes are not hosted here but whose public direct link the administrator configured.

        These packages exist in no node\'s updates/ directory, only in the administrator\'s
        update_direct_links map; they used to be synthesised into 0KB placeholders in update_files(),
        never announced through upd_sync nor exchanged in the handshake manifest, so relay-only
        clients (phones) could never obtain them: they saw \"latest network version\" but could not download.
        Here they become directly announceable entries (with direct_url) and travel with the node
        manifest, so other nodes can see and fetch them without waiting for the on-chain setting.
        """
        out = []
        try:
            links = self.settings().get("update_direct_links") or {}
            if not isinstance(links, dict):
                return out
            for n, url in list(links.items())[:20]:
                n = str(n or "").strip()
                url = str(url or "").strip()
                if not n or not url:
                    continue
                if not url.startswith(("http://", "https://")):
                    continue
                dm = re.search(r"(\d+(?:\.\d+){1,3})", n)
                out.append({
                    "name": n,
                    "size": 0,
                    "sha256": "",
                    "version": dm.group(1) if dm else "",
                    "platform": self._upd_platform(n),
                    "edition": self._upd_edition(n),
                    "local": False,
                    "direct_link": True,
                    "direct_url": url.split("#")[0],
                })
        except Exception:
            pass
        return out

    def upd_peer_direct_url(self, name: str) -> str:
        """Direct links carried in a neighbour announcement: the fallback source while this device\'s setting has not reached the on-chain map."""
        name = str(name or "").strip()
        if not name:
            return ""
        want = self._upd_alias_key(name)
        try:
            peers = self.node.peer_update_files()
        except Exception:
            return ""
        best = ""
        for f in peers:
            if not isinstance(f, dict):
                continue
            url = str(f.get("direct_url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            fn = str(f.get("name") or "")
            # Exact same name wins; otherwise match by the normalised "same package" name, for compatibility with historical
            # map names that had the edition word stripped.
            if fn == name:
                return url
            if want and self._upd_alias_key(fn) == want and not best:
                best = url
        return best

    def upd_proxy_lock(self, name: str) -> threading.Lock:
        """Take the download mutex for one installer (same-name requests serialised, different packages unaffected)."""
        key = str(name or "")
        with self._upd_proxy_locks_guard:
            lock = self._upd_proxy_locks.get(key)
            if lock is None:
                lock = self._upd_proxy_locks[key] = threading.Lock()
            return lock

    def update_announce(self, name: str) -> dict:
        """The authoritative entry for one installer: download length and hash are both computed from it.

        The point is to recognise historical bad caches: once a chunked temporary file was wrongly promoted to
        the real package, its size is necessarily a multiple of 32KB (the chunk length), while a genuine build
        artefact almost never aligns. Such local files - same name, 32KB-aligned size, inconsistent with the
        neighbour announcement - always fall back to the neighbour copy, otherwise clients download a file whose
        length never matches and whose hash always fails.
        """
        name = str(name or "").strip()
        if not name:
            return {}
        local = {}
        try:
            for f in self.upd_manifest():
                if str(f.get("name") or "") == name:
                    local = dict(f)
                    break
        except Exception:
            local = {}
        peers = []
        try:
            peers = [dict(f) for f in self.node.peer_update_files()
                     if str(f.get("name") or "") == name
                     and int(f.get("size") or 0) > 0]
        except Exception:
            peers = []
        if local and peers:
            lsize = int(local.get("size") or 0)
            aligned = lsize > 0 and lsize % (32 * 1024) == 0
            diff = [p for p in peers if int(p.get("size") or 0) != lsize]
            if aligned and diff:
                best = max(diff, key=lambda p: version_key(p.get("version", "")))
                best["source"] = "peer-repair"
                self.log(f"update announce prefers peer {name}: "
                         f"local={lsize} peer={best.get('size')}")
                return best
            local["source"] = "local"
            return local
        if local:
            local["source"] = "local"
            return local
        if peers:
            best = max(peers, key=lambda p: version_key(p.get("version", "")))
            best["source"] = "peer"
            return best
        return {}

    def upd_chunk(self, name: str, off: int, ln: int) -> tuple:
        """Read one chunk of a local update package, returning (bytes or None, total file size)."""
        name = str(name or "").strip()
        if (not name or "/" in name or "\\" in name or name.startswith(".")
                or ln <= 0 or ln > 512 * 1024 or off < 0):
            raise IdentityError("Bad update file request")
        p = os.path.join(self.updates_dir, name)
        if not os.path.isfile(p):
            raise IdentityError("Update file not found")
        size = os.path.getsize(p)
        if off >= size:
            return None, size
        with open(p, "rb") as f:
            f.seek(off)
            data = f.read(ln)
        return data, size

    @staticmethod
    def _upd_name(name: str) -> str:
        """Validate and normalise an installer filename (Chinese and spaces allowed; installer suffixes only)."""
        name = os.path.basename(str(name or "").strip())
        if (not name or len(name) > 120 or "/" in name or "\\" in name
                or name.startswith(".") or not re.match(
                    r"^[\w.\-\u4e00-\u9fa5 ]+\.(apk|exe|dmg|zip|pkg|msi)$",
                    name, re.I)):
            raise IdentityError("Bad file name")
        return name

    def upd_temp_path(self, name: str) -> tuple:
        """Streaming upload: returns (final filename, temporary file path).

        Large installers (tens to hundreds of MB) cannot be read into memory, so the server writes chunks to a
        temporary file and atomically replaces it when complete.
        """
        name = self._upd_name(name)
        os.makedirs(self.updates_dir, exist_ok=True)
        tmp = os.path.join(self.updates_dir,
                           f".upload-{os.getpid()}-{secrets.token_hex(8)}.part")
        return name, tmp

    def upd_commit(self, name: str, tmp: str, size: int) -> list:
        """Streaming upload finished: after the size check, atomically replace the temporary file with the real installer."""
        name = self._upd_name(name)
        try:
            if size <= 0 or not os.path.isfile(tmp):
                raise IdentityError("Empty file")
            if size > 600 * 1024 * 1024:
                raise IdentityError("File too large (max 600MB)")
            os.replace(tmp, os.path.join(self.updates_dir, name))
        except Exception:
            try:
                if os.path.isfile(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            raise
        return self.upd_manifest()

    def upd_publish(self, name: str, data: bytes) -> list:
        """Administrator uploads an update installer to the local data/updates/ for every node to download."""
        if not isinstance(data, (bytes, bytearray)) or not data:
            raise IdentityError("Empty file")
        if len(data) > 600 * 1024 * 1024:
            raise IdentityError("File too large (max 600MB)")
        name, tmp = self.upd_temp_path(name)
        with open(tmp, "wb") as f:
            f.write(data)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        return self.upd_commit(name, tmp, len(data))

    def upd_delete(self, name: str) -> dict:
        name = os.path.basename(str(name or "").strip())
        p = os.path.join(self.updates_dir, name)
        if os.path.isfile(p) and os.path.dirname(p) == self.updates_dir:
            os.remove(p)
        return self.upd_manifest()

    def update_status(self) -> dict:
        """Current version, the version published on-chain, and online node versions: take the highest of the three."""
        st = self.settings()
        peers = {}
        try:
            peers = self.node.peer_version_summary()
        except Exception:
            peers = {}
        return U.update_status(
            current=APP_VERSION,
            enabled=bool(st.get("allow_update_check", True)),
            official_version=normalize_version(st.get("update_latest_version", "")),
            download_url=st.get("update_download_url", ""),
            notes=st.get("update_notes", ""),
            peer_version=peers.get("version", ""),
            peer_count=peers.get("count", 0),
            peer_editions=peers.get("editions", []),
        )

    def update_files(self, raw: bool = False) -> dict:
        """Installer list downloadable from this device and online neighbours (with download addresses).

        raw=True is for the console: every locally published package is kept so old ones can be seen and
        deleted by hand; raw=False is for the client update list: local and neighbour entries keep only the
        highest version per \"platform + edition\", so historical builds no longer pile up in the list.
        """
        latest = normalize_version(self.settings().get("update_latest_version", ""))
        local = self.upd_manifest()
        peers = []
        try:
            peers = self.node.peer_update_files()
        except Exception:
            peers = []
        merged = {}
        for f in local + peers:
            n = str(f.get("name") or "")
            if not n or n in merged:
                continue
            f = dict(f)
            f["local"] = n in {x["name"] for x in local}
            merged[n] = f
        # Historical bad-cache repair: if a local package with the same name has a size that is a multiple of 32KB and disagrees with
        # the neighbour entry of the same name, it is a chunked temporary file wrongly promoted (wrong content, a hash
        # that never matches). Use the neighbour entry so clients stop downloading the broken file.
        for n, f in list(merged.items()):
            if not f.get("local"):
                continue
            lsize = int(f.get("size") or 0)
            if lsize <= 0 or lsize % (32 * 1024) != 0:
                continue
            alts = [dict(p) for p in peers
                    if str(p.get("name") or "") == n
                    and int(p.get("size") or 0) > 0
                    and int(p.get("size") or 0) != lsize]
            if not alts:
                continue
            alt = max(alts, key=lambda p: version_key(p.get("version", "")))
            alt["local"] = False
            merged[n] = alt
        # Packages configured only in the direct-link map may be missing from both local disk and online neighbour manifests
        # (they live solely behind an external link). Add these filenames as downloadable entries; the backend prefers the
        # mapped direct link on download. size/sha are unknown, so the existing "hash unknown, check length only" rule applies.
        try:
            direct_links = self.settings().get("update_direct_links") or {}
            if isinstance(direct_links, dict):
                for n in direct_links:
                    n = str(n or "")
                    if not n:
                        continue
                    existing = merged.get(n)
                    if existing is None and not self._upd_edition(n):
                        # When a map name had spaces/Chinese stripped (ChainChatAndroid-1.12.47.apk),
                        # it differs from the real package only by the edition word: fold them into one package so the list does not gain
                        # a duplicate 0KB entry and the direct link still recognises the package.
                        dm = re.search(r"(\d+(?:\.\d+){1,3})", n)
                        vk = version_key(dm.group(1)) if dm else None
                        cands = [f for f in merged.values()
                                 if int(f.get("size") or 0) > 0
                                 and str(f.get("platform") or "")
                                     == self._upd_platform(n)
                                 and os.path.splitext(str(f.get("name") or ""))[1].lower()
                                     == os.path.splitext(n)[1].lower()
                                 and vk
                                 and version_key(f.get("version", "")) == vk
                                 and self._upd_alias_key(f.get("name") or "")
                                     == self._upd_alias_key(n)]
                        if len(cands) == 1:
                            existing = cands[0]
                            existing["direct_link"] = True
                            existing["direct_alias"] = n
                            continue
                    if existing is None:
                        dm = re.search(r"(\d+\.\d+\.\d+)", n)
                        merged[n] = {
                            "name": n,
                            "size": 0,
                            "sha256": "",
                            "version": dm.group(1) if dm else "",
                            "platform": self._upd_platform(n),
                            "edition": self._upd_edition(n),
                            "local": False,
                            "direct_link": True,
                        }
                    elif not existing.get("local") and int(existing.get("size") or 0) <= 0:
                        # A same-name entry that is only a broken 0KB manifest from a neighbour (no chunks, no hash) -
                        # the direct-link map is its real source: promote it to a direct-link entry so it is not treated as a
                        # node shard package and does not report "publishing node offline" on download.
                        existing["direct_link"] = True
                        existing["sha256"] = existing.get("sha256") or ""
        except Exception:
            pass
        # Broken entries with no source: a neighbour manifest entry that is not local, has no direct link and has length 0 can
        # neither relay chunks nor use a direct link, so downloads always fail. Drop them from the client view; the console
        # raw view keeps them with downloadable=false, so the administrator sees a 0KB entry with no source
        # that is temporarily unobtainable, rather than a real downloadable installer.
        for n, f in list(merged.items()):
            bad = (not f.get("local") and not f.get("direct_link")
                   and int(f.get("size") or 0) <= 0)
            if not bad:
                continue
            if raw:
                f["downloadable"] = False
                f["source"] = "none"
                f["note"] = "No local copy or direct link; this entry cannot be downloaded right now."
            else:
                merged.pop(n, None)
        files = []
        matched, stale = [], []
        for f in merged.values():
            ver = normalize_version(f.get("version", ""))
            # Locally published packages belong to the local manifest and do not join announcement-version alignment;
            # a neighbour package that disagrees with the latest announced version first joins the lagging group: match when possible,
            # and only fall back to the lagging package when nothing matches, so the list is never blank and downloads stay testable.
            # Higher than the announced version also counts as "aligned": when the on-chain announcement lags behind a neighbour
            # (the local chain has not caught up), the neighbour's higher-version package must stay in the list, otherwise clients
            # would only see the new version number under "latest network version" with nothing to download and upgrades would
            # stall completely. Only lower-than-announced packages are true historical ones and join the lagging group.
            match = (bool(f.get("local")) or not latest or not ver
                     or version_key(ver) >= version_key(latest))
            f["match_latest"] = match
            f["download"] = "/api/update/proxy?name=" + quote(f["name"])
            (matched if match else stale).append(f)
        files = matched if matched else stale
        # De-duplicate by "platform + edition", keeping the highest version. The raw (console) view keeps every locally
        # published package so old ones can be seen and deleted by hand; the client view also de-duplicates local entries,
        # so historical builds of the same platform no longer look undeletable in the update list.
        best: dict = {}
        ordered = []
        for f in files:
            if raw and f.get("local"):
                ordered.append(f)
                continue
            key = (str(f.get("platform") or ""), str(f.get("edition") or ""))
            vk = version_key(f.get("version", ""))
            cur = best.get(key)
            if cur is None or vk > cur[0]:
                best[key] = (vk, f)
        ordered.extend(v[1] for v in best.values())
        return {"files": ordered}

    def is_admin(self, user_id: str) -> bool:
        return self.chain.registry.get(user_id, {}).get("role") == "admin"

    def public_user_count(self) -> int:
        return len([u for uid, u in self.chain.registry.items()
                    if not u.get("revoked") and not self.is_admin(uid)])

    def update_settings(self, patch: dict, admin_secret: bytes, admin_id: str) -> dict:
        filtered = {k: v for k, v in patch.items() if k in S.ADMIN_EDITABLE}
        if "ui_texts" in filtered:
            filtered["ui_texts"] = S.clean_ui_texts(filtered["ui_texts"])
        if "ui_announcements" in filtered:
            filtered["ui_announcements"] = S.clean_announcements(filtered["ui_announcements"])
        if "ui_hidden" in filtered:
            filtered["ui_hidden"] = S.clean_hidden(filtered["ui_hidden"])
        for key in S.KEYWORD_KEYS:
            if key in filtered:
                filtered[key] = S.clean_keywords(filtered[key])
        if "blocked_ip_ranges" in filtered:
            filtered["blocked_ip_ranges"] = S.clean_ip_ranges(
                filtered["blocked_ip_ranges"])
        if "bootstrap_peers" in filtered:
            filtered["bootstrap_peers"] = S.clean_peers(
                filtered["bootstrap_peers"])
        if "ip_block_message" in filtered:
            filtered["ip_block_message"] = str(
                filtered["ip_block_message"] or "").strip()[:200]
        if "online_ttl_sec" in filtered:
            # Online grace must be a number within 30-3600 seconds, so invalid values never reach the on-chain settings
            try:
                ttl = int(float(filtered["online_ttl_sec"]))
            except (TypeError, ValueError):
                raise IdentityError("Online grace period must be a number of seconds (30-3600)")
            filtered["online_ttl_sec"] = max(30, min(3600, ttl))
        if "session_idle_sec" in filtered:
            # Session idle expiry must be a number within 300-86400 seconds, so invalid values never reach the on-chain settings
            try:
                idle = int(float(filtered["session_idle_sec"]))
            except (TypeError, ValueError):
                raise IdentityError("Session idle timeout must be a number of seconds (300-86400)")
            filtered["session_idle_sec"] = max(300, min(86400, idle))
        if "update_latest_version" in filtered:
            filtered["update_latest_version"] = normalize_version(
                filtered["update_latest_version"])
        if "update_download_url" in filtered:
            filtered["update_download_url"] = U.safe_download_url(
                filtered["update_download_url"])
        if "update_notes" in filtered:
            filtered["update_notes"] = str(filtered["update_notes"] or "")[:2000]
        if "update_direct_base" in filtered:
            filtered["update_direct_base"] = U.safe_direct_base(
                filtered["update_direct_base"])
        if "update_direct_links" in filtered:
            filtered["update_direct_links"] = U.safe_direct_links(
                filtered["update_direct_links"])
        if not filtered:
            raise IdentityError("No settings to update")
        tx = make_tx("settings", admin_id, {"patch": filtered}, admin_secret,
                     slot=int(0))
        if not self.chain.add_tx(tx):
            raise IdentityError("Settings transaction signature verification failed")
        self.chain.mine()
        self.node.broadcast_tx(tx)
        self.log("settings updated:", " ".join(sorted(filtered.keys())))
        return self.settings()

    # ---------------- Logging ----------------
    def log(self, *args) -> None:
        msg = " ".join(str(a) for a in args)
        with self._logs_lock:
            self.logs.append({"ts": int(time.time()),
                              "time": time.strftime("%H:%M:%S"),
                              "msg": msg[:300]})
            self.logs = self.logs[-300:]
        try:
            print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)
        except Exception:
            pass

    def get_logs(self, since: int = 0) -> List[dict]:
        with self._logs_lock:
            return [l for l in self.logs if l["ts"] >= since][-100:]

    # ---------------- Start / stop ----------------
    def start(self) -> None:
        self._running = True
        self.node.start()
        if self._node_prefs.get("network_enabled", True) is False:
            self.node.stop()
        for target in (self._tick_loop, self._entry_loop, self._shard_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)
        self._schedule_userdir_import()
        self.log(f"Node started {self.node.node_id} p2p={self.p2p_port} ui={self.ui_port}")

    def close_cleanup(self) -> None:
        """Cleanup before closing the app: active sessions are cleared like a sign-out, dropping local state and certificates.

        The desktop shell only terminates the backend on window close without signing out, so old messages and certificates
        survived. This must run before core.stop(), otherwise the node is already down and the cleanup never reaches it.
        """
        try:
            self.accounts.clear_all_on_close()
        except Exception as e:
            self.log("close cleanup failed", e)

    def stop(self) -> None:
        self._running = False
        self.node.stop()
        if not self.settings().get("test_mode", True):
            self.accounts.wipe_local_user_data()
        self.log("Node stopped")

    # ---------------- Periodic tasks ----------------
    def _touch_session_alive(self) -> None:
        """The backend heartbeat renews this device\'s session alive_ts (a process-alive signal).

        Kept separate from last_active: last_active is still refreshed by authenticated front-end requests and drives
        idle-TTL destruction; alive_ts only says the local node still serves these sessions, for online status and presence.
        """
        now = int(time.time())
        for sess in list(self.accounts.sessions.values()):
            try:
                sess["alive_ts"] = now
            except Exception:
                pass

    def _tick_loop(self) -> None:
        """EXP / coins / online status / chain sync"""
        while self._running:
            time.sleep(10)
            try:
                now = time.time()
                elapsed = int(now - self._last_tick)
                self._last_tick = now
                if self.settings()["allow_exp"]:
                    self.accounts.accrue(elapsed)
                    self.accounts.node_uptime_accrue(elapsed)
                self._accrue_node_stats(elapsed)
                self._maybe_auto_announce()
                # Online heartbeat: broadcast only the user signed in on this node, never forward other nodes' lists
                # First renew this device's session alive_ts: online status depends on whether the local process is still running,
                # not on whether front-end polling hits (the front end stalls when backgrounded, unfocused or throttled by WebView).
                self._touch_session_alive()
                self.publish_presence()
                # Coin receipt: auto-claimed while the primary passphrase slot is online, kept on-chain while offline
                if self.settings()["allow_coins"]:
                    for sess in list(self.accounts.sessions.values()):
                        try:
                            if int(sess.get("slot", 1)) == 1 and self._coin_pending(sess):
                                got = self._claim_coins_for_sess(sess)
                                if got.get("count"):
                                    self.log(f"Coins credited {sess['user_id']} +{got['claimed']}")
                        except Exception:
                            pass
                # Online / node reward earnings: settled on-chain per period and recoverable from the on-chain balance
                if self.settings()["allow_coins"]:
                    self.settle_coin_rewards()
                # Persisted to disk (test mode)
                if self.settings().get("test_mode", True):
                    for sess in list(self.accounts.sessions.values()):
                        if int(now - sess.get("last_saved", 0)) >= 10:
                            self.accounts.write_state(sess["user_id"], sess["slot"],
                                                      sess["state"],
                                                      sess["identity"]["data_key"])
                            sess["last_saved"] = int(now)
                # Asset ledger: after EXP/relationship changes, slice onto the chain on a throttle and keep a local lead shard
                self._maybe_backup_assets()
            except Exception as e:
                self.log("tick error", e)

    def _entry_loop(self) -> None:
        while self._running:
            time.sleep(30)
            try:
                n = self.accounts.refresh_all_entries()
                self.entries.save_entries(
                    [{"addr": a, "ts": int(time.time())} for a in self.node.peer_addrs()],
                    int(self.settings()["entry_ttl_sec"]))
                if n:
                    self.log(f"Entry refreshed, {n} certificates")
            except Exception as e:
                self.log("entry refresh error", e)

    def _shard_loop(self) -> None:
        while self._running:
            time.sleep(20)
            try:
                self._maintain_shards()
            except Exception as e:
                self.log("shard maintain error", e)

    def _host_alive(self, addr: str) -> bool:
        with self.node.sessions_lock:
            s = self.node.sessions.get(addr)
            return bool(s and s.alive and getattr(s, "remote_store_ok", True))

    def _maintain_shards(self) -> None:
        """Automatic migration of lost/rejected shares: detect dead holders and locally held shares, redistribute by the
        current selection policy when a hosting neighbour exists, and refresh the on-chain anchor."""
        st = self.settings()
        n = int(st["shard_n"])
        alive_addrs = {a for a, s in self.node.sessions.items() if s.alive}
        for user_id, info in list(self._shard_state.items()):
            sessions = [s for s in self.accounts.sessions.values()
                        if s["user_id"] == user_id]
            if not sessions:
                continue
            holders = info.get("holders", {})
            remote = [h for h in holders if not str(h).startswith("self")]
            remote_alive = [a for a in remote if a in alive_addrs
                            and self._host_alive(a)]
            local_held = len(holders) - len(remote)
            now = time.time()
            # Challenge every holder for storage every 5 minutes; failures count as lost shards
            if remote_alive and now - float(info.get("challenged_at", 0)) > 300:
                for addr in list(remote_alive):
                    sid = f"{info.get('shard_id', '')}#{addr}"
                    if not self.node.challenge_shard(sid, timeout=2.0):
                        remote_alive.remove(addr)
                        self.log(f"Shard challenge failed; holder invalidated {addr}")
                info["challenged_at"] = now
            stale = [a for a in remote if a not in remote_alive]
            mode = self._node_prefs.get("shard_host_mode", "auto")
            choices = (self._node_prefs.get("shard_host_choices", []) or []
                       if mode == "manual" else [])
            eligible = self.node.select_shard_hosts(n, choices)
            need_rebuild = False
            if stale and eligible:
                # Holder offline/rejected: replace missing shares when a qualified neighbour exists
                need_rebuild = True
            elif local_held > 0 and eligible and len(remote_alive) < n:
                # Shares taken over locally after a holder went offline move out once a hosting neighbour appears
                need_rebuild = True
            if not need_rebuild:
                continue
            # Each user migrates at most once per 60 seconds, to avoid repeated redistribution during churn
            if now - float(info.get("last_migrate", 0)) < 60:
                continue
            self.log(f"Migrating shards {user_id}: stale={len(stale)} "
                     f"local={local_held} eligible={len(eligible)}")
            self.node.drop_shard_prefix(f"{info.get('shard_id', '')}#")
            for sess in sessions:
                self.replicate_state(sess)
            fresh = self._shard_state.get(user_id)
            if fresh is not None:
                fresh["last_migrate"] = now
                fresh["migrations"] = int(fresh.get("migrations", 0)) + 1

    # ---------------- Chain events ----------------
    def _on_mined(self, block: dict) -> None:
        """After a local block: sync social state and broadcast the block"""
        self._on_chain()
        try:
            self.node.broadcast_block(block)
        except Exception:
            pass

    def _on_chain(self) -> None:
        if not self.network_id and self.chain.has_admin() and not ED.IS_USER_EDITION:
            self.create_network()
        if ED.IS_USER_EDITION and self.chain.has_admin():
            status = self.mainnet_status()
            if not status.get("valid"):
                self.log("Mainnet verification failed", status.get("reason", ""))
        for sess in list(self.accounts.sessions.values()):
            if int(sess.get("slot", 1)) == 1:
                self.accounts.sync_from_chain(sess["state"])

    def publish_presence(self) -> None:
        """Broadcast the user signed in on this node to neighbours.

        presence_users must contain only local sessions: forwarding a received remote list would keep a node\'s
        users alive after it went offline and online status would never be accurate.

        Presence is a best-effort periodic broadcast: a sign-in HTTP thread must not wait on a slow or dead
        neighbour\'s send lock (background chain catch-up can hold one for a long time), or sign-in would hang at
        \"enter chat\". So the local list updates immediately, the network broadcast is merged into one background
        thread, and the session send lock is taken non-blocking: if it is busy, skip this round and retry next tick.
        """
        now = time.time()
        local_users = []
        for sess in list(self.accounts.sessions.values()):
            uid = sess["user_id"]
            if not self.is_session_online(sess, now):
                continue
            local_users.append(uid)
            self.presence[uid] = now
        if not self._presence_guard.acquire(blocking=False):
            return  # A presence broadcast round is already running, so skip this one and avoid piling up background threads
        payload = {"t": "presence_users",
                   "node": self.node.node_id,
                   "users": local_users}

        def _run() -> None:
            try:
                self.node._broadcast(payload, nonblocking=True)
            except Exception:
                pass
            try:
                self.publish_userdir()
            except Exception:
                pass
            try:
                self.publish_gcards()
            except Exception:
                pass
            finally:
                self._presence_guard.release()

        threading.Thread(target=_run, daemon=True, name="presence-broadcast").start()

    def _on_control(self, msg: dict) -> None:
        """Control frames relayed by neighbours / public relays: network-wide directory requests and responses."""
        t = (msg or {}).get("t")
        if t == "userdir":
            self._on_userdir(msg)
        elif t == "userdir_req":
            self._on_userdir_req(msg)
        elif t == "gcard":
            self._on_gcard(msg)
        elif t == "gcard_req":
            self._on_gcard_req(msg)

    # ---------------- Network-wide user directory ----------------
    # The directory stores only registration-transaction copies: each transaction carries the user's ed25519 self-signature (from must equal
    # data.user_id) and any node can verify it offline, so the local chain need not have synced that registration block first.
    USERDIR_MAX = 300
    USERDIR_TTL = 7 * 86400
    USERDIR_BATCH = 40

    def _load_userdir(self) -> dict:
        try:
            data = AR.load_json(self._key, self.userdir_file, b"userdir", None)
        except Exception:
            data = None
        out = {}
        now = time.time()
        if isinstance(data, dict):
            for uid, rec in data.items():
                if not isinstance(rec, dict) or not rec.get("x_pub"):
                    continue
                if now - float(rec.get("seen") or 0) > self.USERDIR_TTL:
                    continue
                out[str(uid)] = rec
        return out

    def _save_userdir(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - getattr(self, "_userdir_last_save", 0) < 180:
            return
        self._userdir_last_save = now
        try:
            with self._userdir_lock:
                now = time.time()
                keep = {u: r for u, r in self.remote_identities.items()
                        if now - float(r.get("seen") or 0) <= self.USERDIR_TTL}
                if len(keep) > self.USERDIR_MAX:
                    keep = dict(sorted(keep.items(),
                                       key=lambda kv: float(kv[1].get("seen") or 0),
                                       reverse=True)[:self.USERDIR_MAX])
                self.remote_identities = keep
                AR.save_json(self._key, self.userdir_file, b"userdir",
                             self.remote_identities)
        except Exception:
            pass

    def _register_txs(self) -> Dict[str, dict]:
        """The first registration transaction of every user on this device\'s chain (reverse scan, with the original signature)."""
        try:
            with self.chain.lock:
                tip = self.chain.blocks[-1].hash if self.chain.blocks else ""
                sig = f"{len(self.chain.blocks)}:{tip}"
                if sig == self._userdir_cache_sig:
                    return self._userdir_cache
                found: Dict[str, dict] = {}
                for blk in reversed(self.chain.blocks):
                    for tx in (blk.txs or []):
                        try:
                            if tx.get("type") != "register":
                                continue
                            uid = str(tx.get("from") or "")
                            if uid and uid not in found:
                                found[uid] = tx
                        except Exception:
                            continue
                self._userdir_cache = found
                self._userdir_cache_sig = sig
                return found
        except Exception:
            return getattr(self, "_userdir_cache", {}) or {}

    def _userdir_payload(self, have=None, limit: Optional[int] = None,
                         offset: int = 0) -> dict:
        have_set = {str(x) for x in (have or [])}
        txs = self._register_txs()
        online = []
        entries = []
        for uid, tx in txs.items():
            u = self.chain.registry.get(uid)
            if not u or u.get("role") == "admin" or u.get("revoked"):
                continue
            if self.is_online(uid):
                online.append(uid)
            if uid in have_set:
                continue
            entries.append(tx)
        for uid, rec in list(self.remote_identities.items()):
            if uid not in online and self.is_online(uid):
                online.append(uid)
            if uid in have_set or uid in self.chain.registry:
                continue
            tx = rec.get("tx")
            if isinstance(tx, dict) and tx.get("type") == "register":
                entries.append(tx)
        seen_tx = set()
        uniq = []
        for tx in entries:
            k = str(tx.get("from") or "")
            if k in seen_tx:
                continue
            seen_tx.add(k)
            uniq.append(tx)
        entries = uniq
        entries.sort(key=lambda t: str(t.get("from") or ""))
        n = max(1, min(80, int(limit or self.USERDIR_BATCH)))
        if len(entries) > n:
            start = offset % len(entries)
            entries = (entries[start:] + entries[:start])[:n]
        return {"t": "userdir", "node": self.node.node_id,
                "net": self.network_id, "ts": int(time.time()),
                "online": online[-400:], "entries": entries}

    def publish_userdir(self, force: bool = False, have=None) -> None:
        """Broadcast a batch of self-verifiable registration transactions so nodes missing the block can still see and reach the user."""
        now = time.time()
        if not force and now - self._userdir_last_pub < 60:
            return
        self._userdir_last_pub = now
        try:
            limit = 80 if have else self.USERDIR_BATCH
            payload = self._userdir_payload(have=have, limit=limit,
                                            offset=self._userdir_rot)
            self._userdir_rot = (self._userdir_rot + limit) % max(1, len(
                self._register_txs()) or 1)
            self.node._broadcast(payload, nonblocking=True)
        except Exception:
            pass
        try:
            if self.node.public_relay:
                self.node.public_relay.publish_control(payload)
        except Exception:
            pass

    def request_userdir(self, force: bool = False) -> None:
        """Ask neighbours / the public network for missing user-directory entries (only local on-chain user IDs, a few dozen bytes)."""
        now = time.time()
        if not force and now - self._userdir_last_req < 8:
            return
        self._userdir_last_req = now
        req = {"t": "userdir_req", "node": self.node.node_id,
               "net": self.network_id, "ts": int(now),
               "have": [uid for uid in list(self.chain.registry)[:300]]}
        try:
            self.node._broadcast(req, nonblocking=True)
        except Exception:
            pass
        try:
            if self.node.public_relay:
                self.node.public_relay.publish_control(req)
        except Exception:
            pass

    def _on_userdir_req(self, msg: dict) -> None:
        node_id = str(msg.get("node") or "")
        if not node_id or node_id == self.node.node_id:
            return
        if msg.get("net") and self.network_id and \
                str(msg.get("net")) != str(self.network_id):
            return
        now = time.time()
        if now - self._userdir_req_seen.get(node_id, 0) < 8:
            return
        if len(self._userdir_req_seen) > 64:
            self._userdir_req_seen = {k: v for k, v in self._userdir_req_seen.items()
                                      if now - v < 300}
        self._userdir_req_seen[node_id] = now
        try:
            self.publish_userdir(force=True, have=msg.get("have") or [])
        except Exception as e:
            self.log("userdir reply failed", e)

    def _on_userdir(self, msg: dict) -> None:
        node_id = str(msg.get("node") or "")
        if node_id and node_id == self.node.node_id:
            return
        net = str(msg.get("net") or "")
        if net and self.network_id and net != str(self.network_id):
            return
        now = time.time()
        raw_entries = msg.get("entries") or []
        if not isinstance(raw_entries, list) or len(raw_entries) > 600:
            return
        online = {str(u) for u in list(msg.get("online") or [])[:600] if u}
        changed = False
        for tx in raw_entries[:120]:
            try:
                if not isinstance(tx, dict) or tx.get("type") != "register":
                    continue
                d = tx.get("data") or {}
                uid = str(d.get("user_id") or "")
                if not uid or uid != str(tx.get("from") or ""):
                    continue
                if self.is_admin(uid) or uid in self.chain.registry:
                    continue
                if not verify_tx(tx, {}):
                    continue
                x_pub = str(d.get("x_pub") or "")
                b64d(x_pub)
                slots = []
                for sk in (d.get("slot_keys") or [])[:3]:
                    try:
                        b64d(sk["x_pub"])
                        slots.append({"slot": int(sk.get("slot", 1)),
                                      "ed_pub": sk.get("ed_pub", ""),
                                      "x_pub": sk["x_pub"]})
                    except Exception:
                        continue
                rec = {"user_id": uid, "x_pub": x_pub, "tx": tx,
                       "slot_keys": slots or [{"slot": 1, "x_pub": x_pub}],
                       "ed_pub": str(d.get("ed_pub") or ""),
                       "nickname": str((d.get("profile") or {}).get("nickname") or uid),
                       "avatar": str((d.get("profile") or {}).get("avatar") or "◈"),
                       "net": net, "node": node_id, "seen": now,
                       "online": uid in online}
                with self._userdir_lock:
                    old = self.remote_identities.get(uid)
                    if old and str(old.get("x_pub") or "") != x_pub:
                        continue  # A key change for the same ID is only recognised from the on-chain registry; the directory never overrides it
                    self.remote_identities[uid] = rec
                changed = True
            except Exception:
                continue
        if online:
            with self._userdir_lock:
                for uid in online:
                    rec = self.remote_identities.get(uid)
                    if rec:
                        rec["online"] = True
                        rec["seen"] = now
        if changed or online:
            self._save_userdir()
            # After the console receives a self-verifiable registration transaction from the same-network directory whose transaction
            # the local chain missed, add it to the local chain and mint a block, so the user does not stay "pending sync" forever.
            if changed and ED.IS_ADMIN_EDITION and self.chain.has_admin():
                self._schedule_userdir_import()

    def _schedule_userdir_import(self) -> None:
        if not ED.IS_ADMIN_EDITION or not self.chain.has_admin():
            return
        with self._userdir_import_lock:
            self._userdir_import_dirty = True
            if self._userdir_import_running:
                return
            self._userdir_import_running = True
        threading.Thread(target=self._userdir_import_worker, daemon=True,
                         name="userdir-import").start()

    def _userdir_import_worker(self) -> None:
        try:
            while True:
                with self._userdir_import_lock:
                    self._userdir_import_dirty = False
                self._import_userdir_registers()
                with self._userdir_import_lock:
                    if not self._userdir_import_dirty:
                        self._userdir_import_running = False
                        return
        finally:
            with self._userdir_import_lock:
                self._userdir_import_running = False

    def _import_userdir_registers(self) -> None:
        if not ED.IS_ADMIN_EDITION or not self.chain.has_admin():
            return
        candidates = []
        with self._userdir_lock:
            for uid, rec in list(self.remote_identities.items()):
                tx = rec.get("tx") if isinstance(rec, dict) else None
                if uid in self.chain.registry or not isinstance(tx, dict):
                    continue
                if str(tx.get("type") or "") != "register" or str(tx.get("from") or "") != uid:
                    continue
                if self.is_admin(uid):
                    continue
                candidates.append((uid, tx))
        for uid, tx in candidates[:20]:
            try:
                if uid in self.chain.registry:
                    continue
                if not verify_tx(tx, {}):
                    continue
                if not self.chain.add_tx(tx):
                    continue
                self.chain.mine()
                self.log(f"Imported same-network registration from user directory: {uid}")
            except Exception as e:
                self.log("userdir registration import failed", uid, str(e)[:120])

    # ---------------- Cross-network card (ID@networkCode) ----------------
    GCARD_MAX = 300
    GCARD_TTL = 7 * 86400

    def _split_ref(self, value: str) -> tuple:
        """Split uid or uid@networkCode into (uid, net); without @ it means this network."""
        raw = str(value or "").strip()
        if "@" in raw:
            uid, net = raw.split("@", 1)
            return uid.strip(), net.strip().upper()
        return raw, str(self.network_id or "").upper()

    def _peer_key(self, uid: str, net: str = "") -> str:
        net = str(net or "").strip().upper()
        if net and net != str(self.network_id or "").upper():
            return f"{uid}@{net}"
        return uid

    def _is_external_net(self, net: str) -> bool:
        net = str(net or "").strip().upper()
        if not net or net == str(self.network_id or "").upper():
            return False
        sc = self.chain.state.get("subchains", {}).get(net)
        return not (sc and not sc.get("deleted"))

    def _gcard_fields(self) -> tuple:
        return ("user_id", "net", "ed_pub", "x_pub", "slot_keys", "nickname")

    def _gcard_payload(self, card: dict) -> bytes:
        body = {k: card.get(k) for k in self._gcard_fields()}
        return json.dumps(body, sort_keys=True, ensure_ascii=False,
                          separators=(",", ":")).encode()

    @staticmethod
    def _gcard_key(uid: str, net: str) -> str:
        return f"{uid}@{str(net or '').upper()}"

    def _load_gcards(self) -> dict:
        try:
            data = AR.load_json(self._key, self.gcard_file, b"gcards", None)
        except Exception:
            data = None
        out = {}
        now = time.time()
        if isinstance(data, dict):
            for key, rec in data.items():
                if not isinstance(rec, dict) or not rec.get("x_pub"):
                    continue
                if now - float(rec.get("seen") or 0) > self.GCARD_TTL:
                    continue
                out[str(key)] = rec
        return out

    def _save_gcards(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._gcard_last_save < 180:
            return
        self._gcard_last_save = now
        try:
            with self._gcard_lock:
                now = time.time()
                keep = {k: r for k, r in self.cross_identities.items()
                        if now - float(r.get("seen") or 0) <= self.GCARD_TTL}
                if len(keep) > self.GCARD_MAX:
                    keep = dict(sorted(keep.items(),
                                       key=lambda kv: float(kv[1].get("seen") or 0),
                                       reverse=True)[:self.GCARD_MAX])
                self.cross_identities = keep
                AR.save_json(self._key, self.gcard_file, b"gcards", keep)
        except Exception:
            pass

    def _make_gcard(self, sess: dict) -> Optional[dict]:
        """Build a self-signed card from a signed-in session (primary slot); skipped for other slots or when the key disagrees with the chain."""
        if int(sess.get("slot", 1)) != 1:
            return None
        uid = str(sess["user_id"])
        if self.is_admin(uid):
            return None
        u = self.chain.registry.get(uid)
        if not u or u.get("revoked"):
            return None
        ident = sess.get("identity") or {}
        if b64e(ident.get("ed_pub") or b"") != str(u.get("ed_pub") or ""):
            return None
        card = {
            "t": "gcard", "user_id": uid,
            "net": str(self.network_id or "").upper(),
            "ed_pub": str(u.get("ed_pub") or ""),
            "x_pub": str(u.get("x_pub") or ""),
            "slot_keys": list(u.get("slot_keys") or []),
            "nickname": str((u.get("profile") or {}).get("nickname") or uid)[:48],
            "node": self.node.node_id, "ts": int(time.time()),
        }
        if not card["x_pub"]:
            return None
        card["sig"] = b64e(ed25519_sign(ident["ed_seed"], self._gcard_payload(card)))
        return card

    def publish_gcards(self, force: bool = False) -> None:
        """Publish the primary identity cards of local online users to the cross-network public directory; throttled to 60s."""
        now = time.time()
        if not force and now - self._gcard_last_pub < 60:
            return
        relay = getattr(self.node, "public_relay", None)
        # Right after the relay starts the topic is not subscribed yet, and _publish would silently drop the message;
        # do not treat that as "published" and suppress the next 60s, otherwise a card may take up to a minute
        # to appear on another network and the first cross-network add keeps asking to retry.
        if not relay or not getattr(relay, "topic", ""):
            return
        published = False
        for sess in list(self.accounts.sessions.values()):
            try:
                card = self._make_gcard(sess)
            except Exception:
                card = None
            if card:
                try:
                    relay.publish_global(card)
                    published = True
                except Exception:
                    pass
        if published:
            self._gcard_last_pub = now

    def request_gcard(self, uid: str, net: str) -> None:
        """Explicitly request a cross-network card from the target network; at most one request per target every 8 seconds."""
        net = str(net or "").strip().upper()
        if not uid or not net or not self._is_external_net(net):
            return
        key = self._gcard_key(uid, net)
        now = time.time()
        if now - self._gcard_req_seen.get(key, 0.0) < 8:
            return
        self._gcard_req_seen[key] = now
        relay = getattr(self.node, "public_relay", None)
        if not relay:
            return
        try:
            relay.publish_global({"t": "gcard_req", "uid": uid, "net": net,
                                  "node": self.node.node_id})
        except Exception:
            pass

    def _on_gcard_req(self, msg: dict) -> None:
        if not isinstance(msg, dict):
            return
        src = str(msg.get("node") or "")
        if src and src == self.node.node_id:
            return
        if str(msg.get("net") or "").upper() != str(self.network_id or "").upper():
            return
        uid = str(msg.get("uid") or "")
        if not uid:
            return
        # Only answer while that user is signed in on this node, so offline users' keys do not become a public directory.
        for sess in list(self.accounts.sessions.values()):
            if str(sess.get("user_id")) == uid:
                self.publish_gcards(force=True)
                return

    def _on_gcard(self, msg: dict) -> None:
        if not isinstance(msg, dict):
            return
        uid = str(msg.get("user_id") or "")
        net = str(msg.get("net") or "").strip().upper()
        if not uid or not net or "@" in uid or "@" in net or len(uid) > 48:
            return
        if not self._is_external_net(net):
            return  # This network and anchored subchains are decided by the local chain registry
        if self.is_admin(uid):
            return
        ed_pub = str(msg.get("ed_pub") or "")
        x_pub = str(msg.get("x_pub") or "")
        slots = msg.get("slot_keys")
        if not isinstance(slots, list) or len(slots) > 3:
            return
        try:
            if not ed25519_verify(b64d(ed_pub), self._gcard_payload(msg), b64d(msg["sig"])):
                return
            b64d(x_pub)
            for sk in slots:
                b64d(str(sk.get("ed_pub") or ""))
                b64d(str(sk.get("x_pub") or ""))
        except Exception:
            return
        if not x_pub:
            return
        key = self._gcard_key(uid, net)
        now = time.time()
        rec = {"user_id": uid, "net": net, "ed_pub": ed_pub, "x_pub": x_pub,
               "slot_keys": slots,
               "nickname": str(msg.get("nickname") or uid)[:48],
               "node": str(msg.get("node") or ""), "seen": now, "source": "gcard"}
        changed = False
        with self._gcard_lock:
            old = self.cross_identities.get(key)
            if not old:
                self.cross_identities[key] = rec
                changed = True
            elif float(old.get("seen") or 0) < now:
                # Refresh online time from the newest card of the same identity; a changed key means a new identity, so keep the old record and warn.
                if old.get("x_pub") == x_pub:
                    old.update({"seen": now, "node": rec["node"],
                                "nickname": rec["nickname"], "slot_keys": slots})
                else:
                    self.log(f"gcard key change ignored for {key}")
        if changed:
            self._save_gcards()

    def gcard_for(self, uid: str, net: str) -> Optional[dict]:
        rec = self.cross_identities.get(self._gcard_key(uid, net))
        if not rec:
            return None
        if time.time() - float(rec.get("seen") or 0) > 120:
            return None
        return rec

    def peer_identity(self, uid: str, chain_id: Optional[str] = None) -> Optional[dict]:
        """User identity public key: local chain first, then the same-network directory, then the cross-network card (ID@networkCode)."""
        base, net = self._split_ref(uid)
        net = str(chain_id or net or "").upper()
        if not self._is_external_net(net):
            u = self.chain.registry.get(base)
            if u and u.get("x_pub"):
                return {"x_pub": u["x_pub"], "slot_keys": u.get("slot_keys") or []}
            rec = self.remote_identities.get(base)
            if rec and rec.get("x_pub"):
                return {"x_pub": rec["x_pub"], "slot_keys": rec.get("slot_keys") or []}
            return None
        rec = self.cross_identities.get(self._gcard_key(base, net))
        if rec and rec.get("x_pub"):
            return {"x_pub": rec["x_pub"], "slot_keys": rec.get("slot_keys") or [],
                    "nickname": rec.get("nickname") or base}
        return None

    def _on_presence(self, users: List[str], node_id: str = "") -> None:
        """Received a neighbour\'s local online list; replace per node, so stale users do not stay online forever."""
        now = time.time()
        users = [str(u) for u in (users or []) if u]
        users = list(dict.fromkeys(users))
        # One node can sign in several local accounts (an admin console and public-edition accounts on the same machine),
        # but it must not forward other nodes' lists. Accept only a reasonable count and replace per sending node,
        # so stale users do not stay online.
        if len(users) > 20:
            return
        if node_id:
            old = {uid for uid, owner in self.presence_nodes.items()
                   if owner == node_id and uid not in users}
            for uid in old:
                self.presence.pop(uid, None)
                self.presence_nodes.pop(uid, None)
        for uid in users:
            self.presence[uid] = now
            if node_id:
                self.presence_nodes[uid] = node_id

    # ---------------- Messages ----------------
    def _pair_key(self, sess: dict, peer_pub_b64: str) -> bytes:
        peer_pub = b64d(peer_pub_b64)
        shared = x25519_shared(sess["identity"]["x_priv"], peer_pub)
        return hkdf(shared, salt=b"chainchat-msg", info=b"msg-key")

    def _apply_friend_control(self, sess: dict, kind: str, from_key: str) -> bool:
        """Real-time and offline friend control frames are applied to local state uniformly; repeated frames are idempotent."""
        if kind not in ("friend_req", "friend_acc", "friend_del"):
            return False
        state = sess["state"]
        now_ts = int(time.time())
        if kind == "friend_req":
            if from_key in state.get("friends", {}):
                return True
            state.setdefault("requests", {})[from_key] = now_ts
        elif kind == "friend_acc":
            state.setdefault("friends", {})[from_key] = {"since": now_ts}
            state.get("requests", {}).pop(from_key, None)
            state.get("outgoing_requests", {}).pop(from_key, None)
        else:
            state.get("friends", {}).pop(from_key, None)
            state.get("requests", {}).pop(from_key, None)
            state.get("outgoing_requests", {}).pop(from_key, None)
        self._save_session_state(sess)
        return True

    def _send_friend_control(self, sess: dict, to: str, kind: str,
                             chain_id: str = "") -> None:
        """Same-network friend control frames are re-sent through encrypted envelopes; on-chain transactions remain as consensus/audit records."""
        try:
            env = self._build_envelope(sess, to, {"kind": kind},
                                       chain_id=chain_id or None)
            # Friend control frames are small real-time frames: if the direct send lock is busy, skip at once and let
            # the MQTT relay and outbox resend deliver them, so a click never waits.
            self.node.broadcast_envelope(env, to_network=chain_id or "",
                                         nonblocking=True)
        except Exception as e:
            self.log("friend control envelope failed", kind, to, str(e)[:120])

    def _on_envelope(self, env: dict) -> None:
        """Message envelope received from the network; delivered to local online users or the mailbox"""
        to = env.get("to")
        if not to:
            return
        incoming_net = str(env.get("chain") or "").upper()
        if incoming_net and incoming_net != str(self.network_id or "").upper() \
                and self._is_external_net(incoming_net):
            return  # Envelopes addressed to another network are not handled by this node
        if self.is_admin(env.get("from", "")) or self.is_admin(to):
            return
        from_net = str(env.get("from_net") or self.network_id or "").upper()
        from_key = self._peer_key(str(env.get("from") or ""), from_net)
        sc = env.get("sender_card")
        if isinstance(sc, dict):
            # The first cross-network message carries a self-signed card: the receiver verifies and caches it, then decrypts;
            # the card must match the envelope's from/from_net so nobody can impersonate with someone else's card.
            if str(sc.get("user_id") or "") == str(env.get("from") or "") and \
                    str(sc.get("net") or "").upper() == from_net:
                self._on_gcard(sc)
        delivered = False
        filtered = False
        for sess in list(self.accounts.sessions.values()):
            if sess["user_id"] != to:
                continue
            try:
                msg = self.decrypt_envelope(env, sess)
            except Exception:
                continue
            kind = msg.get("kind")
            if kind in ("friend_req", "friend_acc", "friend_del"):
                self._apply_friend_control(sess, kind, from_key)
                delivered = True
                continue
            if kind == "file_req":
                # Cross-network shard request: the holder returns shard ciphertext through the envelope, never into chat history.
                self._on_file_relay_req(sess, env, msg)
                delivered = True
                continue
            if kind == "file_data":
                # Shard relay answer: filled into the wait queue, never into chat history.
                self._on_file_relay_data(msg)
                delivered = True
                continue
            if kind == "file_receipt":
                # File receipt acknowledgement: updates the sender's bubble state, never into chat history and never counted unread.
                self._on_file_receipt(str(msg.get("fid") or ""),
                                      env["from"], str(msg.get("status") or "saved"))
                delivered = True
                continue
            if kind == "file_cancel":
                # Sender withdrew a file that was never received: the receiver drops pending shards and marks the bubble.
                self._on_file_cancel(str(msg.get("fid") or ""), env["from"])
                delivered = True
                continue
            conv = str(msg.get("conv") or "")
            if conv.startswith("g") and conv in (sess["state"].get("groups_hidden") or []):
                # Groups deleted on this device: later group messages are dropped outright, never stored or counted unread.
                delivered = True
                continue
            if self._message_filtered(msg):
                filtered = True
                continue
            # Decoy / self-destruct slots only accept messages from known contacts, so the primary view's social circle never leaks
            if int(sess["slot"]) != 1:
                conv = msg.get("conv") or env["from"]
                known = (from_key in sess["state"].get("friends", {})
                         or from_key in sess["state"].get("requests", {})
                         or env["from"] in sess["state"].get("friends", {})
                         or env["from"] in sess["state"].get("requests", {})
                         or conv in sess["state"].get("groups", {}))
                if not known:
                    continue
            if self.node.is_wiped(to, env.get("from"), env.get("ts")):
                # Messages older than the sign-out wipe / screen-clear watermark are dropped instead of delivered.
                continue
            self._append_message(sess["state"], env, msg)
            delivered = True
        if filtered:
            # The local recipient already decrypted it and it matched a filter keyword: dropped without writing to the mailbox.
            return
        if not delivered:
            chain_id = str(env.get("chain") or self.network_id or "")
            box_key = f"{to}@{chain_id}" if chain_id and chain_id != self.network_id else to
            items = self.node.mailbox.setdefault(box_key, [])
            eid = env.get("id")
            if eid and any(e.get("id") == eid for e in items):
                return
            if self.node.is_wiped(to, env.get("from"), env.get("ts")):
                return
            items.append(env)
            self.node.mailbox[box_key] = items[-200:]
            self.node.save_mailbox()

    def decrypt_envelope(self, env: dict, sess: dict) -> dict:
        from_net = str(env.get("from_net") or self.network_id or "").upper()
        sender = self.peer_identity(str(env.get("from") or ""), from_net)
        if not sender:
            raise ValueError("unknown sender")
        from_slot = int(env.get("slot", 1))
        sender_x = None
        for sk in sender.get("slot_keys") or []:
            if int(sk.get("slot", 1)) == from_slot:
                sender_x = b64d(sk["x_pub"])
                break
        if sender_x is None:
            sender_x = b64d(sender["x_pub"])
        ct = (env.get("cts") or {}).get(str(sess["slot"]))
        if not ct:
            raise ValueError("no ciphertext for this slot")
        key = self._pair_key(sess, b64e(sender_x))
        aad = f"{env['id']}|{env['from']}|{env['to']}|{env['ts']}".encode()
        if env.get("from_net"):
            aad += f"|{env['from_net']}".encode()
        plain = aead_decrypt(key, b64d(ct), aad)
        return json.loads(plain.decode())

    def _save_session_state(self, sess: dict) -> None:
        try:
            self.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                      sess["identity"]["data_key"])
        except Exception:
            pass

    def _append_message(self, state: dict, env: dict, msg: dict,
                        as_sender: bool = False) -> None:
        conv = str(msg.get("conv") or "")
        if not conv.startswith("g"):
            peer = env["to"] if as_sender else env["from"]
            net = (str(env.get("chain") or "") if as_sender
                   else str(env.get("from_net") or ""))
            conv = f"{peer}@{net}" if net else peer
        bucket = state.setdefault("messages", {}).setdefault(conv, [])
        if any(m.get("id") == env["id"] for m in bucket):
            return
        bucket.append({
            "id": env["id"], "from": env["from"], "to": env["to"],
            "ts": env["ts"], "kind": msg.get("kind", "text"),
            "text": msg.get("text", ""), "file": msg.get("file"),
            "slot": env.get("slot", 1), "self": env["from"] == state["user_id"],
            "chain": env.get("chain") or "",
        })
        state["messages"][conv] = bucket[-500:]
        # Mailbox unread count: the sender's own copy is not counted; the front end clears it when the conversation is opened.
        if not as_sender:
            unread = state.setdefault("unread", {})
            unread[conv] = int(unread.get(conv, 0) or 0) + 1
        state["last_seen"] = int(time.time())

    def _contains_filtered(self, text: str) -> bool:
        """Whether the message content contains an administrator filter keyword (case-insensitive)."""
        words = self.settings().get("chat_filter_keywords") or []
        low = str(text or "").lower()
        return any(str(w).lower() in low for w in words if str(w).strip())

    def _message_filtered(self, msg: dict) -> bool:
        """The receiver checks both the body and the filename, so old or malicious nodes cannot bypass it."""
        if self._contains_filtered(msg.get("text", "")):
            return True
        return self._contains_filtered((msg.get("file") or {}).get("name", ""))

    def _is_friend(self, state: dict, uid: str) -> bool:
        return uid in (state.get("friends") or {})

    def _check_nonfriend_rate(self, sess: dict, to_user: str,
                              conv: str = "") -> None:
        """Non-friend rate limit: over the limit within the window is rejected to stop harassment; friends and groups are exempt."""
        if str(conv or "").startswith("g"):
            return
        if self._is_friend(sess["state"], to_user):
            return
        st = self.settings()
        limit = int(st.get("nonfriend_msg_limit", 5))
        window = int(st.get("nonfriend_msg_window_sec", 60))
        if limit <= 0 or window <= 0:
            return
        now = time.time()
        bucket = sess["state"].setdefault("msg_times", {}).setdefault(to_user, [])
        bucket[:] = [t for t in bucket if now - float(t or 0) <= window]
        if len(bucket) >= limit:
            raise IdentityError("Not friends yet: too many messages in a short "
                                "period; wait for the friend request to be accepted")
        bucket.append(now)

    def send_message(self, sess: dict, to: str, text: str, conv: Optional[str] = None,
                     kind: str = "text", extra: Optional[dict] = None,
                     record_self: bool = True) -> dict:
        ref = self.resolve_global_id(to)
        to_user, chain_id = ref["user_id"], ref["chain_id"]
        if to_user == sess["user_id"]:
            raise IdentityError("You cannot send a message to yourself")
        if self.is_admin(sess["user_id"]):
            raise IdentityError("System accounts cannot chat")
        if self.is_admin(to_user):
            raise IdentityError("User does not exist")
        target = self.peer_identity(to_user, chain_id)
        if not target:
            try:
                if self._is_external_net(chain_id):
                    self.request_gcard(to_user, chain_id)
                else:
                    self.request_userdir(force=True)
            except Exception:
                pass
            raise IdentityError("Syncing that user\'s identity public key; please retry shortly")
        peer_key = self._peer_key(to_user, chain_id)
        if peer_key in sess["state"].get("blocked", []) or \
                to_user in sess["state"].get("blocked", []):
            raise IdentityError("You have blocked this user")
        if peer_key in self.chain.state.get("blocked", {}).get(to_user, []) or \
                sess["user_id"] in self.chain.state.get("blocked", {}).get(to_user, []):
            raise IdentityError("The recipient has blocked you; the message cannot be delivered")
        self._check_nonfriend_rate(sess, peer_key, conv or "")
        if self._contains_filtered(text):
            raise IdentityError("The message contains a filtered keyword")
        cross = chain_id != self.network_id
        msg = {"kind": kind, "text": text,
               "conv": conv or (peer_key if cross else to_user)}
        if extra:
            msg.update(extra)
        env = self._build_envelope(sess, to_user, msg, chain_id=chain_id)
        if self._is_external_net(chain_id):
            self.node.broadcast_envelope(env, to_network=chain_id)
        else:
            self.node.broadcast_envelope(env)
            self._on_envelope(env)
        # own copy
        if record_self:
            self._append_message(sess["state"], env, msg, as_sender=True)
        return {"id": env["id"], "ts": env["ts"], "chain": chain_id,
                "to": ref["global_id"]}

    def _build_envelope(self, sess: dict, to: str, msg: dict,
                        chain_id: Optional[str] = None) -> dict:
        target = self.peer_identity(to, chain_id)
        if not target:
            raise IdentityError(f"unknown peer identity: {to}")
        env = {"id": secrets.token_hex(12), "from": sess["user_id"],
               "slot": sess["slot"], "to": to, "ts": int(time.time())}
        external = bool(chain_id and self._is_external_net(chain_id))
        if chain_id and chain_id != self.network_id:
            env["chain"] = chain_id
        if external:
            env["from_net"] = str(self.network_id or "").upper()
            card = self._make_gcard(sess)
            if card:
                env["sender_card"] = card
        aad = f"{env['id']}|{env['from']}|{env['to']}|{env['ts']}".encode()
        if external:
            aad += f"|{env['from_net']}".encode()
        payload = json.dumps(msg, ensure_ascii=False).encode()
        cts = {}
        slot_keys = target.get("slot_keys") or [{"slot": 1, "x_pub": target["x_pub"]}]
        for sk in slot_keys:
            key = self._pair_key(sess, sk["x_pub"])
            cts[str(sk.get("slot", 1))] = b64e(aead_encrypt(key, payload, aad))
        env["cts"] = cts
        return env

    def send_group_message(self, sess: dict, gid: str, text: str) -> List[dict]:
        if self.is_admin(sess["user_id"]):
            raise IdentityError("System accounts cannot join group chats")
        if self._contains_filtered(text):
            raise IdentityError("The message contains a filtered keyword")
        group = self.chain.state.get("groups", {}).get(gid)
        if not group:
            raise IdentityError("Group does not exist")
        if group.get("disbanded"):
            raise IdentityError("This group has been disbanded")
        if sess["user_id"] not in group["members"]:
            raise IdentityError("You are not a member of this group")
        results = []
        for member in group["members"]:
            if member == sess["user_id"]:
                continue
            if member in sess["state"].get("blocked", []):
                continue
            try:
                results.append(self.send_message(sess, member, text, conv=gid,
                                               kind="text", record_self=False))
            except IdentityError:
                continue
        # own copy
        state = sess["state"]
        state.setdefault("messages", {}).setdefault(gid, []).append({
            "id": secrets.token_hex(8), "from": sess["user_id"],
            "to": gid, "ts": int(time.time()), "kind": "text",
            "text": text, "self": True, "group": True,
        })
        return results

    def drain_mailbox(self, sess: dict) -> int:
        keys = [sess["user_id"]]
        keys += [k for k in self.node.mailbox
                 if k.startswith(sess["user_id"] + "@")]
        box = []
        for key in keys:
            box.extend(self.node.mailbox.pop(key, []))
        self.node.save_mailbox()
        n = 0
        for env in box:
            if self.is_admin(env.get("from", "")) or self.is_admin(env.get("to", "")):
                continue
            if env.get("slot") and int(env["slot"]) != sess["slot"]:
                continue
            sc = env.get("sender_card")
            if isinstance(sc, dict) and \
                    str(sc.get("user_id") or "") == str(env.get("from") or "") and \
                    str(sc.get("net") or "").upper() == str(env.get("from_net") or "").upper():
                # Offline fetch: after a restart the card cache may not be on disk yet, so seed it from the card attached to the envelope.
                self._on_gcard(sc)
            try:
                msg = self.decrypt_envelope(env, sess)
            except Exception:
                continue
            if msg.get("kind") in ("friend_req", "friend_acc", "friend_del"):
                from_net = str(env.get("from_net") or self.network_id or "").upper()
                from_key = self._peer_key(str(env.get("from") or ""), from_net)
                self._apply_friend_control(sess, str(msg.get("kind")), from_key)
                continue
            if msg.get("kind") == "file_req":
                self._on_file_relay_req(sess, env, msg)
                continue
            if msg.get("kind") == "file_data":
                self._on_file_relay_data(msg)
                continue
            if self._message_filtered(msg):
                continue
            # Decoy / self-destruct slots only accept messages from known contacts, same as the live receive path
            if int(sess["slot"]) != 1:
                conv = msg.get("conv") or env["from"]
                known = (env["from"] in sess["state"].get("friends", {})
                         or env["from"] in sess["state"].get("requests", {})
                         or conv in sess["state"].get("groups", {}))
                if not known:
                    continue
            if self.node.is_wiped(sess["user_id"], env.get("from"), env.get("ts")):
                continue
            self._append_message(sess["state"], env, msg)
            n += 1
        return n

    # ---------------- Files (shards + resume) ----------------
    def file_manifest(self, sess: dict, to: str, name: str, size: int,
                      chunks: int, digest: str, fid: str) -> dict:
        st = self.settings()
        if not st["allow_file"]:
            raise IdentityError("File transfer is currently disabled")
        if size > int(st["max_file_mb"]) * 1024 * 1024:
            raise IdentityError(f"The file exceeds the {st['max_file_mb']}MB limit")
        if self._contains_filtered(name):
            raise IdentityError("The file name contains a filtered keyword")
        if self._is_external_net(self._split_ref(to)[1]):
            raise IdentityError("Cross-network codes do not support file transfer yet; send a text message first")
        ref = self.resolve_global_id(to)
        if not self._is_friend(sess["state"], ref["user_id"]):
            raise IdentityError("You can only send files to friends")
        meta = {"fid": fid, "name": name, "size": size, "chunks": chunks,
                "sha256": digest, "holder": self.node.node_id}
        self.send_message(sess, to, f"[File] {name}", kind="file", extra={"file": meta})
        return meta

    def _cache_received_chunk(self, fid: str, idx: int, blob: bytes) -> None:
        """Write received ciphertext shards back to the local memory/disk cache; saving, resuming and restarts then hit the local copy
        without pulling shards over the network again. What is cached is the ciphertext sealed to the peer\'s key, matching the relay model."""
        if not fid or blob is None:
            return
        try:
            chunks = self.node.file_store.setdefault(fid, [])
            while len(chunks) <= idx:
                chunks.append(b"")
            if not chunks[idx]:
                chunks[idx] = blob
                self.node.persist_file_chunk(fid, idx, blob)
        except Exception as e:
            self.log("cache chunk failed", fid, idx, str(e)[:80])

    def upload_chunk(self, sess: dict, fid: str, to: str, idx: int, data_b64: str) -> dict:
        if self.is_admin(sess["user_id"]) or self.is_admin(to):
            raise IdentityError("User does not exist")
        if self._is_external_net(self._split_ref(to)[1]):
            raise IdentityError("Cross-network codes do not support file transfer yet; send a text message first")
        ref = self.resolve_global_id(to)
        if not self._is_friend(sess["state"], ref["user_id"]):
            raise IdentityError("You can only send files to friends")
        if not isinstance(idx, int) or idx < 0:
            raise IdentityError("Chunk index must be a non-negative number")
        target = self.chain.registry.get(to)
        if not target:
            raise IdentityError("The recipient is not on-chain")
        key = hkdf(self._pair_key(sess, target["x_pub"]), salt=b"file",
                   info=f"{fid}:{idx}".encode(), length=32)
        blob = aead_encrypt_fast(key, b64d(data_b64), f"{fid}|{idx}".encode())
        chunks = self.node.file_store.setdefault(fid, [])
        while len(chunks) <= idx:
            chunks.append(b"")
        chunks[idx] = blob
        # Persisted to disk: after an app restart or the system reaping the process, the receiver can resume instead of stalling at shard N.
        self.node.persist_file_chunk(fid, idx, blob)
        return {"ok": True, "idx": idx}

    def download_chunk(self, sess: dict, fid: str, holder: str, to: str,
                       idx: int) -> Optional[str]:
        """Fetch and decrypt a shard; returns None when missing (used for resuming)"""
        if self.is_admin(sess["user_id"]) or self.is_admin(to):
            return None
        blob = None
        local = self.node.file_store.get(fid)
        if local and idx < len(local) and local[idx]:
            blob = local[idx]
        else:
            resp = self.node.request({"t": "file_get", "fid": fid, "idx": idx}, 4.0)
            if resp and resp.get("data"):
                blob = b64d(resp["data"])
                self._cache_received_chunk(fid, idx, blob)
        if not blob:
            return None
        from_pub = self.chain.registry.get(to, {}).get("x_pub")
        if not from_pub:
            return None
        key = hkdf(self._pair_key(sess, from_pub), salt=b"file",
                   info=f"{fid}:{idx}".encode(), length=32)
        return b64e(aead_decrypt(key, blob, f"{fid}|{idx}".encode()))

    # ---------------- Cross-network shard relaying (encrypted envelope channel) ----------------
    def _file_relay_blob(self, fid: str, idx: int) -> Optional[bytes]:
        """Fetch the ciphertext of one shard from local memory/disk (not decrypted here)."""
        chunks = self.node.file_store.get(fid)
        if chunks and 0 <= idx < len(chunks) and chunks[idx]:
            return chunks[idx]
        return self.node.load_file_chunk(fid, idx)

    def _on_file_relay_req(self, sess: dict, env: dict, msg: dict) -> None:
        """The holder receives a shard request relayed through an envelope and returns the matching shard ciphertext through one."""
        fid = str(msg.get("fid") or "")
        req = str(msg.get("req") or "")
        if not fid or not req:
            return
        idxs = []
        for raw in (msg.get("idxs") or []):
            try:
                i = int(raw)
            except (TypeError, ValueError):
                continue
            if i >= 0:
                idxs.append(i)
        items = []
        for i in idxs[:4]:
            blob = self._file_relay_blob(fid, i)
            if blob:
                items.append({"idx": i, "data": b64e(blob)})
        if not items:
            return
        try:
            reply = {"kind": "file_data", "fid": fid, "req": req, "items": items}
            out_env = self._build_envelope(sess, env["from"], reply,
                                           chain_id=env.get("chain"))
            self.node.broadcast_envelope(out_env)
            self.log("file_relay served", fid, len(items))
        except Exception as e:
            self.log("file_relay reply failed", fid, str(e)[:80])

    def _on_file_relay_data(self, msg: dict) -> None:
        """The requester receives a shard relay answer: merged into the wait queue, waking the caller once complete."""
        req = str(msg.get("req") or "")
        if not req:
            return
        with self._file_relay_lock:
            bag = self._file_relay_pend.get(req)
            if not bag:
                return
            for it in (msg.get("items") or []):
                try:
                    i = int(it.get("idx"))
                except (TypeError, ValueError):
                    continue
                if it.get("data"):
                    bag["chunks"][i] = b64d(it["data"])
            if bag["want"].issubset(set(bag["chunks"].keys())):
                bag["event"].set()

    def _request_chunks_via_envelope(self, sess: dict, peer: str, fid: str,
                                     idxs: list, timeout: float = 6.0) -> dict:
        """When the TCP direct connection cannot fetch it, ask the peer through an encrypted envelope; returns {idx: ciphertext bytes}."""
        want = []
        for raw in idxs:
            try:
                i = int(raw)
            except (TypeError, ValueError):
                continue
            if i >= 0:
                want.append(i)
        want = want[:4]
        if not want:
            return {}
        req = secrets.token_hex(8)
        bag = {"chunks": {}, "event": threading.Event(), "want": set(want)}
        with self._file_relay_lock:
            self._file_relay_pend[req] = bag
        try:
            msg = {"kind": "file_req", "fid": fid, "idxs": want, "req": req}
            env = self._build_envelope(sess, peer, msg)
            self.node.broadcast_envelope(env)
            bag["event"].wait(timeout)
        except Exception as e:
            self.log("file_relay request failed", fid, str(e)[:80])
        finally:
            with self._file_relay_lock:
                self._file_relay_pend.pop(req, None)
        if bag["chunks"]:
            self.log("file_relay got", fid, sorted(bag["chunks"].keys()))
        return bag["chunks"]

    def download_chunks(self, sess: dict, fid: str, holder: str, to: str,
                        idxs: list) -> dict:
        """Fetch and decrypt shards in bulk, returning {idx: base64}; missing shards are absent from the result."""
        if self.is_admin(sess["user_id"]) or self.is_admin(to):
            return {}
        want = []
        for raw in idxs or []:
            try:
                i = int(raw)
            except (TypeError, ValueError):
                continue
            if i >= 0:
                want.append(i)
        if not want:
            return {}
        from_pub = self.chain.registry.get(to, {}).get("x_pub")
        if not from_pub:
            # The peer's identity public key has not synced to this device's chain yet, so fetching returns silently empty and the front end
            # easily reports "peer offline". Log it here and ask an online neighbour for the chain once to fill the registry.
            self.log("download_chunks: missing x_pub for", to, fid)
            try:
                self.node.request({"t": "get_chain"})
            except Exception:
                pass
            return {}
        if os.environ.get("CHAINCHAT_RELAY_ONLY") == "1":
            # Debug / weak-network case: skip the TCP direct connection and use only the encrypted envelope relay.
            blobs = {}
        else:
            blobs = self.node.fetch_file_chunks(fid, want)
        # Shards the TCP direct connection missed fall back to the encrypted envelope relay (cross-NAT / mobile networks),
        # four shards per batch so a single relay message stays small.
        missing = [i for i in want if i not in blobs]
        for b in range(0, len(missing), 4):
            batch = missing[b:b + 4]
            try:
                relayed = self._request_chunks_via_envelope(sess, to, fid, batch)
                blobs.update(relayed)
            except Exception as e:
                self.log("file_relay batch failed", fid, str(e)[:80])
        # Received ciphertext is written back to the local cache: saving, resuming or restarting then hits local, with no repeat network pull.
        for idx, blob in blobs.items():
            if blob:
                self._cache_received_chunk(fid, idx, blob)
        out = {}
        failed = 0
        for idx, blob in blobs.items():
            key = hkdf(self._pair_key(sess, from_pub), salt=b"file",
                       info=f"{fid}:{idx}".encode(), length=32)
            try:
                out[idx] = b64e(aead_decrypt(key, blob, f"{fid}|{idx}".encode()))
            except Exception:
                failed += 1
                continue
        if failed:
            self.log("download_chunks: decrypt failed", fid, failed)
        return out

    def reject_file(self, sess: dict, fid: str, frm: str,
                    accept: bool = False) -> dict:
        """The receiver rejects (or revokes a rejection and re-accepts) a file."""
        fid = str(fid or "").strip()
        if not fid or "/" in fid or "\\" in fid or fid.startswith("."):
            raise IdentityError("Bad file ID")
        st = sess["state"].setdefault("files", {}).setdefault(fid, {})
        if accept:
            # Re-accept: clear the rejected and saved flags so the download flow pulls the shards again.
            st["rejected"] = False
            st["saved"] = False
            st["path"] = ""
            self.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                      sess["identity"]["data_key"])
            return {"ok": True, "fid": fid, "accept": True}
        st["rejected"] = True
        st["saved"] = False
        st["received"] = []
        # Only mark rejected, without deleting local shards, so a revocation can still continue (the node cleans shards on demand).
        self.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                  sess["identity"]["data_key"])
        self.node.broadcast_file_reject(fid, sess["user_id"])
        # Notify the sender: on receipt the sender marks the file "rejected" and cleans up the shards.
        return {"ok": True, "fid": fid, "from": str(frm or "")}

    def mark_file_saved(self, sess: dict, fid: str, path: str = "") -> dict:
        """The file was saved on this device: set the saved flag so tapping \"Save\" again does not pull shards again.

        path is the location returned by the native shell (an absolute path or a relative Download/ChainChat/xxx path),
        used by the \"open file\" button on the bubble; empty means a browser download with no path available.
        """
        fid = str(fid or "").strip()
        if not fid or "/" in fid or "\\" in fid or fid.startswith("."):
            raise IdentityError("Bad file ID")
        st = sess["state"].setdefault("files", {}).setdefault(fid, {})
        st["saved"] = True
        if path:
            st["path"] = str(path)[:512]
        self.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                  sess["identity"]["data_key"])
        # Acknowledge to the sender that the file was saved, so the sender's bubble shows "saved by peer".
        # Try the encrypted envelope relay first (cross-NAT / reachable from the offline mailbox), then keep the direct plaintext broadcast as a fallback.
        self._send_file_receipt(sess, fid, "saved")
        try:
            self.node.broadcast_file_receipt(fid, sess["user_id"], "saved")
        except Exception:
            pass
        return {"ok": True, "fid": fid}

    def _file_sender(self, sess: dict, fid: str) -> str:
        """Find the original sender user_id of that file in the receiver\'s local message records."""
        for msgs in (sess["state"].get("messages") or {}).values():
            for m in msgs:
                f = m.get("file") or {}
                if str(f.get("fid") or "") == fid:
                    return str(m.get("from") or "")
        return ""

    def _send_file_receipt(self, sess: dict, fid: str, status: str) -> None:
        """Wrap the file receipt acknowledgement in an end-to-end encrypted envelope and deliver it to the original sender (public relay / offline mailbox)."""
        try:
            sender = self._file_sender(sess, fid)
            if not sender or sender == sess["user_id"]:
                return
            ref = self.resolve_global_id(sender)
            to_user, chain_id = ref["user_id"], ref["chain_id"]
            msg = {"kind": "file_receipt", "fid": fid, "status": status}
            env = self._build_envelope(sess, to_user, msg, chain_id=chain_id)
            self.node.broadcast_envelope(env)
        except Exception:
            pass

    def _on_file_reject(self, fid: str, by: str) -> None:
        """A rejection notice from a user: mark that file as rejected in the sender\'s conversation."""
        if not fid or not by:
            return
        hit = False
        for sess in list(self.accounts.sessions.values()):
            for conv, msgs in (sess["state"].get("messages") or {}).items():
                for m in msgs:
                    f = m.get("file") or {}
                    if str(f.get("fid") or "") != fid:
                        continue
                    if str(m.get("to") or "") != by:
                        continue
                    f["rejected"] = True
                    f["rejected_by"] = by
                    m["file"] = f
                    hit = True
            if hit:
                try:
                    self.accounts.write_state(sess["user_id"], sess["slot"],
                                              sess["state"],
                                              sess["identity"]["data_key"])
                except Exception as e:
                    self.log("file reject state persist failed", str(e))
                    pass
                break
        # Shards are kept, so shards can still be fetched if the peer revokes the rejection; "can never receive" is avoided.

    def _on_file_receipt(self, fid: str, by: str, status: str = "saved") -> None:
        """A file receipt acknowledgement from a user: mark that file as received/saved in the sender\'s conversation."""
        if not fid or not by:
            return
        if status not in ("received", "saved"):
            status = "saved"
        hit = False
        for sess in list(self.accounts.sessions.values()):
            for conv, msgs in (sess["state"].get("messages") or {}).items():
                for m in msgs:
                    f = m.get("file") or {}
                    if str(f.get("fid") or "") != fid:
                        continue
                    if str(m.get("to") or "") != by:
                        continue
                    # saved is the stronger state and must not be overwritten by a received acknowledgement.
                    if f.get("receipt") != "saved":
                        f["receipt"] = status
                    f["receipt_by"] = by
                    m["file"] = f
                    hit = True
            if hit:
                try:
                    self.accounts.write_state(sess["user_id"], sess["slot"],
                                              sess["state"],
                                              sess["identity"]["data_key"])
                except Exception as e:
                    self.log("file receipt state persist failed", str(e))
                    pass
                break

    def cancel_outgoing_file(self, sess: dict, fid: str, to: str) -> dict:
        """The sender withdraws a file that has not been received: mark it withdrawn locally and tell the receiver to drop pending shards.

        Only files still \"waiting for the peer to receive\" can be withdrawn; received, saved or rejected files
        cannot, so content the peer already has is never overwritten.
        """
        fid = str(fid or "").strip()
        if not fid or "/" in fid or "\\" in fid or fid.startswith("."):
            raise IdentityError("Bad file ID")
        ref = self.resolve_global_id(to)
        to_user, chain_id = ref["user_id"], ref["chain_id"]
        hit = False
        for msgs in (sess["state"].get("messages") or {}).values():
            for m in msgs:
                f = m.get("file") or {}
                if str(f.get("fid") or "") != fid:
                    continue
                if str(m.get("to") or "") != to_user:
                    continue
                if f.get("receipt") in ("received", "saved") or f.get("rejected") \
                        or f.get("cancelled") or f.get("receipt") == "cancelled":
                    raise IdentityError("This file can no longer be cancelled")
                f["cancelled"] = True
                f["receipt"] = "cancelled"
                m["file"] = f
                hit = True
        if not hit:
            raise IdentityError("File not found")
        self.accounts.write_state(sess["user_id"], sess["slot"], sess["state"],
                                  sess["identity"]["data_key"])
        try:
            msg = {"kind": "file_cancel", "fid": fid}
            env = self._build_envelope(sess, to_user, msg, chain_id=chain_id)
            self.node.broadcast_envelope(env)
        except Exception:
            pass
        self.node.drop_file(fid)
        return {"ok": True, "fid": fid}

    def _on_file_cancel(self, fid: str, by: str) -> None:
        """A withdrawal notice from the sender: clear pending local shards and mark the matching bubble as withdrawn."""
        if not fid or not by:
            return
        self.node.drop_file(fid)
        for sess in list(self.accounts.sessions.values()):
            hit = False
            for msgs in (sess["state"].get("messages") or {}).values():
                for m in msgs:
                    f = m.get("file") or {}
                    if str(f.get("fid") or "") != fid:
                        continue
                    if str(m.get("from") or "") != by:
                        continue
                    f["cancelled"] = True
                    f["receipt"] = "cancelled"
                    m["file"] = f
                    hit = True
            if hit:
                try:
                    self.accounts.write_state(sess["user_id"], sess["slot"],
                                              sess["state"],
                                              sess["identity"]["data_key"])
                except Exception as e:
                    self.log("file cancel state persist failed", str(e))

    # ---------------- On-chain asset shards (EXP / relationship ledger) ----------------
    # Chat messages in the state are bulky and only backed up in neighbour shards; here only "assets and relationships"
    # are compressed, sliced and put on-chain, keeping n-1 shards on-chain and the last one locally as a lead. No single shard
    # is enough to reconstruct (k-of-n), so even if the plaintext state is deleted on close, the on-chain shards refill it.
    # Only EXP and coins are kept; level is derived from EXP, and chat history and friendships follow the existing cleanup
    # rules (friendships are already on-chain and sync_from_chain restores them).
    ASSET_FIELDS = ("exp", "coins")
    ASSET_LEAD_KEEP = 8

    def _asset_lead_path(self, user_id: str, slot: int) -> str:
        safe = re.sub(r"[^A-Za-z0-9_\-]", "_", user_id)
        return os.path.join(self.accounts.state_dir, "leads",
                            f"{safe}.{int(slot)}.lead")

    def _asset_subset(self, state: dict) -> dict:
        out = {}
        for key in self.ASSET_FIELDS:
            if key in state:
                out[key] = state[key]
        return out

    @staticmethod
    def _normalize_asset_rows(rows: list) -> list:
        out, seen = [], set()
        for r in rows or []:
            if not isinstance(r, dict):
                continue
            blob = str(r.get("blob") or "")
            batch = str(r.get("batch") or "")
            if not blob or not batch:
                continue
            try:
                idx = int(r.get("idx") or 0)
            except (TypeError, ValueError):
                idx = 0
            key = (batch, idx)
            if key in seen:
                continue
            seen.add(key)
            try:
                k = int(r.get("k") or 0)
                n = int(r.get("n") or 0)
            except (TypeError, ValueError):
                k, n = 0, 0
            out.append({"batch": batch, "idx": idx, "k": k, "n": n,
                        "hash": str(r.get("hash") or ""), "blob": blob})
        return out

    def _read_asset_lead_file(self, user_id: str, slot: int) -> list:
        """Read the local lead file (possibly several shards). It is encrypted with the local master key so it cannot be swapped out."""
        path = self._asset_lead_path(user_id, slot)
        data = AR.load_json(self._key, path, b"asset_lead", None)
        try:
            rows = (data or {}).get("shares") or []
        except Exception:
            return []
        return self._normalize_asset_rows(rows)

    def _read_asset_leads(self, user_id: str, slot: int) -> list:
        """Merge and de-duplicate local lead shards and the lead embedded in the certificate; the certificate travels with export/import,
        so after a reinstall or local lead loss, importing the certificate still brings the lead back."""
        rows = self._read_asset_lead_file(user_id, slot)
        try:
            cert_rows = self.accounts.read_cert_asset_leads(user_id, slot)
        except Exception:
            cert_rows = []
        return self._normalize_asset_rows(rows + cert_rows)

    def _write_asset_leads(self, user_id: str, slot: int, rows: list) -> None:
        path = self._asset_lead_path(user_id, slot)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            AR.save_json(self._key, path, b"asset_lead",
                         {"updated": int(time.time()), "shares": rows})
        except Exception as e:
            self.log("asset lead write failed", e)
        try:
            self.accounts.write_cert_asset_leads(user_id, slot, rows)
        except Exception as e:
            self.log("asset lead embed into cert failed", e)

    def _drop_asset_leads(self, user_id: str, slot: int) -> None:
        try:
            path = self._asset_lead_path(user_id, slot)
            if os.path.exists(path):
                os.remove(path)
        except Exception:
            pass
        try:
            self.accounts.drop_cert_asset_leads(user_id, slot)
        except Exception:
            pass

    def _chain_coin_balance(self, user_id: str) -> Optional[float]:
        try:
            return float((self.chain.state.get("coin_balances") or {})
                         .get(user_id, 0) or 0)
        except Exception:
            return None

    # ---------------- On-chain settlement of online earnings ----------------
    # Coins from online time, EXP conversion and node rewards used to live only in local state and reset to zero on restore.
    # Here the "unsettled" balance is packed into one coin_reward transaction per period (60 minutes by default),
    # recoverable from coin_balances on restore; each period is settled once and replays are ignored.
    def _settle_coin_reward_for_sess(self, sess: dict, force: bool = False) -> dict:
        st = self.settings()
        if not st["allow_coins"] or not st.get("coin_reward_onchain", True):
            return {"settled": 0.0}
        if int(sess.get("slot", 1)) != 1:
            return {"settled": 0.0}
        period_minutes = int(st.get("coin_reward_period_minutes", 60) or 0)
        if period_minutes <= 0:
            return {"settled": 0.0}
        state = sess["state"]
        pending = float(state.get("_unsettled_coins", 0) or 0)
        if pending <= 0.009:
            return {"settled": 0.0}
        now = int(time.time())
        period = now // (period_minutes * 60)
        last = int(state.get("_last_reward_period", 0) or 0)
        if not force and period <= last:
            return {"settled": 0.0}
        amount = round(pending, 4)
        cap = float(st.get("coin_reward_max_per_period", 0) or 0)
        if cap > 0:
            amount = round(min(amount, cap), 4)
        if amount <= 0:
            return {"settled": 0.0}
        uid = str(sess["user_id"])
        tx = make_tx("coin_reward", uid,
                     {"to": uid, "amount": amount, "period": period,
                      "node": str(getattr(self.node, "node_id", "") or "")},
                     sess["identity"]["ed_seed"], slot=1, ts=now)
        balance_before = float(self._chain_coin_balance(uid) or 0)
        if not self.chain.add_tx(tx):
            self.log(f"Coin reward rejected {uid} amount={amount}")
            return {"settled": 0.0}
        self.chain.mine()
        try:
            self.node.broadcast_tx(tx)
        except Exception:
            pass
        credited = round(float(self._chain_coin_balance(uid) or 0) - balance_before, 4)
        if credited <= 0:
            # The period is already recorded on-chain (replay blocked): advance the period watermark without deducting the balance again
            state["_last_reward_period"] = period
            return {"settled": 0.0}
        state["_unsettled_coins"] = round(max(0.0, pending - credited), 4)
        state["_last_reward_period"] = period
        try:
            self.accounts.write_state(uid, sess["slot"], state,
                                      sess["identity"]["data_key"])
        except Exception as e:
            self.log("coin reward state persist failed", uid, str(e))
            pass
        self.log(f"Coin reward settled {uid} +{credited} (period {period})")
        return {"settled": credited}

    def settle_coin_rewards(self, force: bool = False) -> dict:
        total = 0.0
        count = 0
        for sess in list(self.accounts.sessions.values()):
            try:
                got = self._settle_coin_reward_for_sess(sess, force=force)
            except Exception as e:
                self.log("Coin reward settle error", e)
                continue
            if got.get("settled"):
                total += float(got["settled"])
                count += 1
        return {"settled": round(total, 4), "count": count}

    def backup_assets_to_chain(self, sess: dict) -> dict:
        """Compress, encrypt and slice assets and relationships: the first shards go on-chain and the last stays local as the lead."""
        st = self.settings()
        if not st.get("asset_backup_enabled", True):
            return {"ok": False, "reason": "disabled"}
        n = max(3, int(st.get("asset_backup_pieces", 5) or 5))
        k = max(2, min(int(st.get("asset_backup_threshold", 3) or 3), n - 1))
        chain_pieces = max(k, min(int(st.get("asset_backup_chain_pieces", n - 1) or (n - 1)),
                                 n - 1))
        uid, slot = sess["user_id"], int(sess["slot"])
        dk = sess["identity"]["data_key"]
        assets = self._asset_subset(sess["state"])
        raw = zlib.compress(json.dumps(assets, ensure_ascii=False,
                                       sort_keys=True).encode(), 9)
        now = int(time.time())
        # Batch numbers carry milliseconds so two backups within the same second still order correctly
        batch = f"{uid}:{slot}:{int(time.time() * 1000)}:{sha256(raw).hex()[:10]}"
        cipher = aead_encrypt(dk, raw, f"asset|{uid}|{slot}|{batch}".encode())
        digest = sha256(cipher).hex()
        shares = split_bytes(cipher, n, k)
        written = 0
        for idx, blob in shares[:chain_pieces]:
            tx = make_tx("shard_blob", uid,
                         {"slot": slot, "batch": batch, "idx": idx, "k": k, "n": n,
                          "hash": digest, "created": now, "blob": b64e(blob)},
                         sess["identity"]["ed_seed"], slot=slot)
            if self.chain.add_tx(tx):
                written += 1
            try:
                self.node.broadcast_tx(tx)
            except Exception:
                pass
        if written:
            self.chain.mine()
        kept = [{"batch": batch, "idx": idx, "k": k, "n": n,
                 "hash": digest, "blob": b64e(blob)}
                for idx, blob in shares[chain_pieces:]]
        self._write_asset_leads(uid, slot, kept)
        self.log(f"Asset shards {uid} slot{slot}: {written} on-chain, "
                 f"{len(kept)} lead kept, {len(cipher)} bytes (k={k}/{n})")
        return {"ok": written > 0, "batch": batch, "chain_pieces": written,
                "lead_pieces": len(kept), "k": k, "n": n,
                "bytes": len(cipher), "created": now}

    def recover_assets_from_chain(self, user_id: str, slot: int,
                                  data_key: bytes) -> Optional[dict]:
        """Merge an asset snapshot from on-chain shards plus the local lead, trying batches newest first."""
        rows = self.chain.shard_blobs(user_id, slot)
        leads = [r for r in self._read_asset_leads(user_id, slot) if r.get("blob")]
        buckets: Dict[str, list] = {}
        for r in rows:
            if r.get("batch") and r.get("blob"):
                buckets.setdefault(r["batch"], []).append(r)
        for r in leads:
            if r.get("batch"):
                buckets.setdefault(r["batch"], []).append(r)
        if not buckets:
            return None
        def _batch_seq(b: str) -> int:
            try:
                return int(str(b).split(":")[2])
            except (IndexError, ValueError):
                return 0
        order = sorted(buckets, key=_batch_seq, reverse=True)
        for batch in order:
            group = buckets[batch]
            k = max(int(r.get("k") or 0) for r in group)
            digest = next((r.get("hash") for r in group if r.get("hash")), "")
            if k < 2 or not digest:
                continue
            seen, shares = set(), []
            for r in group:
                idx = int(r.get("idx") or 0)
                if idx < 1 or idx in seen:
                    continue
                try:
                    blob = b64d(r["blob"])
                except Exception:
                    continue
                # A single shard is not verified on its own (the digest covers the whole ciphertext); the merged ciphertext is verified,
                # so any bad shard makes the merge mismatch the digest and is discarded.
                seen.add(idx)
                shares.append((idx, blob))
            if len(shares) < k:
                continue
            try:
                cipher = combine(shares[:k])
                if sha256(cipher).hex() != digest:
                    continue
                plain = aead_decrypt(data_key, cipher,
                                     f"asset|{user_id}|{slot}|{batch}".encode())
                assets = json.loads(zlib.decompress(plain).decode())
            except Exception as e:
                self.log("Asset recovery failed", batch, e)
                continue
            self.log(f"Assets recovered {user_id} slot{slot} batch {batch} "
                     f"from {len(shares)}/{k} shards")
            return {"assets": assets if isinstance(assets, dict) else {},
                    "batch": batch, "pieces": len(shares), "k": k}
        return None

    def _maybe_backup_assets(self) -> None:
        """Throttled periodic backup: when assets changed and the minimum interval passed, or every 6 hours as a fallback."""
        st = self.settings()
        if not st.get("asset_backup_enabled", True):
            return
        try:
            interval = float(st.get("asset_backup_min_interval", 600) or 600)
        except (TypeError, ValueError):
            interval = 600.0
        now = time.time()
        for sess in list(self.accounts.sessions.values()):
            uid = sess.get("user_id")
            if not uid or not sess.get("state"):
                continue
            try:
                sig = (round(float(sess["state"].get("exp") or 0), 3),
                       round(float(sess["state"].get("coins") or 0), 3))
            except Exception:
                continue
            last = float(self._asset_last.get(uid, 0) or 0)
            changed = sig != self._asset_sig.get(uid)
            if (not changed and now - last < 6 * 3600) or now - last < interval:
                continue
            try:
                res = self.backup_assets_to_chain(sess)
                if res.get("ok"):
                    self._asset_sig[uid] = sig
                    self._asset_last[uid] = now
            except Exception as e:
                self.log("asset backup failed", e)

    def merge_assets_into_state(self, user_id: str, slot: int, state: dict,
                                data_key: bytes) -> dict:
        """On sign-in, raise the local EXP to the higher on-chain ledger value; coins are untouched (claims are the source of truth)."""
        found = self.recover_assets_from_chain(user_id, slot, data_key)
        if not found:
            return state
        payload = found.get("assets") or {}
        try:
            rec_exp = float(payload.get("exp") or 0)
        except (TypeError, ValueError):
            rec_exp = 0.0
        try:
            cur_exp = float(state.get("exp") or 0)
        except (TypeError, ValueError):
            cur_exp = 0.0
        if rec_exp > cur_exp + 0.001:
            state["exp"] = rec_exp
            self.log(f"Exp restored {user_id} slot{slot}: {cur_exp} -> {rec_exp} "
                     f"(batch {found.get('batch')})")
        return state

    def asset_backup_status(self) -> dict:
        """Display data: batch, shard count and time of the last on-chain asset backup."""
        out = []
        for sess in list(self.accounts.sessions.values()):
            uid, slot = sess["user_id"], int(sess["slot"])
            rows = self.chain.shard_blobs(uid, slot)
            buckets: Dict[str, list] = {}
            for r in rows:
                if r.get("batch"):
                    buckets.setdefault(r["batch"], []).append(r)
            def _seq(b: str) -> int:
                try:
                    return int(str(b).split(":")[2])
                except (IndexError, ValueError):
                    return 0
            last = max(buckets, key=_seq) if buckets else ""
            leads = [r for r in self._read_asset_leads(uid, slot) if r.get("batch") == last]
            out.append({
                "user_id": uid, "slot": slot, "enabled": bool(
                    self.settings().get("asset_backup_enabled", True)),
                "batch": last,
                "chain_pieces": len(buckets.get(last, [])),
                "lead_pieces": len(leads),
                "k": int((buckets.get(last) or [{}])[0].get("k") or 0),
                "n": int((buckets.get(last) or [{}])[0].get("n") or 0),
                "last_ts": int((buckets.get(last) or [{}])[0].get("ts") or 0),
            })
        return {"items": out,
                "pieces": self.settings().get("asset_backup_pieces"),
                "threshold": self.settings().get("asset_backup_threshold")}

    # ---------------- Shamir shard hosting ----------------
    def replicate_state(self, sess: dict) -> dict:
        st = self.settings()
        k, n = int(st["shard_k"]), int(st["shard_n"])
        plain = json.dumps(sess["state"], ensure_ascii=False).encode()
        cipher = aead_encrypt(sess["identity"]["data_key"], plain,
                              f"shard|{sess['user_id']}|{sess['slot']}".encode())
        digest = sha256(cipher).hex()
        mode = self._node_prefs.get("shard_host_mode", "auto")
        choices = (self._node_prefs.get("shard_host_choices", []) or []
                   if mode == "manual" else [])
        peers = self.node.select_shard_hosts(n, choices)[:n]
        shares = split_bytes(cipher, n, k)
        share_map = {}
        for i, (x, blob) in enumerate(shares):
            key = peers[i] if i < len(peers) else f"self:{i}"
            share_map[key] = blob
        shard_id = f"{sess['user_id']}:{sess['slot']}:{digest[:12]}"
        placed = self.node.distribute_shards(shard_id, share_map)
        self._shard_state[sess["user_id"]] = {
            "shard_id": shard_id, "hash": digest,
            "holders": placed, "k": k, "n": n,
            "size": len(cipher), "created": int(time.time()),
            "updated": int(time.time()),
        }
        tx = make_tx("shard_anchor", sess["user_id"],
                     {"slot": sess["slot"], "k": k, "n": n,
                      "hash": digest, "holders": list(placed.keys()),
                      "size": len(cipher), "created": int(time.time())},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        if self.chain.add_tx(tx):
            self.chain.mine()
            self.node.broadcast_tx(tx)
        self.log(f"Shard hosting completed {sess['user_id']} slot{sess['slot']}: "
                 f"{len(placed)} shards (k={k}/{n}), {len(cipher)} bytes")
        return {"shard_id": shard_id, "holders": list(placed.keys()), "k": k,
                "n": n, "size": len(cipher)}

    def recover_shards(self, user_id: str, slot: int, data_key: bytes) -> Optional[dict]:
        # Look for neighbour shards first with the old rule: a normal sign-out (without destroying remote shards) can restore full state.
        state = self._recover_from_neighbor_shards(user_id, slot, data_key)
        if state:
            return state
        # When neighbour shards are unavailable (destroyed on close/exit, or never hosted), fall back to the on-chain asset ledger:
        # it holds only EXP and coins, no chat history, so old messages never come back.
        return self._state_from_asset_ledger(user_id, slot, data_key)

    def _state_from_asset_ledger(self, user_id: str, slot: int,
                                 data_key: bytes) -> Optional[dict]:
        # Fallback when neighbour shards cannot be fetched: on-chain asset shards + the local lead. It holds only EXP and coins,
        # no chat history, so assets come back after a close-cleanup without old messages flowing back.
        assets = self.recover_assets_from_chain(user_id, slot, data_key)
        if assets:
            user = self.chain.registry.get(user_id) or {}
            nick = (user.get("profile") or {}).get("nickname", "")
            state = default_state(user_id, slot, nick)
            payload = assets.get("assets") or {}
            try:
                state["exp"] = float(payload.get("exp") or 0)
            except (TypeError, ValueError):
                state["exp"] = 0.0
            # Coins follow the on-chain ledger, not the old snapshot, to avoid double counting against settlement flows.
            # The on-chain ledger only accumulates transfers and does not record earlier EXP/coin grants, so it can go negative;
            # keep the balance at or above 0 so a restore never shows a negative value.
            bal = self._chain_coin_balance(user_id)
            bal = max(0.0, float(bal)) if bal is not None else None
            state["coins"] = bal if bal is not None else max(0.0, float(payload.get("coins") or 0))
            # The on-chain balance already includes every settled transfer (including those received while offline), so on restore they
            # must be marked claimed, otherwise the 10-second auto-claim counts them again and the balance doubles.
            state["claimed_coin_txs"] = [
                str(x.get("hash") or "") for x in
                (self.chain.state.get("coin_ledger") or [])
                if x.get("to") == user_id and x.get("hash")
            ][-5000:]
            # Chat history, friends and groups are never restored from the ledger: messages stay empty and friends come back from on-chain relations.
            state["messages"] = {}
            state.setdefault("prefs", {"clear_on_logout": True})
            return state

        return None

    def _recover_from_neighbor_shards(self, user_id: str, slot: int,
                                      data_key: bytes) -> Optional[dict]:
        anchors = [a for a in self.chain.state.get("anchors", {}).get(user_id, [])
                   if int(a.get("slot", 1)) == slot]
        if not anchors:
            return None
        anchor = anchors[-1]
        sid_base = f"{user_id}:{slot}:{anchor['hash'][:12]}"
        shares = []
        holders = list(anchor.get("holders", []))
        for holder in holders:
            sid = f"{sid_base}#{holder}"
            blob = self.node.fetch_shard(sid)
            if blob:
                shares.append((holders.index(holder) + 1, blob))
            if len(shares) >= int(anchor["k"]):
                break
        if len(shares) < int(anchor["k"]):
            self.log(f"Insufficient shards {len(shares)}/{anchor['k']}; cannot recover")
            return None
        try:
            cipher = combine(shares)
            if sha256(cipher).hex() != anchor["hash"]:
                self.log("Shard hash verification failed")
                return None
            plain = aead_decrypt(data_key, cipher,
                                 f"shard|{user_id}|{slot}".encode())
            state = json.loads(plain.decode())
            self.log(f"Recovered {user_id} from {len(shares)} neighbor shards")
            return state
        except Exception as e:
            self.log("Recovery failed", e)
            return None

    # ---------------- Encrypted state backup bundle ----------------
    def export_state_backup(self, sess: dict, password: str) -> bytes:
        """Encrypt the identity certificate, the full chain snapshot and this device\'s chat state as one bundle and export it to the user\'s storage."""
        return self.accounts.export_state_bundle(sess, password, self.network_id)

    def import_state_backup(self, data: bytes, password: str) -> dict:
        """Decrypt a backup bundle: write the certificate, restore the empty chain snapshot and hold the chat state for this sign-in\'s slot."""
        return self.accounts.import_state_bundle(data, password)

    # ---------------- On-chain reputation ----------------
    def rep_snapshot(self) -> dict:
        """Snapshot of the raw hosting factors observed locally (count / duration / challenges / service volume)."""
        stats = self.node.storage_stats()
        with self._node_stats_lock:
            uptime = int(self._node_stats.get("uptime_seconds", 0) or 0)
        return {
            "shards_stored": int(stats.get("shards_stored", 0) or 0),
            "shard_puts": int(stats.get("shard_puts", 0) or 0),
            "shard_gets": int(stats.get("shard_gets", 0) or 0),
            "uptime_seconds": uptime,
            "challenges_passed": int(stats.get("challenges_passed", 0) or 0),
            "challenges_failed": int(stats.get("challenges_failed", 0) or 0),
            "served_bytes": int(stats.get("served_bytes", 0) or 0),
        }

    def rep_view(self, target: str = "", viewer: str = "") -> dict:
        target = str(target or "").strip() or (viewer or "")
        view = REP.compute(target, self.chain.state, self.chain.registry)
        if viewer:
            endors = (self.chain.state.get("endorsements") or {}).get(target, {})
            view["i_endorsed"] = viewer in endors
        return view

    def publish_reputation(self, sess: dict) -> dict:
        """Sign and announce the local hosting-factor snapshot to the main chain."""
        owner = sess["user_id"]
        factors = self.rep_snapshot()
        tx = make_tx("rep_announce", owner,
                     {"factors": factors, "node": self.node.node_id},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        if not self.chain.add_tx(tx):
            raise IdentityError("Reputation announcement transaction was rejected")
        self.node.broadcast_tx(tx)
        return self.rep_view(owner, owner)

    def endorse_user(self, sess: dict, target: str, active: bool = True) -> dict:
        """Adopt / revoke adoption of an account (on-chain record, verifiable network-wide)."""
        owner = sess["user_id"]
        target = str(target or "").strip()
        if not target:
            raise IdentityError("Select a user to endorse")
        if target == owner:
            raise IdentityError("You cannot endorse yourself")
        other = self.chain.registry.get(target)
        if not other or other.get("revoked"):
            raise IdentityError("The target user is not available")
        if active and not self.is_online(target):
            raise IdentityError("Offline users cannot be endorsed")
        tx = make_tx("endorse", owner, {"target": target, "active": bool(active)},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        if not self.chain.add_tx(tx):
            raise IdentityError("Endorsement transaction was rejected")
        self.node.broadcast_tx(tx)
        return self.rep_view(target, owner)

    def _maybe_auto_announce(self) -> None:
        """Online sessions auto-announce the local hosting-factor snapshot every 5 minutes."""
        sess = next(iter(self.accounts.sessions.values()), None)
        if not sess:
            return
        owner = sess["user_id"]
        announce = (self.chain.state.get("rep") or {}).get(owner) or {}
        if time.time() - int(announce.get("ts", 0) or 0) < 300:
            return
        try:
            self.publish_reputation(sess)
        except Exception as e:
            self.log("Auto reputation announce failed", e)

    # ---------------- Friends / groups ----------------
    def friend_request(self, sess: dict, to: str) -> dict:
        if self.is_admin(sess["user_id"]):
            raise IdentityError("System accounts cannot use friend features")
        ref = self.resolve_global_id(to)
        to, chain_id = ref["user_id"], ref["chain_id"]
        peer_key = self._peer_key(to, chain_id)
        if to == sess["user_id"]:
            raise IdentityError("You cannot add yourself as a friend")
        if self.is_admin(to):
            raise IdentityError("User does not exist")
        if self._is_external_net(chain_id):
            if not self.peer_identity(to, chain_id):
                self.request_gcard(to, chain_id)
                raise IdentityError("Syncing that user\'s identity public key; please retry shortly")
            env = self._build_envelope(sess, to, {"kind": "friend_req"},
                                       chain_id=chain_id)
            self.node.broadcast_envelope(env, to_network=chain_id)
            sess["state"].setdefault("outgoing_requests", {})[peer_key] = {
                "ts": int(time.time())}
            self._save_session_state(sess)
            return {"ok": True, "to": ref["global_id"], "cross": True}
        if to not in self.chain.registry and to not in self.remote_identities:
            try:
                self.request_userdir(force=True)
            except Exception:
                pass
            raise IdentityError("Syncing that user\'s identity public key; please retry shortly")
        tx = make_tx("friend_req", sess["user_id"], {"to": to},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        self.chain.add_tx(tx)
        # The block broadcast in the block callback is now a non-blocking direct send, so the HTTP thread never waits on the send lock;
        # local chain state still syncs on this thread, and blocks rely on the MQTT relay and peer block fill as a fallback.
        block = self.chain.mine(notify=False)
        self._on_chain()
        if block:
            self.node.broadcast_block(block, nonblocking=True)
        self.node.broadcast_tx(tx, nonblocking=True)
        sess["state"].setdefault("outgoing_requests", {})[to] = {
            "ts": int(time.time())}
        self._save_session_state(sess)
        self._send_friend_control(sess, to, "friend_req")
        return {"ok": True, "to": ref["global_id"]}

    def friend_accept(self, sess: dict, to: str) -> dict:
        if self.is_admin(sess["user_id"]):
            raise IdentityError("User does not exist")
        ref = self.resolve_global_id(to)
        to, chain_id = ref["user_id"], ref["chain_id"]
        if self.is_admin(to):
            raise IdentityError("User does not exist")
        peer_key = self._peer_key(to, chain_id)
        if self._is_external_net(chain_id):
            if not self.peer_identity(to, chain_id):
                self.request_gcard(to, chain_id)
                raise IdentityError("Syncing that user\'s identity public key; please retry shortly")
            env = self._build_envelope(sess, to, {"kind": "friend_acc"},
                                       chain_id=chain_id)
            self.node.broadcast_envelope(env, to_network=chain_id)
            sess["state"].setdefault("friends", {})[peer_key] = {
                "since": int(time.time())}
            sess["state"].setdefault("requests", {}).pop(to, None)
            sess["state"].setdefault("requests", {}).pop(peer_key, None)
            sess["state"].setdefault("outgoing_requests", {}).pop(to, None)
            sess["state"].setdefault("outgoing_requests", {}).pop(peer_key, None)
            self._save_session_state(sess)
            return {"ok": True, "to": ref["global_id"], "cross": True}
        tx = make_tx("friend_acc", sess["user_id"], {"to": to},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        self.chain.add_tx(tx)
        block = self.chain.mine(notify=False)
        self._on_chain()
        if block:
            self.node.broadcast_block(block, nonblocking=True)
        self.node.broadcast_tx(tx, nonblocking=True)
        sess["state"].setdefault("friends", {})[to] = {"since": int(time.time())}
        sess["state"].setdefault("requests", {}).pop(to, None)
        sess["state"].setdefault("outgoing_requests", {}).pop(to, None)
        self._save_session_state(sess)
        self._send_friend_control(sess, to, "friend_acc")
        return {"ok": True, "to": ref["global_id"]}

    def friend_remove(self, sess: dict, to: str) -> dict:
        if self.is_admin(sess["user_id"]):
            raise IdentityError("User does not exist")
        ref = self.resolve_global_id(to)
        to, chain_id = ref["user_id"], ref["chain_id"]
        if self.is_admin(to):
            raise IdentityError("User does not exist")
        peer_key = self._peer_key(to, chain_id)
        if self._is_external_net(chain_id):
            if self.peer_identity(to, chain_id):
                env = self._build_envelope(sess, to, {"kind": "friend_del"},
                                           chain_id=chain_id)
                self.node.broadcast_envelope(env, to_network=chain_id)
            sess["state"].get("friends", {}).pop(peer_key, None)
            sess["state"].get("requests", {}).pop(peer_key, None)
            sess["state"].get("outgoing_requests", {}).pop(peer_key, None)
            self._save_session_state(sess)
            return {"ok": True, "to": ref["global_id"], "cross": True}
        tx = make_tx("friend_del", sess["user_id"], {"to": to},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        self.chain.add_tx(tx)
        block = self.chain.mine(notify=False)
        self._on_chain()
        if block:
            self.node.broadcast_block(block, nonblocking=True)
        self.node.broadcast_tx(tx, nonblocking=True)
        sess["state"].get("friends", {}).pop(to, None)
        sess["state"].get("requests", {}).pop(to, None)
        sess["state"].get("outgoing_requests", {}).pop(to, None)
        self._save_session_state(sess)
        self._send_friend_control(sess, to, "friend_del")
        return {"ok": True, "to": ref["global_id"]}

    def block_user(self, sess: dict, to: str) -> dict:
        if self.is_admin(sess["user_id"]) or self.is_admin(to):
            raise IdentityError("User does not exist")
        tx = make_tx("block", sess["user_id"], {"target": to},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        self.chain.add_tx(tx)
        self.chain.mine()
        self.node.broadcast_tx(tx)
        st = sess["state"]
        if to not in st.setdefault("blocked", []):
            st["blocked"].append(to)
        st.get("friends", {}).pop(to, None)
        return {"ok": True}

    def unblock_user(self, sess: dict, to: str) -> dict:
        if self.is_admin(sess["user_id"]) or self.is_admin(to):
            raise IdentityError("User does not exist")
        tx = make_tx("unblock", sess["user_id"], {"target": to},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        self.chain.add_tx(tx)
        self.chain.mine()
        self.node.broadcast_tx(tx)
        st = sess["state"]
        if to in st.get("blocked", []):
            st["blocked"].remove(to)
        return {"ok": True}

    def create_group(self, sess: dict, name: str, members: List[str]) -> dict:
        if self.is_admin(sess["user_id"]):
            raise IdentityError("System accounts cannot join group chats")
        if not isinstance(members, list):
            raise IdentityError("Members must be a list")
        members = [str(m) for m in members]
        if any(self.is_admin(m) for m in members):
            raise IdentityError("User does not exist")
        if not self.settings()["allow_group"]:
            raise IdentityError("Group chat is currently disabled")
        gid = "g" + secrets.token_hex(6)
        members = sorted(set(members + [sess["user_id"]]))
        tx = make_tx("group_create", sess["user_id"],
                     {"gid": gid, "name": name, "members": members},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        self.chain.add_tx(tx)
        self.chain.mine()
        self.node.broadcast_tx(tx)
        sess["state"].setdefault("groups", {})[gid] = {
            "name": name, "members": members, "owner": sess["user_id"], "topic": ""}
        return {"gid": gid}

    def delete_group(self, sess: dict, gid: str) -> dict:
        """Delete a local group: remove it from the local list, its local messages and the unread badge.

        Local only: no on-chain transaction, no change to other members\' data; the on-chain group_create
        record remains, so the gid is recorded in local groups_hidden and sync_from_chain will not
        bring it back on sign-in. Later messages from its members are dropped as a hidden group.
        """
        gid = str(gid or "").strip()
        state = sess["state"]
        local = state.get("groups", {}).get(gid)
        on_chain = self.chain.state.get("groups", {}).get(gid)
        if not local and not on_chain:
            raise IdentityError("Group does not exist")
        state.get("groups", {}).pop(gid, None)
        state.get("messages", {}).pop(gid, None)
        state.get("unread", {}).pop(gid, None)
        hidden = state.setdefault("groups_hidden", [])
        if gid not in hidden:
            hidden.append(gid)
        self.accounts.write_state(sess["user_id"], sess["slot"], state,
                                  sess["identity"]["data_key"])
        return {"ok": True, "gid": gid}

    def disband_group(self, sess: dict, gid: str) -> dict:
        """Group owner disbands the group: writes an on-chain group_disband transaction, so all members lose it after syncing.

        Different from delete_group: delete_group is local only; disband_group is network-wide, and after
        disbanding every member removes it on the next sync and nobody can post to it again.

        Safety gate: only new nodes understand the disband transaction. The administrator must upgrade every node first,
        then enable ``group_disband_enabled`` in the console settings; while it is off this refuses outright,
        so old nodes cannot fork over an unverifiable transaction.
        """
        gid = str(gid or "").strip()
        if not gid:
            raise IdentityError("Bad group")
        if not self.settings().get("group_disband_enabled"):
            raise IdentityError("Group disband is not enabled on this network yet")
        group = self.chain.state.get("groups", {}).get(gid)
        if not group:
            raise IdentityError("Group does not exist")
        if group.get("disbanded"):
            raise IdentityError("This group has already been disbanded")
        if str(group.get("owner") or "") != str(sess["user_id"]):
            raise IdentityError("Only the group owner can disband this group")
        tx = make_tx("group_disband", sess["user_id"], {"gid": gid},
                     sess["identity"]["ed_seed"], slot=sess["slot"])
        self.chain.add_tx(tx)
        self.chain.mine()
        self.node.broadcast_tx(tx)
        # Effective locally at once: remove the group, its local messages and unread counts, and record it in groups_hidden
        # so the old on-chain group_create record cannot bring it back on the next sync.
        state = sess["state"]
        state.get("groups", {}).pop(gid, None)
        state.get("messages", {}).pop(gid, None)
        state.get("unread", {}).pop(gid, None)
        hidden = state.setdefault("groups_hidden", [])
        if gid not in hidden:
            hidden.append(gid)
        self.accounts.write_state(sess["user_id"], sess["slot"], state,
                                  sess["identity"]["data_key"])
        return {"ok": True, "gid": gid, "disbanded": True}

    # ---------------- User view ----------------
    def mark_conversation_read(self, sess: dict, conv: str) -> dict:
        """Clear the unread badge of a conversation and persist it immediately."""
        conv = str(conv or "")
        state = sess["state"]
        unread = state.setdefault("unread", {})
        if conv:
            unread[conv] = 0
        self.accounts.write_state(sess["user_id"], sess["slot"], state,
                                  sess["identity"]["data_key"])
        return {"ok": True, "conv": conv, "unread": int(unread.get(conv, 0) or 0)}

    def clear_conversation(self, sess: dict, conv: str) -> dict:
        """Clear screen: wipe only this device\'s message records and unread badge for the current conversation.

        Nothing is sent to the peer, no on-chain data changes, and local file shards and saved state are kept;
        the peer\'s records and the local download state stay unchanged.
        """
        conv = str(conv or "")
        if not conv:
            raise IdentityError("Bad conversation")
        state = sess["state"]
        state.setdefault("messages", {}).pop(conv, None)
        unread = state.setdefault("unread", {})
        unread[conv] = 0
        # Also purge pending envelopes for that conversation from the offline mailbox; otherwise the next
        # drain_mailbox poll delivers them again and "old messages flow back after clearing".
        peer = conv.split(":", 1)[1] if ":" in conv and not conv.startswith("g") else conv
        # Record a conversation-level clear watermark: envelopes that arrived before clearing are dropped even if a relay loops them back.
        if peer and not conv.startswith("g"):
            try:
                self.node.mark_wipe("c", sess["user_id"], peer)
            except Exception:
                pass
        box = getattr(self.node, "mailbox", None)
        if isinstance(box, dict) and peer:
            for key, items in list(box.items()):
                kept = [e for e in items
                        if e.get("from") != peer and e.get("to") != peer]
                if len(kept) != len(items):
                    box[key] = kept[-200:]
            try:
                self.node.save_mailbox()
            except Exception as e:
                self.log("mailbox persist failed after clear", str(e))
                pass
        self.accounts.write_state(sess["user_id"], sess["slot"], state,
                                  sess["identity"]["data_key"])
        return {"ok": True, "conv": conv}

    def display_peer(self, key: str) -> dict:
        """Display for friends/requests/conversations: local chain first, cross-network uses the card nickname."""
        base, net = self._split_ref(key)
        if self._is_external_net(net):
            rec = self.cross_identities.get(self._gcard_key(base, net)) or {}
            return {"user_id": key,
                    "nickname": rec.get("nickname") or base,
                    "avatar": "◈", "online": bool(self.gcard_for(base, net))}
        u = self.chain.registry.get(base, {})
        return {"user_id": key,
                "nickname": (u.get("profile") or {}).get("nickname") or base,
                "avatar": (u.get("profile") or {}).get("avatar") or "◈",
                "online": self.is_online(base)}

    def state_view(self, sess: Optional[dict]) -> dict:
        st = self.settings()
        if not sess:
            return {"settings": self.public_settings()}
        state = sess["state"]
        lv = level_progress(float(state.get("exp", 0)), int(st["level_base_exp"]),
                            float(st["level_growth"]))
        viewer_admin = self.is_admin(sess["user_id"])
        friends = []
        for uid, meta in state.get("friends", {}).items():
            if not viewer_admin and self.is_admin(self._split_ref(uid)[0]):
                continue
            d = self.display_peer(uid)
            d["since"] = meta.get("since", 0)
            friends.append(d)
        blocked = []
        for uid in state.get("blocked", []):
            if not viewer_admin and self.is_admin(self._split_ref(uid)[0]):
                continue
            blocked.append({"user_id": uid,
                            "nickname": self.display_peer(uid)["nickname"]})
        groups = []
        visible_groups = set()
        hidden_groups = set(state.get("groups_hidden") or [])
        for gid, g in state.get("groups", {}).items():
            if gid in hidden_groups:
                continue
            if self.chain.state.get("groups", {}).get(gid, {}).get("disbanded"):
                continue
            members = list(g.get("members", []))
            if not viewer_admin and any(self.is_admin(m) for m in members):
                continue
            visible_groups.add(gid)
            groups.append({"gid": gid, "name": g["name"], "members": members,
                           "owner": g["owner"]})
        requests = []
        for uid in state.get("requests", {}):
            if not viewer_admin and self.is_admin(self._split_ref(uid)[0]):
                continue
            d = self.display_peer(uid)
            requests.append({"user_id": uid, "nickname": d["nickname"],
                             "accepted": uid in state.get("friends", {})})
        outgoing_requests = []
        for uid, meta in state.get("outgoing_requests", {}).items():
            if not viewer_admin and self.is_admin(self._split_ref(uid)[0]):
                continue
            d = self.display_peer(uid)
            outgoing_requests.append({
                "user_id": uid, "nickname": d["nickname"],
                "ts": int((meta or {}).get("ts") or 0),
                "accepted": uid in state.get("friends", {})})
        convs = []
        for conv, msgs in state.get("messages", {}).items():
            if not msgs:
                continue
            if conv.startswith("g"):
                if conv not in visible_groups:
                    continue
            elif not viewer_admin and self.is_admin(conv):
                continue
            last = msgs[-1]
            if not viewer_admin and (self.is_admin(last.get("from", "")) or
                                     self.is_admin(last.get("to", ""))):
                visible = [m for m in msgs if not self.is_admin(m.get("from", ""))
                           and not self.is_admin(m.get("to", ""))]
                if not visible:
                    continue
                last = visible[-1]
            title = conv
            if conv.startswith("g"):
                title = state.get("groups", {}).get(conv, {}).get("name", conv)
            else:
                title = self.display_peer(conv)["nickname"]
            convs.append({"conv": conv, "title": title, "last": last.get("text", "")[:60],
                          "ts": last.get("ts", 0),
                          "unread": int((state.get("unread") or {}).get(conv, 0) or 0)})
        convs.sort(key=lambda x: -x["ts"])
        visible_messages = {}
        for conv, msgs in state.get("messages", {}).items():
            if not viewer_admin:
                if conv.startswith("g") and conv not in visible_groups:
                    continue
                if not conv.startswith("g") and self.is_admin(conv):
                    continue
                msgs = [m for m in msgs if not self.is_admin(m.get("from", ""))
                        and not self.is_admin(m.get("to", ""))]
            visible_messages[conv] = msgs
        return {
            "user_id": sess["user_id"], "slot": sess["slot"],
            "label": sess.get("label"), "role": self.chain.registry.get(
                sess["user_id"], {}).get("role", "user"),
            "profile": state.get("profile", {}),
            "friends": friends, "blocked": blocked, "groups": groups,
            "requests": requests, "outgoing_requests": outgoing_requests,
            "convs": convs,
            "coins": round(max(0.0, float(state.get("coins", 0))), 2),
            "coin_name": st["coin_name"],
            "exp": round(float(state.get("exp", 0)), 1),
            "level": lv, "online_seconds": state.get("online_seconds", 0),
            "prefs": dict(state.get("prefs") or {"clear_on_logout": True}),
            "messages": visible_messages,
            "files": {k: {"name": v.get("name"), "size": v.get("size"),
                          "chunks": v.get("chunks"),
                          "rejected": bool(v.get("rejected")),
                          "saved": bool(v.get("saved")),
                          "path": v.get("path") or "",
                          "received": sorted(v.get("received", []))}
                      for k, v in state.get("files", {}).items()},
            "settings": self.public_settings(),
        }

    def public_settings(self) -> dict:
        st = self.settings()
        return {
            "system_name": st["system_name"],
            "allow_group": st["allow_group"],
            "group_disband_enabled": bool(st.get("group_disband_enabled")),
            "allow_file": st["allow_file"],
            "allow_save_history": st["allow_save_history"],
            "allow_add_friend": st["allow_add_friend"],
            "allow_online_query": st["allow_online_query"],
            "allow_exp": st["allow_exp"],
            "allow_coins": st["allow_coins"],
            "allow_coin_trade": st["allow_coin_trade"],
            "allow_subchain": st["allow_subchain"],
            "subchain_free_count": st["subchain_free_count"],
            "subchain_extra_coins": st["subchain_extra_coins"],
            "subchain_extra_min_level": st["subchain_extra_min_level"],
            "coin_trade_min": st["coin_trade_min"],
            "coin_trade_max": st["coin_trade_max"],
            "coin_trade_min_level": st["coin_trade_min_level"],
            "max_passwords": st["max_passwords"],
            "require_cert": st["require_cert"],
            "test_mode": st["test_mode"],
            "ui_show_status": st["ui_show_status"],
            "ui_lang": st["ui_lang"],
            "max_file_mb": st["max_file_mb"],
            "file_chunk_kb": st["file_chunk_kb"],
            "nonfriend_msg_limit": st["nonfriend_msg_limit"],
            "nonfriend_msg_window_sec": st["nonfriend_msg_window_sec"],
            "coin_name": st["coin_name"],
            "exp_per_min_online": st["exp_per_min_online"],
            "exp_per_min_node": st["exp_per_min_node"],
            "coins_per_exp": st["coins_per_exp"],
            "coins_per_min_online": st["coins_per_min_online"],
            "shard_k": st["shard_k"],
            "shard_n": st["shard_n"],
            "node_storage_enabled": st["node_storage_enabled"],
            "node_max_storage_mb": st["node_max_storage_mb"],
            "node_exp_per_hour": st["node_exp_per_hour"],
            "node_coins_per_gb_hour": st["node_coins_per_gb_hour"],
            "node_coins_per_served_gb": st["node_coins_per_served_gb"],
            "ui_texts": st["ui_texts"],
            "ui_announcements": st["ui_announcements"],
            "ui_hidden": st["ui_hidden"],
            "allow_update_check": st.get("allow_update_check", True),
            "session_idle_sec": st["session_idle_sec"],
            "session_idle_exempt": self.idle_exempt_active(),
        }

    def idle_exempt_active(self) -> bool:
        """Whether this device is serving as a node / relay: while serving, sessions never expire for being idle (manual sign-out only).

        Criteria (any match exempts):
        1. Admin console / admin node (not a public client): it serves continuously, so the console is not kicked out for idling;
        2. The local relay has an announced address and the relay is on: it really is a forwarding hub.
        When the node network is off, or this device is neither an admin console nor an announcing relay, session_idle_sec still signs out.
        """
        try:
            if not bool(getattr(self.node, "running", False)):
                return False
            if self._node_prefs.get("network_enabled", True) is False:
                return False
            st = self.settings()
            if ED.IS_ADMIN_EDITION:
                return True
            relay_on = bool(st.get("relay_server_enabled", True))
            return bool(relay_on and self.node._relay_endpoint())
        except Exception:
            return False

    SESSION_ONLINE_TTL = 180  # Default online grace; the effective value comes from the console setting online_ttl_sec

    def online_ttl(self) -> int:
        """Online grace in seconds: adjustable in the console (online_ttl_sec), 180 by default."""
        try:
            v = int(self.settings().get("online_ttl_sec") or self.SESSION_ONLINE_TTL)
        except Exception:
            v = self.SESSION_ONLINE_TTL
        return max(30, min(3600, v))

    def is_session_online(self, sess: dict, now: float | None = None) -> bool:
        """Whether a local session counts as online.

        Only \"is the local process still renewing this session\" matters: the backend heartbeat refreshes alive_ts each round,
        so when the UI is backgrounded or WebView timers are throttled and front-end polling stalls, the session is still
        online as long as the process lives; it goes offline only when the process exits or idle TTL destroys it.
        When alive_ts is missing it falls back to last_active, for sessions created before the upgrade.
        """
        now = time.time() if now is None else now
        ts = max(int(sess.get("alive_ts") or 0), int(sess.get("last_active") or 0))
        return now - ts < self.online_ttl()

    def _active_session_users(self) -> set:
        """Count only sessions active recently as online, so leftover tokens from after registration or long-idle"""
        now = time.time()
        return {s["user_id"] for s in list(self.accounts.sessions.values())
                if self.is_session_online(s, now)}

    def is_online(self, user_id: str) -> bool:
        base, net = self._split_ref(user_id)
        if self._is_external_net(net):
            # Cross-network cards are republished every 60 seconds; an update within 120 seconds counts as online.
            return bool(self.gcard_for(base, net))
        if base in self._active_session_users():
            return True
        # While the user's node is still connected to this device, keep them online even if the last heartbeat is slightly stale;
        # only expire by TTL after the node really disconnects, which fixes the on/off flicker of two clients on one machine.
        owner = self.presence_nodes.get(base)
        if owner:
            # Remote users follow "is their node still connected". Once the node disconnects it goes offline at once,
            # never falling back to the time TTL, which would keep them falsely online for 180 seconds.
            try:
                return bool(self.node.has_peer(owner))
            except Exception:
                return False
        # When the local chain lacks that user's registration block (throttled cross-network snapshot), trust the online hint from the directory.
        rec = self.remote_identities.get(base)
        if rec and rec.get("online") and \
                time.time() - float(rec.get("seen") or 0) < 120:
            return True
        return time.time() - self.presence.get(base, 0) < self.online_ttl()

    def online_users(self, include_admin: bool = False,
                     viewer: str = "") -> List[dict]:
        out = {}
        now = time.time()
        ttl = self.online_ttl()
        for sess in self.accounts.sessions.values():
            if not include_admin and self.is_admin(sess["user_id"]):
                continue
            if not self.is_session_online(sess, now):
                continue
            u = self.chain.registry.get(sess["user_id"], {})
            rv = self.rep_view(sess["user_id"], viewer)
            out[sess["user_id"]] = {
                "user_id": sess["user_id"],
                "nickname": u.get("profile", {}).get("nickname", sess["user_id"]),
                "avatar": u.get("profile", {}).get("avatar", "◈"),
                "local": True, "p2p_addr": f"{self.node.node_id}",
                "rep": rv["score"], "i_endorsed": bool(rv.get("i_endorsed")),
            }
        for uid, ts in self.presence.items():
            if uid in out or now - ts >= ttl:
                continue
            if not self.is_online(uid):
                continue
            if not include_admin and self.is_admin(uid):
                continue
            u = self.chain.registry.get(uid, {})
            rv = self.rep_view(uid, viewer)
            out[uid] = {"user_id": uid,
                        "nickname": u.get("profile", {}).get("nickname", uid),
                        "avatar": u.get("profile", {}).get("avatar", "◈"),
                        "local": False, "p2p_addr": "",
                        "rep": rv["score"],
                        "i_endorsed": bool(rv.get("i_endorsed"))}
        # Users without a local registration block but with a valid online hint in the directory also count as online.
        for uid, rec in list(self.remote_identities.items()):
            if uid in out or not self.is_online(uid):
                continue
            if not include_admin and self.is_admin(uid):
                continue
            rv = self.rep_view(uid, viewer)
            out[uid] = {"user_id": uid,
                        "nickname": rec.get("nickname") or uid,
                        "avatar": rec.get("avatar") or "◈",
                        "local": False, "p2p_addr": "",
                        "rep": rv["score"],
                        "i_endorsed": bool(rv.get("i_endorsed"))}
        return list(out.values())

    def network_users(self, viewer: str = "", page: int = 1, limit: int = 24,
                      online_only: bool = False) -> dict:
        """Network-wide ordinary-user directory (no administrator), used by the public client for online status and paging.

        online comes from local sessions, neighbour heartbeats and live neighbour connections; revoked users stay
        in the directory marked unavailable, so people can tell that ID is dead. online_only=True
        returns only genuinely online users, hiding historical offline accounts from the \"online\" view.
        """
        try:
            page = max(1, int(page or 1))
        except (TypeError, ValueError):
            page = 1
        try:
            limit = max(1, min(30, int(limit or 24)))
        except (TypeError, ValueError):
            limit = 24
        items = []
        for uid, u in self.chain.registry.items():
            if self.is_admin(uid):
                continue
            rv = self.rep_view(uid, viewer)
            items.append({
                "user_id": uid,
                "nickname": u.get("profile", {}).get("nickname", uid),
                "avatar": u.get("profile", {}).get("avatar", "◈"),
                "role": "user",
                "slots": len(u.get("slot_keys") or []) or 1,
                "revoked": bool(u.get("revoked", False)),
                "online": bool(not u.get("revoked", False) and self.is_online(uid)),
                "local": uid in self._active_session_users(),
                "rep": rv["score"],
                "i_endorsed": bool(rv.get("i_endorsed")),
                "linked": True,
            })
        # Network-wide users whose registration block has not reached this chain: from other nodes' self-verifiable transaction directory.
        # Like on-chain users they can be queried and messaged; write operations still require the on-chain registry.
        try:
            self.request_userdir()
        except Exception:
            pass
        seen = {x["user_id"] for x in items}
        for uid in list(self.presence.keys()):
            if uid in seen or self.is_admin(uid) or not self.is_online(uid):
                continue
            seen.add(uid)
            rv = self.rep_view(uid, viewer)
            items.append({"user_id": uid, "nickname": uid, "avatar": "◈",
                          "role": "user", "slots": 1, "revoked": False,
                          "online": True, "local": False,
                          "rep": rv["score"],
                          "i_endorsed": bool(rv.get("i_endorsed")),
                          "linked": False, "source": ""})
        for uid, rec in list(self.remote_identities.items()):
            if self.is_admin(uid):
                continue
            if uid in seen:
                continue
            rv = self.rep_view(uid, viewer)
            items.append({
                "user_id": uid,
                "nickname": rec.get("nickname") or uid,
                "avatar": rec.get("avatar") or "◈",
                "role": "user",
                "slots": len(rec.get("slot_keys") or []) or 1,
                "revoked": False,
                "online": bool(self.is_online(uid)),
                "local": False,
                "rep": rv["score"],
                "i_endorsed": bool(rv.get("i_endorsed")),
                "linked": False,
                "source": rec.get("net") or "",
            })
        items.sort(key=lambda x: (x["revoked"], not x["online"],
                                  str(x["nickname"]).lower(), x["user_id"]))
        all_total = len(items)
        online_total = sum(1 for x in items if x["online"])
        if online_only:
            items = [x for x in items if x["online"]]
        total = len(items)
        pages = max(1, (total + limit - 1) // limit)
        page = min(page, pages)
        start = (page - 1) * limit
        return {"users": items[start:start + limit], "total": total,
                "all_total": all_total, "online_total": online_total,
                "page": page, "pages": pages, "limit": limit,
                "online": online_total}

    def admin_stats_cached(self) -> dict:
        """Short-TTL cache plus background refresh wrapper for admin_stats, so polling does not pile up timeouts at chain-sync peaks.

        - within 5s, return the cache directly;
        - stale with a previous snapshot: return it at once and recompute in the background, so the next poll sees the new value;
        - first start with no cache: compute synchronously (only on the first console opening).
        """
        now = time.time()
        with self._stats_cache_lock:
            fresh = (self._stats_cache is not None
                     and now - self._stats_cache_ts < 5.0)
            if fresh:
                return self._stats_cache
            stale = self._stats_cache
            # Previous snapshot exists: return it at once and refresh in the background; first run with no cache computes synchronously.
            if stale is not None and not self._stats_refreshing:
                self._stats_refreshing = True

                def _refresh() -> None:
                    try:
                        data = self.admin_stats()
                        with self._stats_cache_lock:
                            self._stats_cache = data
                            self._stats_cache_ts = time.time()
                    except Exception:
                        pass
                    finally:
                        with self._stats_cache_lock:
                            self._stats_refreshing = False

                threading.Thread(target=_refresh, daemon=True).start()
        if stale is not None:
            return stale
        data = self.admin_stats()
        with self._stats_cache_lock:
            self._stats_cache = data
            self._stats_cache_ts = time.time()
        return data

    def admin_stats(self) -> dict:
        """Administrator console statistics; ordinary on-chain users only, excluding the administrator."""
        st = self.settings()
        txs = self.chain.all_txs()
        ordinary = [u for uid, u in self.chain.registry.items() if not self.is_admin(uid)]
        # The dashboard "total registered users" follows the network directory: on-chain blocks + userdir self-verifiable records + presence.
        # admin_users() already de-duplicates and excludes the administrator; the on-chain count is returned separately so the UI can show "on-chain / pending".
        network_user_rows = self.admin_users()
        total_users = len(network_user_rows)
        chain_total_users = len(ordinary)
        pending_users = max(0, total_users - chain_total_users)
        return {
            "online": len(self.online_users(include_admin=False)),
            "local_sessions": len(self.accounts.sessions),
            # Network-wide registered users (including those without a local block who are already visible and reachable through the directory)
            "total_users": total_users,
            "chain_total_users": chain_total_users,
            "pending_users": pending_users,
            "revoked": len([u for u in ordinary if u.get("revoked")]),
            "peers": len(self.node.peer_addrs()),
            "height": self.chain.height,
            "blocks": len(self.chain.blocks),
            "txs": len(txs),
            "uptime": int(time.time() - self.start_ts),
            "node_id": self.node.node_id,
            "network_id": self.network_id,
            "mainnet": self.mainnet_status(),
            "version": APP_VERSION,
            "update": self.update_status(),
            "network_catalog": self.network_catalog(),
            "node": self.node_view(),
            "p2p_port": self.p2p_port,
            "test_mode": st["test_mode"],
            "total_coins": round(sum(max(
                float((s.get("state") or {}).get("coins", 0))
                for s in self.accounts.sessions.values()
                if s.get("user_id") == uid
            ) for uid in {s.get("user_id") for s in self.accounts.sessions.values()}), 2),
            "chain": self.chain.verification(),
            "settings": st,
            "logs": self.get_logs(),
            "peers_info": self.node.peers_info(),
            # The user list moved into admin_users(): the light /api/admin/users reuses the same rules,
            # so at chain-sync time admin_stats cannot time out holding the lock for transactions/chain checks and hide the user table.
            "users": self.admin_users(),
            "shards": [{"user": k, **{kk: vv for kk, vv in v.items() if kk != "shard_id"}}
                       for k, v in self._shard_state.items()],
        }

    def admin_users(self) -> list:
        """Administrator console user table: on-chain registered users + network directory users (including offline).

        Rules:
        - linked=True: the registration block has synced, so revoke/profile edits are allowed;
        - linked=False: from presence or the self-verifiable transaction directory (the block has not synced),
          viewable, queryable and reachable, but writes still need the block on-chain.
        Only list merging and online checks - no transaction or chain verification - so /api/admin/users answers fast.
        """
        try:
            self.request_userdir()
        except Exception:
            pass
        rows = []
        known = set()
        for uid, u in self.chain.registry.items():
            if u.get("role") == "admin":
                continue
            known.add(uid)
            rows.append({"user_id": uid,
                         "nickname": u.get("profile", {}).get("nickname", uid),
                         "role": u.get("role", "user"),
                         "slots": u.get("slot_count", 1),
                         "online": self.is_online(uid),
                         "revoked": u.get("revoked", False),
                         "created": u.get("created", 0), "linked": True,
                         "source": ""})
        for uid, rec in list(self.remote_identities.items()):
            if uid in known or self.is_admin(uid):
                continue
            known.add(uid)
            rows.append({"user_id": uid,
                         "nickname": rec.get("nickname") or uid,
                         "role": "user",
                         "slots": len(rec.get("slot_keys") or []) or 1,
                         "online": self.is_online(uid), "revoked": False,
                         "created": 0, "linked": False,
                         "source": rec.get("net") or ""})
        for uid in list(self.presence.keys()):
            if uid in known or self.is_admin(uid) or not self.is_online(uid):
                continue
            known.add(uid)
            rows.append({"user_id": uid, "nickname": uid, "role": "user",
                         "slots": 1, "online": True, "revoked": False,
                         "created": 0, "linked": False, "source": ""})
        return sorted(rows, key=lambda x: (not x["online"], x["revoked"],
                                           str(x["nickname"]).lower(),
                                           x["user_id"]))
