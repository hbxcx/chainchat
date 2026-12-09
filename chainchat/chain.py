"""Lightweight blockchain ledger: user registration, profiles, friendships, blocklist, groups and administrator parameters all on-chain.

- Transactions are signed with the identity key (Ed25519), so any node can verify them independently
- Blocks carry PoW (leading-zero count controlled by administrator parameters)
- Supports chain sync, tamper verification and malicious-node rejection"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from typing import Dict, List, Optional

from . import atrest as AR
from . import settings as S
from .crypto import ed25519_sign, ed25519_verify, sha256

ZERO_HASH = "0" * 64


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def tx_payload(tx: dict) -> bytes:
    return canonical({
        "type": tx["type"],
        "from": tx["from"],
        "slot": tx.get("slot", 1),
        "data": tx["data"],
        "ts": tx["ts"],
    })


def make_tx(tx_type: str, sender: str, data: dict, secret: bytes,
            slot: int = 1, ts: Optional[int] = None) -> dict:
    tx = {"type": tx_type, "from": sender, "slot": slot,
          "data": data, "ts": ts or int(time.time())}
    tx["sig"] = b64e(ed25519_sign(secret, tx_payload(tx)))
    return tx


def _tx_pub(user: dict, tx: dict) -> Optional[bytes]:
    """Fetch the public key for the declared slot of a transaction (supports multi-passphrase identities)"""
    try:
        keys = user.get("slot_keys") or []
        slot = int(tx.get("slot", 1))
        for k in keys:
            if int(k.get("slot", 1)) == slot:
                return b64d(k["ed_pub"])
        return b64d(user["ed_pub"])
    except Exception:
        return None


def verify_tx(tx: dict, registry: dict) -> bool:
    try:
        if not isinstance(tx, dict) or tx.get("type") not in (
            "register", "profile", "friend_req", "friend_acc", "block", "unblock",
            "settings", "revoke", "group_create", "group_join", "group_disband",
            "shard_anchor", "shard_blob",
            "friend_del", "admin_user", "subchain_register", "subchain_anchor",
            "subchain_delete", "coin_transfer", "rep_announce", "endorse",
            "coin_reward",
        ):
            return False
        sig = b64d(tx["sig"])
        payload = tx_payload(tx)
        if tx["type"] == "register":
            pub = b64d(tx["data"]["ed_pub"])
            if not ed25519_verify(pub, payload, sig):
                return False
            # Registration transactions must self-prove: the sender == the registered user_id
            return tx["from"] == tx["data"]["user_id"]
        user = registry.get(tx["from"])
        if not user or user.get("revoked"):
            return False
        pub = _tx_pub(user, tx)
        if not pub or not ed25519_verify(pub, payload, sig):
            return False
        if tx["type"] == "settings":
            admin = registry.get(tx["from"])
            return bool(admin and admin.get("role") == "admin")
        if tx["type"] == "admin_user":
            admin = registry.get(tx["from"])
            return bool(admin and admin.get("role") == "admin")
        if tx["type"] == "group_disband":
            # A disband transaction only needs gid; group ownership and membership are checked in apply_tx (needs global state)
            return bool(str((tx.get("data") or {}).get("gid") or "").strip())
        if tx["type"] == "endorse":
            target = str(tx["data"].get("target") or "")
            other = registry.get(target)
            # Never adopt one's own entry; the target must be an active account in the registry
            return bool(target and target != tx["from"] and other
                        and not other.get("revoked"))
        return True
    except Exception:
        return False


def apply_tx(reg: dict, tx: dict, st: dict) -> None:
    """Fold transactions into global state: reg=user table, st=social/groups/parameters"""
    t = tx["type"]
    d = tx["data"]
    uid = tx.get("from")
    now = tx.get("ts", 0)

    if t == "register":
        target = d["user_id"]
        reg[target] = {
            "user_id": target,
            "ed_pub": d["ed_pub"],
            "x_pub": d["x_pub"],
            "slot_keys": d.get("slot_keys", []),
            "slot_count": int(d.get("slot_count", 1)),
            "profile": d.get("profile", {}),
            "role": d.get("role", "user"),
            "created": now,
            "revoked": False,
        }
        st.setdefault("friends", {}).setdefault(target, {})
        st.setdefault("blocked", {}).setdefault(target, [])
    elif t == "profile":
        if uid in reg:
            reg[uid]["profile"].update(d.get("profile", {}))
    elif t == "friend_req":
        st.setdefault("requests", {}).setdefault(d["to"], {})[uid] = now
    elif t == "friend_acc":
        a, b = uid, d["to"]
        st.setdefault("friends", {}).setdefault(a, {})[b] = {"since": now}
        st.setdefault("friends", {}).setdefault(b, {})[a] = {"since": now}
        st.setdefault("requests", {}).get(b, {}).pop(a, None)
    elif t == "friend_del":
        a, b = uid, d["to"]
        st.setdefault("friends", {}).get(a, {}).pop(b, None)
        st.setdefault("friends", {}).get(b, {}).pop(a, None)
    elif t == "block":
        st.setdefault("blocked", {}).setdefault(uid, [])
        if d["target"] not in st["blocked"][uid]:
            st["blocked"][uid].append(d["target"])
        st.setdefault("friends", {}).get(uid, {}).pop(d["target"], None)
        st.setdefault("friends", {}).get(d["target"], {}).pop(uid, None)
    elif t == "unblock":
        st.setdefault("blocked", {}).get(uid, [])
        if d["target"] in st["blocked"][uid]:
            st["blocked"][uid].remove(d["target"])
    elif t == "group_create":
        st.setdefault("groups", {})[d["gid"]] = {
            "gid": d["gid"], "name": d["name"], "owner": uid,
            "members": d["members"], "created": now, "topic": d.get("topic", ""),
        }
    elif t == "group_disband":
        # Only the owner may disband; a repeat disband or a missing group is ignored as invalid (state unchanged)
        g = st.setdefault("groups", {}).get(str(d.get("gid") or ""))
        if not g or g.get("disbanded"):
            return
        if str(g.get("owner") or "") != str(uid or ""):
            return
        g["disbanded"] = True
        g["disbanded_at"] = now
        g["disbanded_by"] = uid
    elif t == "group_join":
        g = st.setdefault("groups", {}).get(d["gid"])
        if g and uid not in g["members"]:
            g["members"].append(uid)
    elif t == "settings":
        # Validate against the real on-chain administrator; tolerant of migrated chains whose admin ID differs from the derived value.
        admin = reg.get(uid)
        if admin and admin.get("role") == "admin":
            patch = d.get("patch", {}) or {}
            ov = st.setdefault("overrides", {})
            ts_map = st.setdefault("_settings_ts", {})
            from .version import is_newer
            for key, val in patch.items():
                last_ts = int(ts_map.get(key, 0) or 0)
                # Replaying old settings transactions never rolls back newer parameters; the version only moves forward.
                if int(now or 0) < last_ts:
                    continue
                if key == "update_latest_version" and ov.get(key):
                    if not is_newer(val, ov[key]):
                        continue
                ov[key] = val
                ts_map[key] = int(now or 0)
            if patch.get("admin_initialized"):
                st["admin_expire"] = True
    elif t == "revoke":
        if uid in reg:
            reg[uid]["revoked"] = True
    elif t == "admin_user":
        target = d.get("user_id")
        if target in reg:
            if d.get("revoked") is not None:
                reg[target]["revoked"] = bool(d["revoked"])
            if d.get("profile"):
                reg[target]["profile"].update(d["profile"])
    elif t == "shard_anchor":
        st.setdefault("anchors", {}).setdefault(uid, []).append(
            {"slot": d.get("slot", 1), "k": d["k"], "n": d["n"],
             "hash": d["hash"], "ts": now, "holders": d.get("holders", [])})
    elif t == "shard_blob":
        # On-chain asset shards: the blob travels in the transaction and shard_blobs() scans blocks directly.
        # No global state is touched here, avoiding duplicate index storage in chain state.
        return
    elif t == "rep_announce":
        factors = d.get("factors") or {}
        if isinstance(factors, dict):
            st.setdefault("rep", {})[uid] = {
                "factors": {k: factors[k] for k in
                            ("shards_stored", "shard_puts", "shard_gets",
                             "uptime_seconds", "challenges_passed",
                             "challenges_failed", "served_bytes")
                            if k in factors},
                "ts": now, "node": str(d.get("node", ""))[:32]}
    elif t == "endorse":
        target = str(d.get("target") or "")
        if target and target in reg:
            bucket = st.setdefault("endorsements", {}).setdefault(target, {})
            if d.get("active", True):
                bucket[uid] = now
            else:
                bucket.pop(uid, None)
    elif t == "subchain_register":
        chain_id = str(d.get("chain_id") or "")
        if not chain_id or str(d.get("owner") or "") != uid:
            return
        subs = st.setdefault("subchains", {})
        if chain_id in subs:
            return
        subs[chain_id] = {
            "chain_id": chain_id,
            "name": str(d.get("name") or chain_id)[:48],
            "owner": uid,
            "parent": str(d.get("parent") or ""),
            "genesis": str(d.get("genesis") or ""),
            "created": now,
            "head": str(d.get("head") or d.get("genesis") or ""),
            "height": int(d.get("height", 0)),
            "updated": now,
            "members": [uid],
            "deleted": False,
        }
        counts = st.setdefault("subchain_counts", {})
        counts[uid] = int(counts.get(uid, 0)) + 1
    elif t == "subchain_delete":
        sc = st.setdefault("subchains", {}).get(str(d.get("chain_id") or ""))
        if not sc or sc.get("owner") != uid or sc.get("deleted"):
            return
        sc["deleted"] = True
        sc["deleted_at"] = now
        sc["updated"] = now
    elif t == "subchain_anchor":
        sc = st.setdefault("subchains", {}).get(str(d.get("chain_id") or ""))
        if not sc or sc.get("owner") != uid:
            return
        try:
            height = int(d.get("height", 0))
        except Exception:
            return
        if height < int(sc.get("height", 0)):
            return
        sc["head"] = str(d.get("head") or sc.get("head") or "")
        sc["height"] = height
        sc["updated"] = now
    elif t == "coin_transfer":
        to = str(d.get("to") or "")
        if not to or to not in reg or to == uid:
            return
        try:
            amount = float(d.get("amount", 0))
        except (TypeError, ValueError):
            return
        if amount <= 0 or amount > 100000000:
            return
        tx_hash = sha256(canonical(tx)).hex()
        ledger = st.setdefault("coin_ledger", [])
        if any(str(x.get("hash") or "") == tx_hash for x in ledger):
            return
        ledger.append({
            "hash": tx_hash, "from": uid, "to": to,
            "amount": round(amount, 4),
            "memo": str(d.get("memo") or "")[:80],
            "ts": now,
        })
        if len(ledger) > 10000:
            del ledger[:-10000]
        balances = st.setdefault("coin_balances", {})
        balances[uid] = round(float(balances.get(uid, 0)) - amount, 4)
        balances[to] = round(float(balances.get(to, 0)) + amount, 4)
    elif t == "coin_reward":
        # Periodic settlement of online/node rewards: only credited to the sender,
        # one per (user, period); replays and edited amounts no longer take effect.
        to = str(d.get("to") or uid or "")
        if not to or to != uid or to not in reg:
            return
        if reg.get(to, {}).get("revoked"):
            return
        try:
            amount = float(d.get("amount", 0))
            period = int(d.get("period", 0))
        except (TypeError, ValueError):
            return
        if amount <= 0 or amount > 100000000:
            return
        if period <= 0 or int(now or 0) <= 0 or period > int(now):
            return
        periods = st.setdefault("coin_reward_periods", {})
        if period <= int(periods.get(to, 0)):
            return
        tx_hash = sha256(canonical(tx)).hex()
        ledger = st.setdefault("coin_reward_ledger", [])
        if any(str(x.get("hash") or "") == tx_hash for x in ledger):
            return
        periods[to] = period
        ledger.append({
            "hash": tx_hash, "to": to, "amount": round(amount, 4),
            "period": period, "node": str(d.get("node") or "")[:32],
            "ts": now,
        })
        if len(ledger) > 10000:
            del ledger[:-10000]
        balances = st.setdefault("coin_balances", {})
        balances[to] = round(float(balances.get(to, 0)) + amount, 4)


def merkle_root(txs: List[dict]) -> str:
    if not txs:
        return ZERO_HASH
    level = [sha256(canonical(tx)).hex() for tx in txs]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256((level[i] + level[i + 1]).encode()).hex()
                 for i in range(0, len(level), 2)]
    return level[0]


class Block:
    __slots__ = ("index", "ts", "prev", "txs", "nonce", "hash", "merkle")

    def __init__(self, index, ts, prev, txs, nonce=0, hash_=None, merkle=None):
        self.index = index
        self.ts = ts
        self.prev = prev
        self.txs = txs
        self.nonce = nonce
        self.merkle = merkle if merkle is not None else merkle_root(txs)
        self.hash = hash_ if hash_ is not None else self.compute_hash()

    def compute_hash(self) -> str:
        raw = canonical({
            "index": self.index, "ts": self.ts, "prev": self.prev,
            "merkle": self.merkle, "nonce": self.nonce,
        })
        return sha256(raw).hex()

    def to_dict(self) -> dict:
        return {"index": self.index, "ts": self.ts, "prev": self.prev,
                "txs": self.txs, "nonce": self.nonce, "hash": self.hash,
                "merkle": self.merkle}

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        return cls(d["index"], d["ts"], d["prev"], d["txs"], d["nonce"],
                   d["hash"], d["merkle"])

    def valid_pow(self, difficulty: int) -> bool:
        return self.hash.startswith("0" * max(0, difficulty))


class Blockchain:
    def __init__(self, data_dir: str, difficulty: int = 3, max_txs: int = 50,
                 key: Optional[bytes] = None):
        self.data_dir = data_dir
        self.difficulty = difficulty
        self.max_txs = max_txs
        # At-rest key (None = plaintext, unit tests and read-only tools only)
        self._key = key
        self.lock = threading.RLock()
        self.blocks: List[Block] = []
        self.pool: List[dict] = []
        self.on_mined = None
        self.registry: Dict[str, dict] = {}
        self.state: dict = {
            "friends": {}, "requests": {}, "blocked": {}, "groups": {},
            "overrides": {}, "anchors": {},
            "admin_id": S.DEFAULT_SETTINGS["admin_id"],
        }
        self._dirty = True
        self.reset_floor = self._load_reset_floor()
        self._load_or_genesis()

    ADMIN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

    def has_admin(self) -> bool:
        """Whether the chain already has a system administrator (including revoked administrator identities)."""
        return any(u.get("role") == "admin" for u in self.registry.values())

    def derived_admin_id(self) -> str:
        """The administrator ID is derived from the genesis hash: random at first creation, identical everywhere after, no weak \'ADMIN\'."""
        try:
            seed = (self.blocks[0].hash + ":chainchat-admin").encode()
        except (IndexError, AttributeError):
            return "ADMIN"
        h = hashlib.sha256(seed).hexdigest()
        return "".join(self.ADMIN_ALPHABET[int(h[i * 2:i * 2 + 2], 16) % len(self.ADMIN_ALPHABET)]
                       for i in range(5))

    # ---------------- Persistence ----------------
    @property
    def reset_floor_file(self) -> str:
        return os.path.join(self.data_dir, "reset_floor")

    def _load_reset_floor(self) -> int:
        """ Local time gate written after initialisation/chain clear: transactions older than it are refused when neighbours sync them back."""
        data = AR.load_json(self._key, self.reset_floor_file, b"reset_floor", {})
        try:
            return int((data or {}).get("ts", 0) or 0)
        except Exception:
            return 0

    @property
    def chain_file(self) -> str:
        return os.path.join(self.data_dir, "chain.json")

    def _load_or_genesis(self) -> None:
        data = AR.load_json(self._key, self.chain_file, b"chain|blocks", None)
        if isinstance(data, dict):
            try:
                self.blocks = [Block.from_dict(b) for b in data["blocks"]]
                self.pool = data.get("pool", [])
                # The local chain file is already AEAD protected; at startup only the hash chain/PoW/Merkle are checked,
                # not every signature (pure-Python Ed25519 slows startup by nearly a minute on large chains).
                # Transaction signature checks still run when receiving a remote chain/block/snapshot.
                if not self.verify_all(verify_sigs=False):
                    raise ValueError("local chain invalid")
                self.rebuild()
                return
            except Exception:
                self.blocks = []
        self._genesis()

    def _make_genesis(self) -> Block:
        """Fixed genesis block: every installation shares the same chain origin."""
        ts = 1700000000
        return Block(0, ts, ZERO_HASH, [{
            "type": "genesis",
            "from": "system",
            "slot": 0,
            "data": {"network": "chainchat", "v": 1,
                     "admin_id": "ADMIN"},
            "ts": ts,
            "sig": "",
        }], nonce=0)

    def _genesis(self) -> None:
        # The genesis block must be identical network-wide: not the install time and not a random nonce.
        self.blocks = [self._make_genesis()]
        self.rebuild()
        self.save()

    def save(self) -> None:
        os.makedirs(self.data_dir, exist_ok=True)
        AR.save_json(self._key, self.chain_file, b"chain|blocks",
                     {"blocks": [b.to_dict() for b in self.blocks],
                      "pool": self.pool})

    def snapshot(self) -> dict:
        """Full chain snapshot that can be packed into a certificate (public ledger only, no chat plaintext)"""
        with self.lock:
            return {"v": 1, "blocks": [b.to_dict() for b in self.blocks],
                    "pool": [], "height": self.height, "ts": int(time.time())}

    def restore_snapshot(self, data: dict) -> bool:
        """Restore the full chain from a certificate; verify everything first and keep the current chain on failure"""
        try:
            blocks = [Block.from_dict(b) for b in data.get("blocks", [])]
        except Exception:
            return False
        if not blocks:
            return False
        with self.lock:
            try:
                if not self._verify_block_list(blocks):
                    return False
            except Exception:
                return False
            # Accept only same-origin chains not shorter than local; equal height requires an identical common prefix,
            # so an old node's stale snapshot cannot overwrite a newer local ledger.
            # When the peer's chain is strictly longer with a forking prefix, reorganise on the longest-chain rule:
            # this local short fork would deadlock forever (offer_block rejected on prev mismatch, snapshots rejected
            # for prefix mismatch), so replacement by a longer authoritative chain must be allowed.
            if self.blocks:
                if not self._same_genesis(blocks):
                    return False
                if len(blocks) - 1 < self.height:
                    return False
                if len(blocks) - 1 == self.height and \
                        not self._prefix_matches(blocks):
                    return False
            self.blocks = blocks
            self.pool = []
            self.save()
            self.rebuild()
            return True

    def _same_genesis(self, blocks: List[Block]) -> bool:
        if not self.blocks or not blocks:
            return True
        return str(self.blocks[0].hash) == str(blocks[0].hash)

    def _prefix_matches(self, blocks: List[Block]) -> bool:
        n = min(len(self.blocks), len(blocks))
        for i in range(n):
            if str(self.blocks[i].hash) != str(blocks[i].hash):
                return False
        return True

    # ---------------- State folding ----------------
    def rebuild(self) -> None:
        reg: Dict[str, dict] = {}
        st: dict = {"friends": {}, "requests": {}, "blocked": {}, "groups": {},
                    "overrides": {}, "anchors": {},
                    "admin_id": self.derived_admin_id()}
        for block in self.blocks:
            for tx in block.txs:
                if tx.get("type") == "genesis":
                    continue
                apply_tx(reg, tx, st)
        admins = [u.get("user_id") for u in reg.values() if u.get("role") == "admin"]
        if admins:
            st["admin_id"] = admins[0]
        self.registry = reg
        self.state = st
        self._dirty = False

    @property
    def height(self) -> int:
        return len(self.blocks) - 1

    def tip(self) -> Block:
        return self.blocks[-1]

    def all_txs(self) -> List[dict]:
        out = []
        for b in self.blocks:
            out.extend(b.txs)
        return out

    def verification(self) -> dict:
        """Full chain integrity check: hash chain + PoW + social state"""
        with self.lock:
            blocks = list(self.blocks)
        bad = []
        for i, b in enumerate(blocks):
            if b.hash != b.compute_hash():
                bad.append({"index": i, "reason": "hash mismatch"})
                continue
            if i > 0 and b.prev != blocks[i - 1].hash:
                bad.append({"index": i, "reason": "prev mismatch"})
            if i > 0 and not b.valid_pow(self.difficulty):
                bad.append({"index": i, "reason": "pow"})
            if i > 0 and merkle_root(b.txs) != b.merkle:
                bad.append({"index": i, "reason": "merkle"})
        return {
            "valid": not bad,
            "height": len(blocks) - 1,
            "blocks": len(blocks),
            "txs": sum(len(b.txs) for b in blocks),
            "users": len([u for u in self.registry.values() if not u.get("revoked")]),
            "issues": bad[:10],
            "tip": blocks[-1].hash if blocks else "",
        }

    def _verify_block_list(self, blocks: List[Block],
                           verify_sigs: bool = True) -> bool:
        """Verify a block list; with verify_sigs=False only the hash chain/PoW/Merkle are checked, not signatures."""
        if not blocks:
            return False
        reg: dict = {}
        st: dict = {"friends": {}, "requests": {}, "blocked": {}, "groups": {},
                    "overrides": {}, "anchors": {},
                    "admin_id": self.derived_admin_id()}
        for i, b in enumerate(blocks):
            if b.hash != b.compute_hash():
                return False
            if i > 0:
                if b.prev != blocks[i - 1].hash:
                    return False
                if not b.valid_pow(self.difficulty):
                    return False
                if merkle_root(b.txs) != b.merkle:
                    return False
            for tx in b.txs:
                if tx.get("type") == "genesis":
                    continue
                if verify_sigs and not verify_tx(tx, reg):
                    return False
                apply_tx(reg, tx, st)
        return True

    def verify_all(self, verify_sigs: bool = True) -> bool:
        """Fully verify a received chain (signature checks included by default)"""
        with self.lock:
            return self._verify_block_list(self.blocks, verify_sigs=verify_sigs)

    # ---------------- Transactions ----------------
    def can_add(self, tx: dict) -> bool:
        if tx.get("type") == "register":
            target = (tx.get("data") or {}).get("user_id")
            existing = self.registry.get(target)
            if existing and not existing.get("revoked"):
                return False  # Same ID already exists (not revoked): reject a duplicate registration
            # Also check pending transactions, so two registrations for the same ID never both enter the pool
            if any(p.get("type") == "register"
                   and (p.get("data") or {}).get("user_id") == target
                   for p in self.pool):
                return False
        return verify_tx(tx, self.registry)

    def add_tx(self, tx: dict) -> bool:
        with self.lock:
            if not self.can_add(tx):
                return False
            key = sha256(canonical(tx)).hex()
            if any(sha256(canonical(t)).hex() == key for t in self.pool):
                return True
            self.pool.append(tx)
            self.rebuild_pending()
            return True

    def rebuild_pending(self) -> None:
        reg = {k: dict(v, profile=dict(v.get("profile", {})))
               for k, v in self.registry.items()}
        st = json.loads(json.dumps(self.state, default=str))
        for tx in self.pool:
            apply_tx(reg, tx, st)
        self.registry = reg
        self.state = st

    def _mine_pow(self, block: Block) -> None:
        target = "0" * max(0, self.difficulty)
        while True:
            block.hash = block.compute_hash()
            if block.hash.startswith(target):
                return
            block.nonce += 1

    def mine(self, notify: bool = True) -> Optional[dict]:
        with self.lock:
            txs = self.pool[: self.max_txs]
            if not txs:
                return None
            b = Block(self.height + 1, int(time.time()), self.tip().hash, txs, 0)
            self._mine_pow(b)
            self.blocks.append(b)
            self.pool = self.pool[len(txs):]
            self.rebuild()
            self.save()
        # With notify=False the caller handles the block callback itself (the friend HTTP path needs a
        # non-blocking block broadcast, avoiding the request thread queueing on the direct send lock).
        if notify and self.on_mined:
            try:
                self.on_mined(b.to_dict())
            except Exception:
                pass
        return b.to_dict()

    def offer_block(self, bdict: dict) -> bool:
        """Accept a block from another node"""
        with self.lock:
            try:
                b = Block.from_dict(bdict)
            except Exception:
                return False
            if b.index == self.height + 1 and b.prev == self.tip().hash:
                if not b.valid_pow(self.difficulty) or merkle_root(b.txs) != b.merkle:
                    return False
                if self.reset_floor:
                    for tx in b.txs:
                        if (tx.get("type") != "genesis"
                                and int(tx.get("ts", 0) or 0) < self.reset_floor):
                            return False
                for tx in b.txs:
                    if not verify_tx(tx, self.registry):
                        return False
                self.blocks.append(b)
                self.rebuild()
                self.pool = [t for t in self.pool
                             if not any(sha256(canonical(t)).hex() == sha256(canonical(x)).hex()
                                        for x in b.txs)]
                self.save()
                return True
            if b.index > self.height:
                return self.replace_chain({"blocks": [x.to_dict() for x in self.blocks] + [bdict]})
            return False

    def shard_blobs(self, user_id: str, slot: Optional[int] = None) -> List[dict]:
        """Scan the whole chain for one user\'s on-chain asset shards (including pending pool transactions).

        Returns [{batch, idx, k, n, hash, blob(b64), slot, ts}] in ascending time order.
        Blobs are read only from block transactions; state holds just indexes, revealing no private content:
        one shard is a k-of-n piece and a single shard cannot restore anything.
        """
        out: List[dict] = []
        try:
            blocks = list(self.blocks)
        except Exception:
            blocks = []
        for b in blocks:
            for tx in (getattr(b, "txs", None) or []):
                if not isinstance(tx, dict) or tx.get("type") != "shard_blob":
                    continue
                if tx.get("from") != user_id:
                    continue
                d = tx.get("data") or {}
                s = int(d.get("slot") or 1)
                if slot is not None and s != slot:
                    continue
                out.append({"batch": str(d.get("batch") or ""),
                            "idx": int(d.get("idx") or 0),
                            "k": int(d.get("k") or 0),
                            "n": int(d.get("n") or 0),
                            "hash": str(d.get("hash") or ""),
                            "blob": str(d.get("blob") or ""),
                            "slot": s,
                            "ts": int(tx.get("ts") or 0)})
        out.sort(key=lambda x: (x["ts"], x["idx"]))
        return out

    def merge_chain(self, payload: dict) -> bool:
        """Merge the user/friend/settings transactions of two chains into a deterministic chain, losing no users."""
        with self.lock:
            try:
                remote = [Block.from_dict(x) for x in payload["blocks"]]
            except Exception:
                return False
            if self.blocks and remote and \
                    str(self.blocks[0].hash) != str(remote[0].hash):
                return False  # Different-origin chains: refuse to merge/overwrite
            # Tip hashes equal: both share the last block and the ledgers are in sync, so return at once,
            # without iterating transactions/verifying/reminting/persisting (the CPU hot spot of repeated merges).
            if self.blocks and remote and \
                    str(remote[-1].hash) == str(self.tip().hash):
                return False
            txs = []
            seen = set()
            for tx in list(self.all_txs()) + list(self.pool) + [tx for b in remote for tx in b.txs]:
                if tx.get("type") == "genesis":
                    continue
                if self.reset_floor and int(tx.get("ts", 0) or 0) < self.reset_floor:
                    continue
                h = sha256(canonical(tx)).hex()
                if h in seen:
                    continue
                seen.add(h)
                txs.append(tx)
            # Fold the merged chain by "dependency order + time", so a settings/group transaction in the same
            # second as a registration is not ordered before it and dropped by verify_tx.
            type_order = {"register": 0, "settings": 1, "admin_user": 1,
                          "group_create": 1, "group_join": 2, "group_disband": 3}
            txs.sort(key=lambda x: (type_order.get(x.get("type"), 1),
                                    int(x.get("ts", 0) or 0),
                                    sha256(canonical(x)).hex()))

            reg: Dict[str, dict] = {}
            st: dict = {"friends": {}, "requests": {}, "blocked": {}, "groups": {},
                        "overrides": {}, "anchors": {}}
            accepted = []
            has_admin = False
            for tx in txs:
                if not verify_tx(tx, reg):
                    continue
                if tx.get("type") == "register":
                    target = tx["data"].get("user_id")
                    if target in reg:
                        continue
                    if tx["data"].get("role") == "admin" and has_admin:
                        continue
                apply_tx(reg, tx, st)
                accepted.append(tx)
                if tx.get("type") == "register" and tx["data"].get("role") == "admin":
                    has_admin = True

            admins = [u.get("user_id") for u in reg.values() if u.get("role") == "admin"]
            if admins:
                st["admin_id"] = admins[0]

            # Merging must never silently drop local transactions: when a local transaction loses during replay,
            # re-check it against the final registry; if it still fails, keep the original chain and refuse to shrink.
            accepted_hashes = {sha256(canonical(t)).hex() for t in accepted}
            for t in [x for b in self.blocks for x in b.txs
                      if x.get("type") != "genesis"]:
                if self.reset_floor and int(t.get("ts", 0) or 0) < self.reset_floor:
                    continue
                if sha256(canonical(t)).hex() in accepted_hashes:
                    continue
                if verify_tx(t, reg):
                    accepted.append(t)
                    accepted_hashes.add(sha256(canonical(t)).hex())
                else:
                    return False

            # Pending transactions identical to the local chain and no local pending pool: nothing new,
            # so skip rebuilding blocks / re-mining PoW / full re-verification and persistence.
            local_tx_hashes = {sha256(canonical(t)).hex()
                               for b in self.blocks for t in b.txs
                               if t.get("type") != "genesis"}
            if accepted_hashes == local_tx_hashes and not self.pool:
                return False

            blocks = [self._make_genesis()]
            for i in range(0, len(accepted), self.max_txs):
                chunk = accepted[i:i + self.max_txs]
                ts = max(int(x.get("ts", 0) or 0) for x in chunk)
                b = Block(len(blocks), max(ts, blocks[-1].ts), blocks[-1].hash, chunk, 0)
                self._mine_pow(b)
                blocks.append(b)

            if (len(blocks) == len(self.blocks) and
                    all(a.hash == b.hash for a, b in zip(blocks, self.blocks))):
                return False
            # Run full validation on a candidate copy first, then replace the local chain;
            # so the validation window never reads an intermediate state that has not passed.
            if not self._verify_block_list(blocks):
                return False
            self.blocks = blocks
            self.pool = []
            self.rebuild()
            self.save()
            return True

    def replace_chain(self, payload: dict) -> bool:
        """Rebuild the local ledger from a longer chain"""
        with self.lock:
            try:
                blocks = [Block.from_dict(x) for x in payload["blocks"]]
            except Exception:
                return False
            if len(blocks) <= len(self.blocks):
                return False
            if self.blocks and blocks and \
                    str(self.blocks[0].hash) != str(blocks[0].hash):
                return False  # Different-origin chains: refuse to replace
            if self.reset_floor:
                for b in blocks:
                    for tx in b.txs:
                        if (tx.get("type") != "genesis"
                                and int(tx.get("ts", 0) or 0) < self.reset_floor):
                            return False
            # Validate the candidate chain first and replace only after it passes; never attach an unvalidated chain.
            if not self._verify_block_list(blocks):
                return False
            self.blocks = blocks
            self.rebuild()
            self.save()
            return True
