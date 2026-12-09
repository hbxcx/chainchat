"""Global mainnet description file.

The public edition only trusts a built-in/shipped mainnet description: genesis block, network code, administrator key
fingerprint and seed nodes. The admin edition creates the mainnet and exports this description; the public edition
cannot create a mainnet."""
from __future__ import annotations

import hashlib
import json
import os
from typing import List, Optional

MAINNET_VERSION = 1
PACKAGED_MAINNET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mainnet.json")

try:
    from .mainnet_builtin import BUILTIN as _BUILTIN
except Exception:  # Falls back to file mode when running from source or an old package lacks this module
    _BUILTIN = {}


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def descriptor_hash(info: dict) -> str:
    """Mainnet description hash for display/comparison; the field itself is excluded."""
    body = {k: v for k, v in dict(info or {}).items() if k != "descriptor_hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def pub_fingerprint(pub_b64: str) -> str:
    try:
        import base64
        raw = base64.b64decode(str(pub_b64 or ""))
        return hashlib.sha256(raw).hexdigest()[:24]
    except Exception:
        return ""


def normalize_seeds(value) -> List[str]:
    """Seed node list: host:port; empty entries dropped, de-duplicated, at most 32."""
    if isinstance(value, str):
        value = value.replace(",", ",").replace(";", ";").replace("\n", ",").split(",")
    if not isinstance(value, (list, tuple)):
        return []
    out, seen = [], set()
    for item in value:
        s = str(item or "").strip()
        if not s or ":" not in s:
            continue
        host, port = s.rsplit(":", 1)
        try:
            p = int(port)
        except ValueError:
            continue
        if not host or not (1 <= p <= 65535):
            continue
        s = f"{host}:{p}"
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
        if len(out) >= 32:
            break
    return out


def _clean(info: dict) -> dict:
    if not isinstance(info, dict):
        return {}
    out = {
        "v": int(info.get("v", MAINNET_VERSION) or MAINNET_VERSION),
        "network_id": str(info.get("network_id", "") or "").strip().upper(),
        "name": str(info.get("name", "ChainChat Mainnet") or "")[:80],
        "genesis": str(info.get("genesis", "") or "").strip(),
        "admin_id": str(info.get("admin_id", "") or "").strip(),
        "admin_pub": str(info.get("admin_pub", "") or "").strip(),
        "admin_x_pub": str(info.get("admin_x_pub", "") or "").strip(),
        "seeds": normalize_seeds(info.get("seeds")),
        "params_version": int(info.get("params_version", 0) or 0),
        "created_at": int(info.get("created_at", 0) or 0),
        "descriptor_hash": str(info.get("descriptor_hash", "") or "").strip(),
    }
    out["descriptor_hash"] = descriptor_hash(out)
    return out


def load_mainnet(data_dir: Optional[str] = None, key: Optional[bytes] = None) -> dict:
    """Read the data directory\'s mainnet.json first (encrypted locally); otherwise the shipped mainnet.json."""
    from . import atrest as AR
    if data_dir:
        info = AR.load_json(key, os.path.join(data_dir, "mainnet.json"),
                            b"mainnet", None)
        if isinstance(info, dict):
            info = _clean(info)
            if info.get("network_id"):
                return info
    try:
        with open(PACKAGED_MAINNET, "r", encoding="utf-8") as f:
            info = _clean(json.load(f))
        if info.get("network_id"):
            return info
    except Exception:
        pass
    # Last resort: the public edition compiles the description into mainnet_builtin.py, needing no external file
    if isinstance(_BUILTIN, dict) and _BUILTIN.get("network_id"):
        info = _clean(_BUILTIN)
        if info.get("network_id"):
            return info
    return {}


def save_mainnet(data_dir: str, info: dict, key: Optional[bytes] = None) -> dict:
    info = _clean(info)
    from . import atrest as AR
    AR.save_json(key, os.path.join(data_dir, "mainnet.json"), b"mainnet", info)
    return info


def build_mainnet(chain, network_id: str, name: str = "ChainChat Mainnet",
                  seeds=None) -> dict:
    """Build a mainnet description from the current chain\'s administrator identity."""
    admins = [u for u in chain.registry.values() if u.get("role") == "admin"]
    admin = admins[0] if admins else {}
    return _clean({
        "v": MAINNET_VERSION,
        "network_id": network_id,
        "name": name,
        "genesis": chain.blocks[0].hash if chain.blocks else "",
        "admin_id": admin.get("user_id", ""),
        "admin_pub": admin.get("ed_pub", ""),
        "admin_x_pub": admin.get("x_pub", ""),
        "seeds": seeds or [],
        "params_version": chain.height,
        "created_at": int(__import__("time").time()),
    })


def verify_mainnet(chain, network_id: str, info: dict) -> dict:
    """Public edition startup/post-sync check: accept only the mainnet named in the description file."""
    if not info or not info.get("network_id"):
        return {"valid": False, "reason": "Missing mainnet descriptor file mainnet.json"}
    problems = []
    if not chain.blocks:
        problems.append("No local chain data")
    else:
        if info.get("genesis") and chain.blocks[0].hash != info["genesis"]:
            problems.append("Genesis block does not match the mainnet descriptor")
    if network_id and info["network_id"] != network_id:
        problems.append("Network ID does not match the mainnet descriptor")
    admins = [u for u in chain.registry.values() if u.get("role") == "admin"]
    if not admins:
        problems.append("No administrator on the chain yet")
    else:
        admin = admins[0]
        if info.get("admin_pub") and admin.get("ed_pub") != info["admin_pub"]:
            problems.append("Administrator public key does not match the mainnet descriptor")
        if info.get("admin_id") and admin.get("user_id") != info["admin_id"]:
            problems.append("Administrator ID does not match the mainnet descriptor")
    return {
        "valid": not problems,
        "reason": ";".join(problems),
        "network_id": info.get("network_id", ""),
        "admin_fingerprint": pub_fingerprint(info.get("admin_pub", "")),
        "descriptor_hash": descriptor_hash(info),
    }
