"""System default parameters and administrator overrides"""

import socket

from .iplimit import clean_ip_ranges

DEFAULT_SETTINGS = {
    # ---- Identity and passphrases ----
    "max_passwords": 3,              # Max passphrase slots per user ID (1-3)
    "slot2_wipes_slot1": True,       # Signing in with the second passphrase clears the first passphrase's chat data
    "slot3_self_destruct": True,     # The third passphrase is the self-destruct slot
    "require_cert": True,            # Sign-in requires importing a certificate
    "user_id_regex": r"[A-Za-z0-9_\-]{3,24}",

    # ---- Chat feature switches ----
    "allow_group": True,
    # Group disband (on-chain group_disband transaction): enabled by the administrator only after every node
    # on the network has been upgraded to a version supporting it, or old nodes would refuse it and could fork.
    "group_disband_enabled": False,
    "allow_file": True,
    "allow_save_history": True,      # Whether the chat UI shows the "save history" button
    "allow_add_friend": True,
    "allow_online_query": True,
    "max_file_mb": 20,
    "file_chunk_kb": 64,
    # Non-friend direct-message rate limit: at most N within the window to stop harassment; friends and groups are exempt
    "nonfriend_msg_limit": 5,
    "nonfriend_msg_window_sec": 60,

    # ---- EXP / coins ----
    "allow_exp": True,
    "allow_coins": True,
    "exp_per_min_online": 2,         # EXP per minute online
    "exp_per_min_node": 3,           # EXP per minute while hosting a node
    "coin_name": "Coins",
    "coins_per_exp": 0.5,            # Coins per point of EXP
    "coins_per_min_online": 1.0,     # Coins per minute online
    "level_base_exp": 200,           # EXP required for level 1
    "level_growth": 1.6,

    # ---- Sub-chain quota / chain coin transactions ----
    "allow_subchain": True,          # Allow ordinary users to create/anchor sub-chains
    "subchain_free_count": 1,        # Free initial sub-chains per user
    "subchain_extra_coins": 100.0,   # Chain coins charged from the 2nd onwards
    "subchain_extra_min_level": 3,   # Minimum level from the 2nd onwards
    "subchain_min_rep": 0,          # Minimum on-chain reputation required to create a sub-chain (0 = no limit)
    "allow_coin_trade": True,        # Allow coin transfers between users
    "coin_trade_min": 1.0,           # Minimum single transfer
    "coin_trade_max": 10000.0,       # Maximum single transfer
    "coin_trade_min_level": 2,        # Minimum level for transfers (1 = no limit)
    "coin_reward_onchain": True,      # Settle online/node rewards on-chain periodically (recoverable)
    "coin_reward_period_minutes": 60,  # Settlement period (minutes); 0 = no settlement
    "coin_reward_max_per_period": 10000.0,  # Per-period per-account settlement cap (0 = unlimited)

    # ---- Public rendezvous (no self-hosted server) ----
    "public_relay_enabled": True,
    "public_relay_host": "broker.emqx.io",
    "public_relay_port": 8883,
    "public_relay_tls": True,

    # ---- Built-in relay node (this device as a forwarding hub for neighbours) ----
    "relay_server_enabled": True,    # Whether this device acts as a relay: forwards tx/blocks/envelopes/snapshots
    # The announced address is auto-detected from the local public IP; manual entry is gone.

    # ---- Storage policy ----
    "test_mode": True,               # True = test mode (keep basic info); False = entry only, cleared on sign-out
    "keep_chain_local": True,        # Keep a local chain copy in test mode

    # ---- Blockchain ----
    "pow_difficulty": 3,             # Hex digits of leading zeros for blocks
    "block_max_txs": 50,
    "chain_sync_interval": 8,

    # ---- Neighbour shards ----
    "shard_n": 6,
    "shard_k": 4,
    "shard_check_interval": 30,

    # ---- On-chain asset shards (EXP/coins only; the last shard stays local as a lead) ----
    "asset_backup_enabled": True,     # Keep only EXP/coins as the on-chain shard ledger
    "asset_backup_pieces": 5,         # Shards per round (n)
    "asset_backup_threshold": 3,      # Any k shards restore the data
    "asset_backup_chain_pieces": 4,   # Shards put on chain; the rest stays local as a lead
    "asset_backup_min_interval": 600,  # Minimum interval between backups (seconds)

    # ---- Node storage / reputation incentives ----
    "node_storage_enabled": True,
    "node_max_storage_mb": 512,
    "node_exp_per_hour": 20,
    "node_coins_per_gb_hour": 0.5,
    "node_coins_per_served_gb": 0.2,
    "node_score_uptime_weight": 0.30,
    "node_score_storage_weight": 0.25,
    "node_score_service_weight": 0.20,
    "node_score_reputation_weight": 0.15,
    "node_score_level_weight": 0.10,

    # ---- Network ----
    "p2p_port": 39600,
    "discovery_port": 39601,
    "ui_port": 8088,
    "entry_ttl_sec": 300,
    # Online grace (seconds): how long after the local heartbeat / a peer presence the user counts as online.
    # The backend heartbeat keeps renewing it; the timer starts only after the process exits or the peer stops sending.
    "online_ttl_sec": 180,
    # Session idle expiry (seconds): destroy the sign-in session and require sign-in again after no authenticated request; admin-adjustable.
    "session_idle_sec": 30 * 60,
    "bootstrap_peers": [],           # Manual seeds for internet scenarios (optional)
    "max_peers": 24,
    "peer_timeout_sec": 45,
    "ban_threshold": -20,            # Malicious-node reputation threshold

    # ---- Administration ----
    "admin_id": "ADMIN",             # The effective value is derived from the genesis hash (Chain.derived_admin_id)
    "admin_initialized": False,
    "system_name": "ChainChat",
    # ---- UI text (administrator-editable / announcements) ----
    "ui_texts": {},                  # {key: custom text}; empty values fall back to the built-in default
    "ui_announcements": [],          # [{title, text}] announcement blocks shown on the sign-in page
    "ui_hidden": [],                 # Text keys to hide (selected in the console)
    "ui_show_status": False,         # Whether the sign-in/chat pages show the "node · height · online · neighbours" status bar, off by default
    "ui_lang": "en",                 # Site-wide UI language: always "en" in the English edition (administrator console only)
    "ui_lan_access": False,          # Whether the local UI server listens on all interfaces (allows same-subnet browser access); loopback only by default
    # ---- Version updates ----
    "allow_update_check": True,      # Auto-check the network/chain for a higher version and prompt
    "update_latest_version": "",     # Latest version published by the administrator; empty means only online node versions are checked
    "update_download_url": "",       # Installer download address, http/https only
    "update_notes": "",              # Release notes shown in the client update dialog
    "update_direct_base": "",        # Direct-link download directory (http/https); builds "directory/filename" and auto-selects against node links
    "update_direct_links": {},       # Per-file direct-link mapping: {installer filename: full direct link}; takes priority over directory joining
    # ---- Content filtering (administrator console, empty list = no filtering) ----
    "register_filter_keywords": [],  # Reject registration IDs containing the keywords
    "chat_filter_keywords": [],      #  Reject direct/group/file messages containing the keywords
    # ---- IP access control (administrator console, empty list = no blocking) ----
    "blocked_ip_ranges": [],         # One IP or CIDR per line; matches block sign-in/registration
    "ip_block_message": "",          # Message returned when a blocked range matches; empty uses the built-in text in the current UI language
}

# Whitelist of keys the administrator may edit online (avoid breaking ports and other low-level parameters)
ADMIN_EDITABLE = {
    "max_passwords", "slot2_wipes_slot1", "slot3_self_destruct", "require_cert",
    "allow_group", "group_disband_enabled", "allow_file", "allow_save_history", "allow_add_friend",
    "allow_online_query", "max_file_mb", "file_chunk_kb",
    "nonfriend_msg_limit", "nonfriend_msg_window_sec",
    "allow_exp", "allow_coins", "exp_per_min_online", "exp_per_min_node",
    "coin_name", "coins_per_exp", "coins_per_min_online",
    "level_base_exp", "level_growth",
    "allow_subchain", "subchain_free_count", "subchain_extra_coins",
    "subchain_extra_min_level", "subchain_min_rep", "allow_coin_trade", "coin_trade_min", "coin_trade_max",
    "coin_trade_min_level",
    "coin_reward_onchain", "coin_reward_period_minutes", "coin_reward_max_per_period",
    "public_relay_enabled", "public_relay_host", "public_relay_port", "public_relay_tls",
    "relay_server_enabled",
    "test_mode", "keep_chain_local",
    "pow_difficulty", "shard_n", "shard_k", "entry_ttl_sec", "online_ttl_sec", "session_idle_sec",
    "asset_backup_enabled", "asset_backup_pieces", "asset_backup_threshold",
    "asset_backup_chain_pieces", "asset_backup_min_interval",
    "node_storage_enabled", "node_max_storage_mb", "node_exp_per_hour",
    "node_coins_per_gb_hour", "node_coins_per_served_gb",
    "node_score_uptime_weight", "node_score_storage_weight",
    "node_score_service_weight", "node_score_reputation_weight",
    "node_score_level_weight",
    "system_name",
    "ui_texts", "ui_announcements", "ui_hidden", "ui_show_status", "ui_lang",
    "allow_update_check", "update_latest_version", "update_download_url", "update_notes",
    "update_direct_base", "update_direct_links",
    "register_filter_keywords", "chat_filter_keywords",
    "blocked_ip_ranges",
    "ip_block_message",
    "bootstrap_peers",
}
KEYWORD_KEYS = {"register_filter_keywords", "chat_filter_keywords"}
PEER_KEYS = {"bootstrap_peers"}

BOOL_KEYS = {
    "slot2_wipes_slot1", "slot3_self_destruct", "require_cert", "allow_group",
    "allow_file", "allow_save_history", "allow_add_friend", "allow_online_query",
    "group_disband_enabled",
    "allow_exp", "allow_coins", "test_mode", "keep_chain_local",
    "ui_show_status", "node_storage_enabled", "allow_subchain", "allow_coin_trade",
    "coin_reward_onchain",
    "public_relay_enabled", "public_relay_tls", "relay_server_enabled",
    "allow_update_check", "ui_lan_access",
    "asset_backup_enabled",
}
INT_KEYS = {
    "max_passwords", "max_file_mb", "file_chunk_kb",
    "pow_difficulty", "shard_n", "shard_k", "entry_ttl_sec",
    "online_ttl_sec", "session_idle_sec",
    "level_base_exp", "node_max_storage_mb",
    "subchain_free_count", "subchain_extra_min_level", "subchain_min_rep", "public_relay_port",
    "coin_trade_min_level", "coin_reward_period_minutes",
    "nonfriend_msg_limit", "nonfriend_msg_window_sec",
    "asset_backup_pieces", "asset_backup_threshold",
    "asset_backup_chain_pieces", "asset_backup_min_interval",
}
FLOAT_KEYS = {"coins_per_exp", "coins_per_min_online", "level_growth",
              "coin_reward_max_per_period",
              "exp_per_min_online", "exp_per_min_node", "node_exp_per_hour",
              "node_coins_per_gb_hour", "node_coins_per_served_gb",
              "subchain_extra_coins", "coin_trade_min", "coin_trade_max",
              "node_score_uptime_weight", "node_score_storage_weight",
              "node_score_service_weight", "node_score_reputation_weight",
              "node_score_level_weight"}


def _is_private_ipv6(h: str) -> bool:
    """Whether an IPv6 address is an unreachable loopback / link-local / ULA / multicast / unspecified address."""
    low = str(h or "").lower()
    if low in ("::", "::1"):
        return True
    if low.startswith("fe8") or low.startswith(("fec", "fed", "fee", "fef")):
        return True  # fe80::/10 link-local
    if low.startswith(("fc", "fd")):
        return True  # fc00::/7 private ULA
    if low.startswith("ff"):
        return True  # ff00::/8 multicast
    return False


def valid_advertise_host(host) -> bool:
    """Whether the relay announcement address is valid: public IPv4 / global unicast IPv6 / hostname (DDNS).

    Rejects: empty values, whitespace, private / loopback / link-local / carrier CGNAT / multicast reserved addresses,
    single numeric segments (such as \"0\"), and invalid domain-like labels (underscores, leading/trailing hyphens, all-numeric last label).
    """
    h = str(host or "").strip().strip("[]")
    if not h or len(h) > 120:
        return False
    if any(ch.isspace() for ch in h):
        return False
    if ":" in h:
        try:
            socket.inet_pton(socket.AF_INET6, h)
        except (OSError, ValueError):
            return False
        return not _is_private_ipv6(h)
    labels = h.split(".")
    if all(lb.isdigit() for lb in labels):
        if len(labels) != 4:
            return False
        for lb in labels:
            if not lb or len(lb) > 3 or int(lb) > 255:
                return False
        a, b = int(labels[0]), int(labels[1])
        if a in (0, 10, 127) or a >= 224:                 # This network / private / loopback / multicast reserved
            return False
        if a == 169 and b == 254:                          # Link-local
            return False
        if a == 172 and 16 <= b <= 31:                     # 172.16-31 private
            return False
        if a == 192 and b == 168:                          # 192.168 private
            return False
        if a == 100 and 64 <= b <= 127:                    # Carrier CGNAT
            return False
        if h == "255.255.255.255":
            return False
        return True
    if len(labels) < 2 or labels[0].isdigit():             # Single-segment hostname / truncated IP that cannot resolve from outside
        return False
    for lb in labels:
        if not (1 <= len(lb) <= 63):
            return False
        if lb[0] == "-" or lb[-1] == "-":
            return False
        if not all(ch.isalnum() or ch == "-" for ch in lb):
            return False
    if labels[-1].isdigit():                               # An all-numeric last label means a truncated IP
        return False
    return True


def clean_peers(value) -> list:
    """Seed/relay entry list: host:port; newline or comma separated, de-duplicated, at most 32."""
    if isinstance(value, str):
        raw = value.replace(",", ",").replace(";", ";").replace("\n", ",")
        items = raw.split(",")
    elif isinstance(value, (list, tuple)):
        items = [str(x) for x in value]
    else:
        return []
    out, seen = [], set()
    for item in items:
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


def clean_keywords(value) -> list:
    """Normalise keywords from the console text box into a de-duplicated list, split by newline/half- and full-width commas/semicolons."""
    if isinstance(value, str):
        raw = value.replace(",", ",").replace(";", ";")
        raw = raw.replace("\n", ",").replace("\r", ",").replace(";", ",")
        items = raw.split(",")
    elif isinstance(value, (list, tuple)):
        items = [str(x) for x in value]
    else:
        return []
    out, seen = [], set()
    for item in items:
        word = str(item).strip()[:40]
        if not word or word in seen:
            continue
        seen.add(word)
        out.append(word)
        if len(out) >= 60:
            break
    return out


def coerce(key, value):
    """Convert administrator-submitted values by the default type"""
    if key == "blocked_ip_ranges":
        return clean_ip_ranges(value)
    if key in PEER_KEYS:
        return clean_peers(value)
    if key == "ip_block_message":
        return str(value or "").strip()[:200]
    if key in KEYWORD_KEYS:
        return clean_keywords(value)
    if key == "ui_lang":
        # English edition: the UI language is fixed to English, so any stored value normalises to "en"
        return "en"
    if key == "update_latest_version":
        return str(value or "").strip()[:40]
    if key == "update_download_url":
        return str(value or "").strip()[:1024]
    if key == "update_notes":
        return str(value or "").strip()[:2000]
    if key == "update_direct_base":
        raw = str(value or "").strip()[:1024]
        if not raw:
            return ""
        try:
            from urllib.parse import urlsplit
            parts = urlsplit(raw)
        except Exception:
            return ""
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return ""
        return raw.split("#")[0].rstrip("/")
    if key in BOOL_KEYS:
        if isinstance(value, str):
            return value.lower() in ("1", "true", "on", "yes")
        return bool(value)
    if key in INT_KEYS:
        return int(float(value))
    if key in FLOAT_KEYS:
        return float(value)
    return value


def clean_ui_texts(value) -> dict:
    """UI text: only key->short text, with count/length limits, so no big object is written into on-chain parameters."""
    if not isinstance(value, dict):
        return {}
    out, budget = {}, 40000
    for k, v in list(value.items())[:120]:
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        k, v = k.strip()[:60], v.strip()[:600]
        if not (k and v) or budget <= 0:
            continue
        out[k] = v
        budget -= len(v)
    return out


def clean_direct_links(value) -> dict:
    """Per-file direct-link mapping: {installer filename: full direct link}; http/https only, invalid entries dropped."""
    if not isinstance(value, dict):
        return {}
    from urllib.parse import urlsplit
    out = {}
    for k, v in list(value.items())[:20]:
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        name = k.strip()[:128]
        url = v.strip()[:1024]
        if not name or not url:
            continue
        if any(ord(ch) < 0x20 for ch in url):
            continue
        try:
            parts = urlsplit(url)
        except Exception:
            continue
        if parts.scheme not in ("http", "https") or not parts.netloc:
            continue
        out[name] = url.split("#")[0]
    return out


def clean_hidden(value) -> list:
    """Text keys to hide: at most 120 short strings."""
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:120]:
        if isinstance(item, str) and item.strip():
            out.append(item.strip()[:60])
    return out


def clean_announcements(value) -> list:
    """Announcement blocks: at most 20, title 120 chars, body 800 chars."""
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:20]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title", "")).strip()[:120]
        text = str(item.get("text", "")).strip()[:800]
        if text:
            out.append({"title": title, "text": text})
    return out


def merge(base: dict, overrides: dict) -> dict:
    out = dict(base)
    for k, v in overrides.items():
        if k in out:
            try:
                out[k] = coerce(k, v)
            except (TypeError, ValueError):
                continue
    out["ui_texts"] = clean_ui_texts(out.get("ui_texts"))
    out["ui_announcements"] = clean_announcements(out.get("ui_announcements"))
    out["ui_hidden"] = clean_hidden(out.get("ui_hidden"))
    out["update_direct_links"] = clean_direct_links(out.get("update_direct_links"))
    for key in KEYWORD_KEYS:
        out[key] = clean_keywords(out.get(key))
    out["blocked_ip_ranges"] = clean_ip_ranges(out.get("blocked_ip_ranges"))
    out["bootstrap_peers"] = clean_peers(out.get("bootstrap_peers"))
    out["ip_block_message"] = str(out.get("ip_block_message") or "").strip()[:200]
    # Hard constraints
    out["max_passwords"] = max(1, min(3, int(out["max_passwords"])))
    out["shard_k"] = max(2, int(out["shard_k"]))
    out["shard_n"] = max(out["shard_k"], int(out["shard_n"]))
    # On-chain asset shards: k must be less than n (at least 1 local lead shard), and
    # the on-chain shard count must be at least k (otherwise the chain alone cannot restore) and at most n-1.
    out["asset_backup_pieces"] = max(3, min(12, int(out["asset_backup_pieces"])))
    out["asset_backup_threshold"] = max(
        2, min(int(out["asset_backup_threshold"]), out["asset_backup_pieces"] - 1))
    out["asset_backup_chain_pieces"] = max(
        out["asset_backup_threshold"],
        min(int(out["asset_backup_chain_pieces"]), out["asset_backup_pieces"] - 1))
    out["asset_backup_min_interval"] = max(30, min(86400, int(out["asset_backup_min_interval"])))
    out["subchain_free_count"] = max(0, min(20, int(out["subchain_free_count"])))
    out["subchain_extra_min_level"] = max(1, min(200, int(out["subchain_extra_min_level"])))
    out["subchain_extra_coins"] = max(0.0, float(out["subchain_extra_coins"]))
    # EXP rate parameters allow decimals (such as 0.01), minimum 0, negatives rejected
    for _exp_key in ("exp_per_min_online", "exp_per_min_node", "node_exp_per_hour"):
        out[_exp_key] = max(0.0, float(out[_exp_key]))
    # Online grace: too small and a brief UI pause marks users offline; too large and they stay falsely online after dropping
    out["online_ttl_sec"] = max(30, min(3600, int(out["online_ttl_sec"])))
    # Session idle expiry: too short and a brief UI pause signs users out; too long and sessions linger after exit
    out["session_idle_sec"] = max(300, min(86400, int(out["session_idle_sec"])))
    out["coin_trade_min"] = max(0.01, float(out["coin_trade_min"]))
    out["coin_trade_max"] = max(out["coin_trade_min"], float(out["coin_trade_max"]))
    out["coin_trade_min_level"] = max(1, min(200, int(out["coin_trade_min_level"])))
    out["public_relay_host"] = str(out.get("public_relay_host") or "broker.emqx.io").strip()[:120]
    out["public_relay_port"] = max(1, min(65535, int(out["public_relay_port"])))
    out["public_relay_tls"] = bool(out.get("public_relay_tls", True))
    # Port and encryption mode must match: older versions persisted plaintext 1883 in chain/local preferences,
    # so after upgrading to TLS by default the old port sends a TLS handshake to a plaintext port and is disconnected.
    # On a standard-port/encryption mismatch, correct it by encryption mode; custom non-standard ports stay untouched.
    if out["public_relay_tls"] and out["public_relay_port"] == 1883:
        out["public_relay_port"] = 8883
    elif not out["public_relay_tls"] and out["public_relay_port"] == 8883:
        out["public_relay_port"] = 1883
    out.pop("relay_advertise_host", None)
    return out
