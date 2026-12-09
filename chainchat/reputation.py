"""On-chain reputation score: extensible factor interface.

Scores are stored per account (user_id) in the main-chain state:
- ``rep_announce`` transactions are signed by the account and announce locally observed raw factors
  (hosted shard count, online time, challenge success rate);
- ``endorse`` transactions record other accounts\' adoption of this account (revocable).

A new factor only needs :func:`register_factor` with a weight and a function;
``compute`` includes it in the weighted total, sharing one definition with existing factors."""

from typing import Callable, Dict, List

# Factor table: [{"key", "label", "weight", "fn"}]; fn(ctx, raw) -> 0..100 sub-score
FACTORS: List[dict] = []


def register_factor(key: str, weight: float,
                    fn: Callable[[dict, dict], float], label: str = "") -> None:
    """Register (or replace) a reputation factor.

    ``ctx`` provides ``uid``, ``endorsements``, ``registry``, ``state``;
    ``raw`` is the account\'s announced raw factor snapshot. Returns a 0..100 sub-score.
    """
    global FACTORS
    key = str(key or "").strip()
    if not key:
        raise ValueError("factor key required")
    FACTORS = [f for f in FACTORS if f["key"] != key]
    FACTORS.append({"key": key, "label": label or key,
                    "weight": max(0.0, float(weight)), "fn": fn})


def _clamp100(v: float) -> float:
    try:
        return max(0.0, min(100.0, float(v)))
    except (TypeError, ValueError):
        return 0.0


def _factor_host_count(ctx: dict, raw: dict) -> float:
    """Hosted shard count: shards held now + historic hosting count, capped at 100."""
    shards = int(raw.get("shards_stored", 0) or 0)
    puts = int(raw.get("shard_puts", 0) or 0)
    return _clamp100(shards * 10 + puts * 2)


def _factor_host_duration(ctx: dict, raw: dict) -> float:
    """Hosting time: cumulative online seconds; full marks at about 100 hours."""
    seconds = int(raw.get("uptime_seconds", 0) or 0)
    return _clamp100(seconds / 3600.0)


def _factor_challenge(ctx: dict, raw: dict) -> float:
    """Storage challenge success rate; a neutral 50 when there is no challenge history."""
    passed = int(raw.get("challenges_passed", 0) or 0)
    failed = int(raw.get("challenges_failed", 0) or 0)
    total = passed + failed
    if total <= 0:
        return 50.0
    return _clamp100(passed / total * 100.0)


def _factor_endorsement(ctx: dict, raw: dict) -> float:
    """Adoptions by other accounts: 20 points each, full marks at 5."""
    count = int(len(ctx.get("endorsements") or {}))
    return _clamp100(count * 20.0)


# Built-in default factors; the caller may override weights from settings, and new factors register after this.
register_factor("host_count", 0.30, _factor_host_count, "Hosted shards")
register_factor("host_duration", 0.30, _factor_host_duration, "Hosting duration")
register_factor("challenge", 0.15, _factor_challenge, "Challenge reliability")
register_factor("endorsement", 0.25, _factor_endorsement, "Endorsements")


def compute(uid: str, state: dict, registry: dict) -> dict:
    """Compute an account\'s on-chain reputation score with the factor breakdown.

    Returns ``score`` (0..100), ``factors`` (sub-scores and weights),
    ``endorsers`` (adopters) and ``announce`` (the latest announced snapshot).
    """
    uid = str(uid or "")
    rep_state = state.get("rep") or {}
    announce = rep_state.get(uid) or {}
    raw = announce.get("factors") or {}
    endors = (state.get("endorsements") or {}).get(uid) or {}
    ctx = {"uid": uid, "endorsements": endors,
           "registry": registry or {}, "state": state or {}}

    parts: List[dict] = []
    total_w = 0.0
    for f in FACTORS:
        try:
            sub = float(f["fn"](ctx, raw))
        except Exception:
            sub = 0.0
        sub = _clamp100(sub)
        parts.append({"key": f["key"], "label": f["label"],
                      "weight": round(f["weight"], 3),
                      "score": round(sub, 1)})
        total_w += float(f["weight"])
    score = 0.0
    if total_w > 0:
        score = sum(p["score"] * p["weight"] for p in parts) / total_w
    return {
        "score": round(score, 1),
        "factors": parts,
        "endorsement_count": len(endors),
        "endorsers": sorted(endors.keys()),
        "announce_ts": int(announce.get("ts", 0) or 0),
        "announce_node": str(announce.get("node", "") or ""),
        "has_announce": bool(announce),
    }


def endorse_map(state: dict) -> Dict[str, Dict[str, int]]:
    return state.get("endorsements") or {}
