"""Online earnings on-chain settlement self-test: coin_reward credits only the sender, is idempotent per period, and restores without double claims

Usage: CHAINCHAT_ATREST=file python3 tests/smoke_coin_reward.py"""
import os
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("CHAINCHAT_ATREST", "file")
os.environ.setdefault("CHAINCHAT_LOCAL_ONLY", "1")

from chainchat.core import Core  # noqa: E402
from chainchat.chain import make_tx  # noqa: E402


def ok(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("  " + str(extra) if extra else ""))
    if not cond:
        raise SystemExit(1)


d = tempfile.mkdtemp(prefix="ccrew_")
core = Core(d, p2p_port=41861)
try:
    reg = core.accounts.register("carol_01",
                                 [{"slot": 1, "password": "carol-main-123",
                                   "label": "main"}],
                                 {"nickname": "Carol", "signature": "hi"})
    login = core.accounts.login("carol_01", "carol-main-123", reg["cert"])
    sess = core.accounts.sessions[login["token"]]
    state = sess["state"]

    # 1) Unsettled earnings stay local until settlement and never reach the chain
    state["coins"] = 5.0
    state["_unsettled_coins"] = 3.0
    ok("no chain balance before settle",
       float((core.chain.state.get("coin_balances") or {}).get("carol_01", 0) or 0) == 0)

    # 2) Settlement: the on-chain balance grows and the pending amount shrinks
    got = core.settle_coin_rewards(force=True)
    bal = float((core.chain.state.get("coin_balances") or {}).get("carol_01", 0) or 0)
    ok("settled amount", abs(got["settled"] - 3.0) < 1e-6, got)
    ok("chain balance credited", abs(bal - 3.0) < 1e-6, bal)
    ok("unsettled cleared", abs(float(state.get("_unsettled_coins", 0)) - 0.0) < 1e-6,
       state.get("_unsettled_coins"))
    ok("reward ledger recorded",
       len(core.chain.state.get("coin_reward_ledger") or []) == 1)

    # 3) Replay the same period: inserting a new (user, period) transaction must be ignored
    period = int(state.get("_last_reward_period") or 0)
    replay = make_tx("coin_reward", "carol_01",
                     {"to": "carol_01", "amount": 99.0, "period": period},
                     sess["identity"]["ed_seed"], slot=1, ts=int(time.time()))
    before = bal
    ok("replay tx accepted into pool", core.chain.add_tx(replay))
    core.chain.mine()
    after = float((core.chain.state.get("coin_balances") or {}).get("carol_01", 0) or 0)
    ok("replay ignored (same period)", abs(after - before) < 1e-6, after - before)

    # 4) The next period works
    nxt = make_tx("coin_reward", "carol_01",
                  {"to": "carol_01", "amount": 2.5, "period": period + 1},
                  sess["identity"]["ed_seed"], slot=1, ts=int(time.time()) + 3600)
    ok("next period accepted", core.chain.add_tx(nxt))
    core.chain.mine()
    after2 = float((core.chain.state.get("coin_balances") or {}).get("carol_01", 0) or 0)
    ok("next period credited", abs(after2 - (before + 2.5)) < 1e-6, after2)

    # 5) No crediting others (to must equal the sender)
    other = make_tx("coin_reward", "carol_01",
                    {"to": "alice_01", "amount": 5.0, "period": period + 2},
                    sess["identity"]["ed_seed"], slot=1, ts=int(time.time()) + 3600)
    ok("third-party credit accepted into pool", core.chain.add_tx(other))
    core.chain.mine()
    ok("third-party credit ignored",
       float((core.chain.state.get("coin_balances") or {}).get("alice_01", 0) or 0) == 0)

    # 6) Restore: the balance comes from the chain and every transfer hash is marked claimed, never credited twice
    # First let another account really transfer 1.0 in (full transfer path, no hand-edited chain state)
    reg2 = core.accounts.register("dave_02",
                                  [{"slot": 1, "password": "dave-main-123",
                                    "label": "main"}],
                                  {"nickname": "Dave"})
    login2 = core.accounts.login("dave_02", "dave-main-123", reg2["cert"])
    dave = core.accounts.sessions[login2["token"]]
    dave["state"]["coins"] = 1.0
    dave["state"]["exp"] = 400.0   # Reaches the transfer level threshold
    core.transfer_coins(dave, "carol_01", 1.0, "gift")
    inbound = [x for x in (core.chain.state.get("coin_ledger") or [])
               if x.get("to") == "carol_01"]
    ok("inbound transfer on chain", len(inbound) == 1, len(inbound))
    sess["state"]["messages"] = {}
    core.backup_assets_to_chain(sess)
    restored = core.recover_shards("carol_01", 1, sess["identity"]["data_key"])
    ok("recovery produced a state", bool(restored))
    ok("restored coins from chain balance",
       abs(float(restored["coins"]) - (after2 + 1.0)) < 1e-6, restored.get("coins"))
    ok("transfer marked claimed (no double credit)",
       str(inbound[0].get("hash")) in (restored.get("claimed_coin_txs") or []))

    print("ALL PASS")
finally:
    try:
        core.stop()
    except Exception:
        pass
    shutil.rmtree(d, ignore_errors=True)
