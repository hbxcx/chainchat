"""On-chain asset shard (EXP/coin) self-test: slice onto the chain, keep the lead, restore by merging, chat history never returns

Usage: CHAINCHAT_ATREST=file python3 tests/smoke_asset_shards.py"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("CHAINCHAT_ATREST", "file")
os.environ.setdefault("CHAINCHAT_LOCAL_ONLY", "1")

from chainchat.core import Core  # noqa: E402


def ok(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("  " + str(extra) if extra else ""))
    if not cond:
        raise SystemExit(1)


d = tempfile.mkdtemp(prefix="ccasset_")
core = Core(d, p2p_port=41860)
try:
    reg = core.accounts.register("alice_01",
                                 [{"slot": 1, "password": "alice-main-123",
                                   "label": "main"}],
                                 {"nickname": "Alice", "signature": "hi"})
    ok("register", bool(reg.get("cert")))
    login = core.accounts.login("alice_01", "alice-main-123", reg["cert"])
    ok("login", login.get("token"))
    sess = core.accounts.sessions[login["token"]]
    dk = sess["identity"]["data_key"]

    # Create some EXP and chat history; EXP goes into the ledger, chat history must not
    sess["state"]["exp"] = 37.5
    sess["state"]["coins"] = 2.0
    sess["state"]["messages"] = {"bob": [{"from": "bob", "text": "secret-chat"}]}
    core.accounts.write_state(sess["user_id"], sess["slot"], sess["state"], dk)

    res = core.backup_assets_to_chain(sess)
    ok("backup ok", res.get("ok"), res)
    ok("chain pieces = 4", res.get("chain_pieces") == 4, res.get("chain_pieces"))
    ok("lead pieces = 1", res.get("lead_pieces") == 1, res.get("lead_pieces"))

    rows = core.chain.shard_blobs("alice_01", 1)
    ok("shard_blob on chain", len(rows) == 4, len(rows))
    ok("no chat text on chain",
       all("secret-chat" not in (r.get("blob") or "") for r in rows))
    ok("tx verified", core.chain.verify_all() is True)

    leads = core._read_asset_leads("alice_01", 1)
    ok("lead file kept", len(leads) == 1, len(leads))
    ok("lead has no chat text", "secret-chat" not in json.dumps(leads))

    # The lead is also embedded in the certificate: exported with the bundle, so after reinstall or clearing the local lead it can restore
    cert = core.accounts.load_cert("alice_01")
    cert_leads = (cert or {}).get("asset_leads", {}).get("1", [])
    ok("lead embedded in cert", len(cert_leads) == 1, len(cert_leads))
    ok("cert lead matches file",
       cert_leads and cert_leads[0]["blob"] == leads[0]["blob"])

    # Delete only the local lead file; the lead in the certificate still completes the merge restore
    os.remove(core._asset_lead_path("alice_01", 1))
    got_cert = core.recover_assets_from_chain("alice_01", 1, dk)
    ok("recover from cert-embedded lead", got_cert is not None)
    ok("exp restored from cert lead",
       float(got_cert["assets"]["exp"]) == 37.5, got_cert["assets"])

    # Certificate bundle export/import round trip: the lead travels with it, so both the local certificate and lead file can be cleared
    bundle = core.accounts.export_cert_bundle("alice_01", "alice-main-123")
    ok("cert bundle exported", bundle is not None)
    core.accounts._clear_cert("alice_01")
    try:
        os.remove(core._asset_lead_path("alice_01", 1))
    except OSError:
        pass
    ok("local cert + lead cleared", core.accounts.load_cert("alice_01") is None
       and not os.path.exists(core._asset_lead_path("alice_01", 1)))
    imp = core.accounts.import_cert_bundle(bundle, "alice-main-123")
    ok("cert bundle imported", imp.get("user_id") == "alice_01", imp)
    ok("lead restored from bundle",
       len(core._read_asset_leads("alice_01", 1)) == 1)
    got_bundle = core.recover_assets_from_chain("alice_01", 1, dk)
    ok("recover after bundle reimport",
       got_bundle is not None and float(got_bundle["assets"]["exp"]) == 37.5)

    got = core.recover_assets_from_chain("alice_01", 1, dk)
    ok("recover from chain + lead", got is not None)
    ok("exp restored", float(got["assets"]["exp"]) == 37.5, got["assets"])
    ok("coins in snapshot", float(got["assets"]["coins"]) == 2.0, got["assets"])
    ok("no messages in snapshot", "messages" not in got["assets"])

    # Simulates close cleanup: state files removed, the lead kept by design
    state_path = core.accounts.state_path("alice_01", 1)
    ok("state file exists", os.path.exists(state_path))
    core.accounts.purge_slot("alice_01", 1, drop_remote=True)
    ok("state file cleared", not os.path.exists(state_path))
    ok("lead survives purge", len(core._read_asset_leads("alice_01", 1)) == 1)

    # Delete the local lead too; 4 on-chain shards (k=3) alone must still restore
    core._drop_asset_leads("alice_01", 1)
    got2 = core.recover_assets_from_chain("alice_01", 1, dk)
    ok("recover without lead", got2 is not None)
    ok("exp restored w/o lead", float(got2["assets"]["exp"]) == 37.5)

    # When sign-in yields an empty-shell state, the merge hook restores the EXP
    from chainchat.identity import default_state
    empty = default_state("alice_01", 1, "Alice")
    merged = core.merge_assets_into_state("alice_01", 1, empty, dk)
    ok("merge exp", float(merged.get("exp") or 0) == 37.5, merged.get("exp"))
    ok("merge keeps messages empty", merged.get("messages") == {})

    # Without a neighbour shard anchor, recover_shards must fall back to the asset ledger
    rs = core.recover_shards("alice_01", 1, dk)
    ok("recover_shards falls back to ledger", rs is not None)
    ok("fallback exp", float(rs.get("exp") or 0) == 37.5, rs.get("exp"))
    ok("fallback no messages", rs.get("messages") == {})

    # Back up again after time passes (rolling batch); the latest batch restores
    sess["state"]["exp"] = 88.0
    core._asset_last.pop("alice_01", None)
    core._asset_sig.pop("alice_01", None)
    res2 = core.backup_assets_to_chain(sess)
    ok("second batch", res2.get("batch") and res2["batch"] != res["batch"])
    got3 = core.recover_assets_from_chain("alice_01", 1, dk)
    ok("latest batch wins", float(got3["assets"]["exp"]) == 88.0, got3["assets"])

    status = core.asset_backup_status()
    ok("status items", len(status.get("items") or []) == 1, status)
finally:
    try:
        core.stop()
    except Exception:
        pass
    shutil.rmtree(d, ignore_errors=True)

print("ALL PASS")
