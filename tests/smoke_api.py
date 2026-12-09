"""Single-node smoke test: registration / multi-slot / friends / messages / files / shards / administrator / self-destruct

Usage: python3 tests/smoke_api.py http://127.0.0.1:8091"""
import base64
import json
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8091"


def call(path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data,
                                method="POST" if data else "GET")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        print("HTTP", e.code, path, e.read().decode()[:200])
        raise


def ok(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("  " + extra if extra else ""))
    if not cond:
        raise SystemExit(1)


boot = call("/api/bootstrap")
ok("bootstrap", boot["settings"]["system_name"])

adm = call("/api/admin/init", {"password": "admin-123456"})
ok("admin init", adm.get("token"))
atoken = adm["token"]
ok("admin stats", call("/api/admin/stats", token=atoken)["total_users"] == 0)

alice = call("/api/register", {
    "user_id": "alice_01", "profile": {"nickname": "Alice"},
    "passwords": [
        {"slot": 1, "password": "alice-main-123", "label": "primary passphrase"},
        {"slot": 2, "password": "alice-duress-123", "label": "second passphrase"},
        {"slot": 3, "password": "alice-burn-123", "label": "third passphrase"},
    ]})
ok("alice register", alice.get("token"))
atk = alice["token"]
ok("three password slots", len(alice["cert"]["slots"]) == 3)

exp = call("/api/cert/export", {"password": "alice-main-123"}, atk)
raw = base64.b64decode(exp["bundle"])
ok("cert bundle magic", raw[:5] == b"CCRT1")
ok("cert bundle no plaintext",
   b"alice_01" not in raw and b'"slots"' not in raw)
imp = call("/api/cert/import", {"bundle": exp["bundle"],
                                "password": "alice-main-123"})
ok("cert bundle reimport", imp["user_id"] == "alice_01" and imp["slots"] == 3)
try:
    call("/api/cert/import", {"bundle": exp["bundle"],
                              "password": "wrong-pw-123"})
    ok("cert bundle wrong password rejected", False)
except Exception:
    ok("cert bundle wrong password rejected", True)

bob = call("/api/register", {
    "user_id": "bob_02", "profile": {"nickname": "Bob"},
    "passwords": [{"slot": 1, "password": "bob-main-123", "label": "primary passphrase"}]})
btk = bob["token"]
ok("bob register", bool(btk))

try:
    call("/api/register", {"user_id": "bob_02",
                           "passwords": [{"slot": 1, "password": "xxxxxx"}]})
    ok("duplicate id rejected", False)
except Exception:
    ok("duplicate id rejected", True)

try:
    call("/api/files/manifest", {"to": "bob_02", "name": "x.bin",
                                 "size": 10, "chunks": 1, "fid": "f_nf"}, atk)
    ok("non-friend file rejected", False)
except Exception:
    ok("non-friend file rejected", True)

call("/api/friends/add", {"to": "bob_02"}, atk)
ok("friend request", True)
req_before = call("/api/me", token=btk)["requests"]
ok("bob sees request", len(req_before) == 1)
ok("request not accepted yet", req_before[0].get("accepted") is False)
call("/api/friends/accept", {"to": "alice_01"}, btk)
me_b_after = call("/api/me", token=btk)
reqs_after = me_b_after["requests"]
ok("request row kept as accepted", len(reqs_after) == 1 and
   reqs_after[0].get("accepted") is True)
ok("bob friend list", any(f["user_id"] == "alice_01" for f in me_b_after["friends"]))
me_a = call("/api/me", token=atk)
ok("alice friend list", any(f["user_id"] == "bob_02" for f in me_a["friends"]))
ok("friend list masked in public chain view",
   call("/api/chain", token=atk)["friends"] == {})

call("/api/message", {"to": "bob_02", "text": "Hello, this is an end-to-end encrypted message"}, atk)
msgs = call("/api/me", token=btk)["messages"].get("alice_01", [])
ok("bob received msg", len(msgs) == 1 and "end-to-end" in msgs[0]["text"])
call("/api/message", {"to": "alice_01", "text": "Got it, encryption works"}, btk)
ok("alice received reply",
   len(call("/api/me", token=atk)["messages"].get("bob_02", [])) == 2)

ok("online list", len([u for u in call("/api/online", token=atk)["users"]
                       if u["local"]]) >= 2)

# ---- On-chain reputation: announce / endorse / revoke / subchain threshold ----
rep0 = call("/api/rep", token=atk)
ok("rep view factors", rep0["score"] >= 0 and len(rep0["factors"]) == 4)
rep_pub = call("/api/rep/announce", {}, atk)["rep"]
ok("rep announced on chain", rep_pub["has_announce"] is True and
   rep_pub["score"] >= 0)

call("/api/rep/endorse", {"target": "bob_02", "active": True}, atk)
rep_b = call("/api/rep?target=bob_02", token=atk)
ok("endorsement counted", rep_b["endorsement_count"] == 1 and
   rep_b.get("i_endorsed") is True)
rep_b_self = call("/api/rep?target=bob_02", token=btk)
ok("endorsee does not see self endorsement", rep_b_self.get("i_endorsed") is False)
try:
    call("/api/rep/endorse", {"target": "alice_01"}, atk)
    ok("self endorsement rejected", False)
except Exception:
    ok("self endorsement rejected", True)
try:
    call("/api/rep/endorse", {"target": "ghost_999"}, atk)
    ok("endorse unknown rejected", False)
except Exception:
    ok("endorse unknown rejected", True)

online = call("/api/online", token=atk)["users"]
bob_row = next(u for u in online if u["user_id"] == "bob_02")
ok("online row carries rep", "rep" in bob_row and "i_endorsed" in bob_row)

call("/api/rep/endorse", {"target": "bob_02", "active": False}, atk)
ok("endorsement revoked",
   call("/api/rep?target=bob_02", token=atk)["endorsement_count"] == 0)

q0 = call("/api/subchains", token=atk)
ok("subchain quota rep fields", "min_rep" in q0 and "my_rep" in q0 and
   "rep_ok" in q0 and q0["min_rep"] == 0)
call("/api/admin/settings", {"patch": {"subchain_min_rep": 99}}, atoken)
q1 = call("/api/subchains", token=atk)
ok("subchain rep gate fails", q1["rep_ok"] is False and q1["can_create"] is False)
try:
    call("/api/subchains/create", {"name": "threshold test chain"}, atk)
    ok("create subchain below rep rejected", False)
except Exception:
    ok("create subchain below rep rejected", True)
call("/api/admin/settings", {"patch": {"subchain_min_rep": 0}}, atoken)
ok("rep gate restored", call("/api/subchains", token=atk)["rep_ok"] is True)

payload = b"ChainChat file chunk test " * 300
fid = "f_test_001"
call("/api/files/manifest", {"to": "bob_02", "name": "test.bin",
                             "size": len(payload), "chunks": 1, "fid": fid}, atk)
call("/api/files/chunk", {"fid": fid, "to": "bob_02", "idx": 0,
                          "data": base64.b64encode(payload).decode()}, atk)
got = call(f"/api/files/chunk?fid={fid}&from=alice_01&idx=0", token=btk)
ok("file chunk transfer", got["ok"] and base64.b64decode(got["data"]) == payload)

g = call("/api/groups/create", {"name": "test group", "members": ["bob_02"]}, atk)
ok("group created", bool(g.get("gid")))
call("/api/group/message", {"gid": g["gid"], "text": "hello group"}, atk)
ok("group message", g["gid"] in call("/api/me", token=btk)["messages"])

bk = call("/api/backup/export", {"password": "backup-123456"}, atk)
bkraw = base64.b64decode(bk["bundle"])
ok("backup bundle magic", bkraw[:5] == b"CCBK1")
ok("backup bundle no plaintext",
   b"alice_01" not in bkraw and b'"messages"' not in bkraw)
try:
    call("/api/backup/import", {"bundle": bk["bundle"],
                                "password": "wrong-backup-1"})
    ok("backup wrong password rejected", False)
except Exception:
    ok("backup wrong password rejected", True)
bki = call("/api/backup/import", {"bundle": bk["bundle"],
                                   "password": "backup-123456"})
ok("backup import summary", bki["user_id"] == "alice_01" and bki["height"] >= 1,
   str(bki))

sh = call("/api/shard/replicate", {}, atk)
ok("shamir shards", sh["k"] >= 1 and len(sh["holders"]) >= 2, str(sh["holders"]))
ok("anchor on chain", len(call("/api/chain", token=atk)["anchors"].get("alice_01", [])) >= 1)
ok("chain integrity", call("/api/chain", token=atk)["verification"]["valid"])

call("/api/admin/settings", {"patch": {"allow_save_history": False,
                                       "coin_name": "test coin",
                                       "exp_per_min_online": 5}}, atoken)
me = call("/api/me", token=atk)
ok("admin settings applied",
   me["settings"]["allow_save_history"] is False and me["coin_name"] == "test coin")

du = call("/api/login", {"user_id": "alice_01", "password": "alice-duress-123"})
ok("slot2 decoy login", du["slot"] == 2)
ok("slot2 empty friends", len(du["state"]["friends"]) == 0)
p1 = call("/api/login", {"user_id": "alice_01", "password": "alice-main-123"})
ok("slot2 wiped slot1 chats", len(p1["state"]["messages"]) == 0)

call("/api/password/change", {"old": "alice-main-123", "new": "alice-main-456"},
     p1["token"])
try:
    call("/api/login", {"user_id": "alice_01", "password": "alice-main-123"})
    ok("old password rejected", False)
except Exception:
    ok("old password rejected", True)
p1b = call("/api/login", {"user_id": "alice_01", "password": "alice-main-456"})
ok("new password works", bool(p1b.get("token")))

call("/api/friends/block", {"to": "bob_02"}, p1b["token"])
try:
    call("/api/message", {"to": "bob_02", "text": "should fail"}, p1b["token"])
    ok("blocked send rejected", False)
except Exception:
    ok("blocked send rejected", True)
call("/api/friends/unblock", {"to": "bob_02"}, p1b["token"])

sd = call("/api/login", {"user_id": "alice_01", "password": "alice-burn-123"})
ok("slot3 self destruct", sd.get("self_destructed") is True)
# Third passphrase = full local wipe: chain, network code and sessions go together, so the old token must become invalid
try:
    call("/api/admin/stats", token=atoken)
    ok("slot3 wiped local chain", False)
except Exception:
    ok("slot3 wiped local chain", True)
boot2 = call("/api/bootstrap")
ok("slot3 leaves no admin",
   bool(boot2.get("needs_admin_init") or boot2.get("can_init_admin")),
   f"needs_admin_init={boot2.get('needs_admin_init')} height={boot2.get('height')}")
ok("slot3 new network code", boot2.get("network_id") != boot["network_id"],
   f"{boot.get('network_id')} -> {boot2.get('network_id')}")

print("\nall single-node smoke tests passed ✅")
