"""Cross-node integration test: chain sync / friend broadcast / message relay / cross-machine files / shard restore

Preconditions: node A initialised via smoke_api.py, node B joined A with --peer.
Usage: python3 tests/smoke_cross.py http://127.0.0.1:8091 http://127.0.0.1:8092 /path/to/b/state"""
import base64
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request

A = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8091"
B = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8092"
B_STATE_DIR = sys.argv[3] if len(sys.argv) > 3 else ""


def call(base, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data,
                                 method="POST" if data else "GET")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        print("HTTP", e.code, base, path, e.read().decode()[:200])
        raise


def ok(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("  " + extra if extra else ""))
    if not cond:
        raise SystemExit(1)


ba = bb = None
for _ in range(20):
    ba = call(A, "/api/bootstrap")
    bb = call(B, "/api/bootstrap")
    if bb["height"] >= ba["height"] and bb["height"] > 0 and bb["peers"] > 0:
        break
    time.sleep(1.5)
print(f"A height={ba['height']} users={ba['users']} peers={ba['peers']} / "
      f"B height={bb['height']} users={bb['users']} peers={bb['peers']}")
ok("B synced chain from A", bb["height"] == ba["height"] and bb["peers"] > 0)

carol = call(B, "/api/register", {
    "user_id": "carol_03", "profile": {"nickname": "Carol"},
    "passwords": [{"slot": 1, "password": "carol-main-123", "label": "primary passphrase"}]})
ctk = carol["token"]
ok("register on B", bool(ctk))
time.sleep(4)
ba = call(A, "/api/bootstrap")
ok("A accepted B's block", ba["users"] >= 2, f"users={ba['users']} height={ba['height']}")

bob = call(A, "/api/login", {"user_id": "bob_02", "password": "bob-main-123"})
btk = bob["token"]
call(B, "/api/friends/add", {"to": "bob_02"}, ctk)
time.sleep(3)
call(A, "/api/friends/accept", {"to": "carol_03"}, btk)
time.sleep(2)

call(A, "/api/rep/announce", {}, btk)
call(A, "/api/rep/endorse", {"target": "carol_03", "active": True}, btk)
time.sleep(2)
rep_b = call(B, "/api/rep?target=bob_02", token=ctk)
ok("announce synced to B", rep_b["has_announce"] is True, str(rep_b))
rep_c = call(B, "/api/rep?target=carol_03", token=ctk)
ok("endorsement synced to B", rep_c["endorsement_count"] == 1, str(rep_c))

call(B, "/api/message", {"to": "bob_02", "text": "cross-node encrypted message: B->A"}, ctk)
msgs = []
for _ in range(12):
    msgs = call(A, "/api/me", token=btk)["messages"].get("carol_03", [])
    if msgs:
        break
    time.sleep(1.5)
ok("A received message from B", bool(msgs),
   json.dumps(msgs[-1:], ensure_ascii=False)[:80] if msgs else "")

call(A, "/api/message", {"to": "carol_03", "text": "reply: A->B works"}, btk)
reply = []
for _ in range(12):
    reply = call(B, "/api/me", token=ctk)["messages"].get("bob_02", [])
    if reply:
        break
    time.sleep(1.5)
ok("B received reply from A", bool(reply))

payload = b"cross-node file transfer test " * 200
fid = "f_cross_01"
call(B, "/api/files/manifest", {"to": "bob_02", "name": "cross.bin",
                                "size": len(payload), "chunks": 1, "fid": fid}, ctk)
call(B, "/api/files/chunk", {"fid": fid, "to": "bob_02", "idx": 0,
                             "data": base64.b64encode(payload).decode()}, ctk)
got = call(A, f"/api/files/chunk?fid={fid}&from=carol_03&idx=0", token=btk)
ok("cross-node file chunk", got.get("ok") and base64.b64decode(got["data"]) == payload,
   f"{len(payload)}B")

sh = call(B, "/api/shard/replicate", {}, ctk)
ok("advertised to remote neighbour",
   any(not h.startswith("self") for h in sh["holders"]), str(sh["holders"]))

call(B, "/api/logout", {}, ctk)
if B_STATE_DIR:
    for f in glob.glob(os.path.join(B_STATE_DIR, "state", "carol_03.*.enc")):
        os.remove(f)
re = call(B, "/api/login", {"user_id": "carol_03", "password": "carol-main-123"})
ok("state recovered from neighbour shards", re.get("recovered") is True,
   f"recovered={re.get('recovered')} friends={len(re['state']['friends'])}")

ca = call(A, "/api/chain", token=btk)
cb = call(B, "/api/chain", token=re["token"])
ok("A chain valid", ca["verification"]["valid"])
ok("B chain valid", cb["verification"]["valid"])
ok("same chain height",
   ca["verification"]["height"] == cb["verification"]["height"],
   f"{ca['verification']['height']} vs {cb['verification']['height']}")

print("\nall cross-node tests passed ✅")
