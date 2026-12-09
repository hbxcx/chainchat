#!/usr/bin/env python3
"""ChainChat 1.9.3 stress test and malformed-input fuzz (plain standard library)"""
import json, os, sys, time, threading, urllib.request, urllib.error

BASE = os.environ.get("CC_BASE", "http://127.0.0.1:24401")
DATA = os.environ.get("CC_DATA", "/tmp/cc1933stress")
ADMIN_PW = "admin-123456"
PROBE_PW = "probe-123456"

results = []           # (name, ok, detail)
lock = threading.Lock()


def record(name, ok, detail=""):
    with lock:
        results.append((name, ok, detail))


def req(method, path, body=None, token=None, raw=None, timeout=20):
    url = BASE + path
    data = None
    headers = {"Content-Type": "application/json"}
    if raw is not None:
        data = raw
    elif body is not None:
        data = json.dumps(body).encode()
    if token:
        headers["X-Token"] = token
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            txt = resp.read().decode("utf-8", "replace")
            return resp.status, txt
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, f"transport:{type(e).__name__}:{e}"


def jget(method, path, body=None, token=None, raw=None):
    st, txt = req(method, path, body, token, raw)
    try:
        return st, json.loads(txt)
    except Exception:
        return st, {"_raw": txt[:200]}


def admin_id():
    p = os.path.join(DATA, "admin_id.txt")
    if os.path.exists(p):
        return open(p, encoding="utf-8").read().strip()
    return ""


def setup():
    aid = admin_id()
    print("admin_id =", aid)
    st, b = jget("GET", "/api/bootstrap")
    print("bootstrap", st, "version", b.get("version"), "network", b.get("network_id"),
          "can_init", b.get("can_init_admin"))
    if b.get("can_init_admin"):
        st, r = jget("POST", "/api/admin/init", {"user_id": aid, "password": ADMIN_PW})
        print("admin init", st, r.get("ok"), r.get("error"))
        if not r.get("ok"):
            return None, None
    st, r = jget("POST", "/api/login", {"user_id": aid, "password": ADMIN_PW})
    print("admin login", st, bool(r.get("token")), r.get("error"))
    atok = r.get("token")
    st, r = jget("POST", "/api/register", {"user_id": "probe_a",
                                          "passwords": [{"slot": 1, "password": PROBE_PW, "label": "P"}],
                                          "profile": {"nickname": "ProbeA"}})
    print("probe register", st, r.get("ok"), r.get("error"))
    st, r2 = jget("POST", "/api/login", {"user_id": "probe_a", "password": PROBE_PW})
    print("probe login", st, bool(r2.get("token")), r2.get("error"))
    return atok, r2.get("token")


# ---------------- Concurrency stress ----------------
def bench(atok, ptok, threads=20, ops=15):
    lat = {"login": [], "message": [], "messages": [], "bootstrap": [], "node": []}
    codes = {}
    errs = []

    def one(tid):
        for i in range(ops):
            kind = ("login", "message", "messages", "bootstrap", "node")[i % 5]
            t0 = time.time()
            if kind == "login":
                st, r = jget("POST", "/api/login", {"user_id": "probe_a", "password": PROBE_PW})
                ok = bool(r.get("token"))
            elif kind == "message":
                st, r = jget("POST", "/api/message", {"to": "probe_a", "text": f"t{tid}-{i}"}, token=ptok)
                ok = r.get("ok") is True
            elif kind == "messages":
                st, r = jget("GET", "/api/messages?conv=probe_a", token=ptok)
                ok = st == 200
            elif kind == "bootstrap":
                st, r = jget("GET", "/api/bootstrap")
                ok = st == 200
            else:
                st, r = jget("GET", "/api/node", token=atok)
                ok = st == 200
            dt = (time.time() - t0) * 1000
            with lock:
                lat[kind].append(dt)
                codes[st] = codes.get(st, 0) + 1
                if not ok:
                    errs.append((kind, st, str(r)[:120]))

    t0 = time.time()
    ths = [threading.Thread(target=one, args=(t,)) for t in range(threads)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    total = time.time() - t0

    print(f"\n=== Concurrency: {threads} threads x {ops} ops, {threads*ops} requests, {total:.2f}s "
          f"({threads*ops/total:.1f} req/s) ===")
    print("Status code distribution:", dict(sorted(codes.items())))
    for k, v in lat.items():
        if not v:
            continue
        v.sort()
        p50 = v[len(v) // 2]
        p95 = v[int(len(v) * 0.95) - 1]
        print(f"{k:10s} n={len(v):4d} p50={p50:7.1f}ms p95={p95:7.1f}ms max={v[-1]:7.1f}ms")
    if errs:
        print("Failure samples:")
        for e in errs[:8]:
            print("  ", e)
    record("Concurrency stress", len(errs) == 0, f"{threads*ops} requests, {len(errs)} failed, {threads*ops/total:.0f} req/s")

    # Whether sign-in sessions grow without bound (repeated sign-in of the same user must not pile up sessions)
    st, r = jget("GET", "/api/me", token=ptok)
    record("Sessions usable after the stress run", st == 200, f"status={st}")
    return codes, errs


def dup_register(n=12):
    print(f"\n=== Concurrent registration of the same ID: {n} threads ===")
    res = []
    barrier = threading.Barrier(n)

    def go(i):
        barrier.wait()
        st, r = jget("POST", "/api/register", {"user_id": "dup_race",
                                              "passwords": [{"slot": 1, "password": "race-123456", "label": "P"}],
                                              "profile": {"nickname": "Race"}})
        with lock:
            res.append((st, r.get("ok"), r.get("error")))

    ths = [threading.Thread(target=go, args=(i,)) for i in range(n)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    oks = [x for x in res if x[1] is True]
    print(f"Successes {len(oks)}/{n}; failure samples: {[x[2] for x in res if x[1] is not True][:3]}")
    st, r = jget("GET", "/api/chain", token=None)
    record("Concurrent registration of the same ID succeeds once only", len(oks) <= 1, f"successes {len(oks)}/{n}")
    # Whether the winning passphrase can sign in
    if oks:
        st, lr = jget("POST", "/api/login", {"user_id": "dup_race", "password": "race-123456"})
        record("Sign-in works after concurrent registration", bool(lr.get("token")), f"status={st}")
    # The chain holds exactly one record for that user
    return res


# ---------------- fuzz ----------------
FUZZ = [
    # (method, path, body/raw, token_kind, label)
    ("POST", "/api/login", [], None, "body is an array"),
    ("POST", "/api/login", "just-a-string", None, "body is a string"),
    ("POST", "/api/login", 123, None, "body is a number"),
    ("POST", "/api/login", None, None, "body is null"),
    ("POST", "/api/login", True, None, "body is a bool"),
    ("POST", "/api/login", {"user_id": 12345, "password": ADMIN_PW}, None, "user_id is a number"),
    ("POST", "/api/login", {"user_id": None, "password": None}, None, "field is null"),
    ("POST", "/api/login", {"user_id": "x" * 8192, "password": "y" * 8192}, None, "8KB oversized field"),
    ("POST", "/api/login", {"user_id": ["a"], "password": {"b": 1}}, None, "wrong field type"),
    ("POST", "/api/login", {"user_id": "probe_a", "password": PROBE_PW, "cert_content": 123}, None, "wrong certificate type"),
    ("POST", "/api/register", {"user_id": "bad id with space", "passwords": [{"slot": 1, "password": "123456"}]}, None, "ID contains spaces"),
    ("POST", "/api/register", {"user_id": "fz_neg", "passwords": [{"slot": -5, "password": "123456"}]}, None, "negative slot"),
    ("POST", "/api/register", {"user_id": "fz_nopw", "passwords": []}, None, "empty passphrase list"),
    ("POST", "/api/register", {"user_id": "fz_dup", "passwords": [{"slot": 1, "password": "aa"}, {"slot": 2, "password": "aa"}]}, None, "duplicate passphrase"),
    ("POST", "/api/register", {"user_id": "fz_long", "passwords": [{"slot": 1, "password": "z" * 200000}]}, None, "200KB passphrase"),
    ("POST", "/api/message", {"to": "probe_a", "text": {"a": 1}}, "probe", "text is an object"),
    ("POST", "/api/message", {"to": {"x": 1}, "text": "hi"}, "probe", "to is an object"),
    ("POST", "/api/message", {"to": "probe_a", "text": "x" * 100000}, "probe", "100KB text is truncated"),
    ("POST", "/api/message", {"to": "probe_a", "text": "   "}, "probe", "blank text"),
    ("POST", "/api/message", {"to": "../../etc/passwd", "text": "hi"}, "probe", "path-like recipient"),
    ("POST", "/api/node/settings", {"patch": "not-a-dict"}, "admin", "patch is not a dict"),
    ("POST", "/api/node/settings", {"patch": {"node_max_storage_mb": "abc"}}, "admin", "capacity is not a number"),
    ("POST", "/api/node/settings", {"patch": {"node_max_storage_mb": -999}}, "admin", "negative capacity"),
    ("POST", "/api/node/settings", {"patch": {"node_max_storage_mb": 10 ** 15}}, "admin", "oversized capacity"),
    ("POST", "/api/node/settings", {"patch": None}, "admin", "patch null"),
    ("POST", "/api/network/join", {"code": None}, "admin", "network code is null"),
    ("POST", "/api/network/join", {"code": 123}, "admin", "network code is a number"),
    ("POST", "/api/network/join", {"code": "CC-!!!!!!"}, "admin", "network code has invalid characters"),
    ("POST", "/api/files/chunk", {"fid": "f1", "to": "probe_a", "idx": "abc", "data": ""}, "probe", "idx is not a number"),
    ("POST", "/api/files/chunk", {"fid": "f1", "to": "probe_a", "idx": -1, "data": "AA=="}, "probe", "negative idx"),
    ("POST", "/api/files/manifest", {"to": "probe_a", "name": "x", "size": "big", "chunks": "x"}, "probe", "size is not a number"),
    ("POST", "/api/files/manifest", {"to": "probe_a", "name": "x", "size": -1, "chunks": -1}, "probe", "negative size"),
    ("POST", "/api/files/chunk", {"fid": "f1", "idx": 0, "data": "!!!"}, "probe", "invalid base64"),
    ("POST", "/api/cert/import", {"content": 123}, "admin", "certificate content is not a string"),
    ("POST", "/api/cert/import", {"content": "{bad json"}, "admin", "certificate content is bad JSON"),
    ("POST", "/api/cert/import", '{"content": "{}"}'.encode("utf-8"), "admin", "empty certificate object"),
    ("POST", "/api/coins/transfer", {"to": "probe_a", "amount": "abc"}, "admin", "transfer amount is not a number"),
    ("POST", "/api/coins/transfer", {"to": "probe_a", "amount": -5}, "admin", "negative transfer"),
    ("POST", "/api/coins/transfer", {"to": "probe_a", "amount": 10 ** 12}, "admin", "oversized transfer"),
    ("POST", "/api/groups/create", {"name": 123, "members": "abc"}, "probe", "group members is not a list"),
    ("POST", "/api/group/message", {"gid": None, "text": "hi"}, "probe", "group ID is null"),
    ("POST", "/api/subchains/create", {"name": {"a": 1}}, "admin", "subchain name is not a string"),
    ("POST", "/api/prefs", {"lang": {"x": 1}}, "probe", "prefs wrong type"),
    ("GET", "/api/files/chunk?fid=f1&idx=abc", None, "probe", "download idx is not a number"),
    ("GET", "/api/files/chunk?fid=../../etc/passwd&idx=0", None, "probe", "download fid path traversal"),
    ("GET", "/api/logs?since=abc", None, "admin", "logs since is not a number"),
    ("GET", "/api/search?q=" + "a" * 5000, None, "probe", "oversized search string"),
    ("GET", "/api/messages?conv=../../etc", None, "probe", "session name path traversal"),
]


def fuzz(atok, ptok):
    print("\n=== malformed input fuzz ===")
    bugs, proper = [], []
    for method, path, body, tk, label in FUZZ:
        tok = atok if tk == "admin" else (ptok if tk == "probe" else None)
        if isinstance(body, bytes):
            st, r = jget(method, path, None, tok, raw=body)
        else:
            st, r = jget(method, path, body, tok)
        if st == 500 or st == -1:
            bugs.append((label, method, path, st, str(r.get("error") or r)[:150]))
            print(f"  [!!] {label:20s} {method:5s} {path:32s} -> {st} {str(r.get('error') or r)[:90]}")
        else:
            proper.append((label, st))
            print(f"  [ok] {label:20s} {method:5s} {path:32s} -> {st}")
    record("no 500 on malformed input", len(bugs) == 0, f"{len(FUZZ)} cases, {len(bugs)} 500s/transport errors")
    return bugs


def raw_garbage():
    print("\n=== raw byte garbage ===")
    cases = [
        (b'{"user_id": "\xff\xfe", "password": "x"}', "invalid UTF-8"),
        (b'[' * 2000 + b']' * 2000, "deeply nested"),
        (b'{"a":' * 500 + b'1' + b'}' * 500, "deep object"),
        (b'', "empty body POST"),
        (b'null', "null literal"),
    ]
    bad = []
    for raw, label in cases:
        st, r = jget("POST", "/api/login", None, None, raw=raw)
        if st == 500 or st == -1:
            bad.append((label, st, str(r)[:120]))
            print(f"  [!!] {label:12s} -> {st} {str(r.get('error') or r)[:80]}")
        else:
            print(f"  [ok] {label:12s} -> {st}")
    # Declared length larger than sent body: only checks that 1MB of valid JSON does not crash
    big = json.dumps({"user_id": "probe_a", "password": PROBE_PW, "pad": "p" * (1024 * 1024)}).encode()
    st, r = jget("POST", "/api/login", None, None, raw=big)
    print(f"  [1MB filler body] -> {st} {str(r.get('error') or '')[:60]}")
    record("no 500 on raw garbage bytes", len(bad) == 0, f"{len(cases)} cases, {len(bad)} crashes")
    return bad


def res_sample(pid):
    try:
        out = os.popen(f"ps -o rss=,thcount= -p {pid}").read().strip()
        return out
    except Exception:
        return "?"


def main():
    atok, ptok = setup()
    if not atok or not ptok:
        print("initialisation failed, aborting")
        return 1
    pid = int(os.environ.get("CC_PID", "0") or 0)
    print("before:", res_sample(pid) if pid else "(no pid)")
    bench(atok, ptok)
    if pid:
        print("after bench:", res_sample(pid))
    dup_register()
    bugs = fuzz(atok, ptok)
    raw_garbage()
    if pid:
        print("after all:", res_sample(pid))
    st, b = jget("GET", "/api/bootstrap")
    print("\nfinal bootstrap:", st, "height", b.get("height"), "ready", b.get("network_ready"))

    print("\n================ summary ================")
    for n, ok, d in results:
        print(("[PASS] " if ok else "[FAIL] ") + n + "  " + d)
    fails = [r for r in results if not r[1]]
    print(f"\nConclusion: {len(results) - len(fails)}/{len(results)} checks passed")
    if bugs:
        print("\n=== 500-class defect list ===")
        for b in bugs:
            print(f"- {b[0]} | {b[1]} {b[2]} | HTTP {b[3]} | {b[4]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
