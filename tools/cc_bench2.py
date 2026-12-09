#!/usr/bin/env python3
"""Revised concurrency stress test + sustained load observation"""
import json, os, sys, time, threading, urllib.request, urllib.error
from collections import Counter

BASE = "http://127.0.0.1:24401"
ADMIN = open("/tmp/cc1933stress/admin_id.txt").read().strip()
ADMIN_PW = "admin-123456"


def call(method, path, body=None, token=None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    if token:
        h["X-Token"] = token
    r = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), time.time() - t0
    except urllib.error.HTTPError as e:
        try:
            b = json.loads(e.read() or b"{}")
        except Exception:
            b = {}
        return e.code, b, time.time() - t0
    except Exception as e:
        return -1, {"_err": f"{type(e).__name__}:{e}"}, time.time() - t0


def ensure_user(uid, pw):
    st, r, _ = call("POST", "/api/register", {"user_id": uid, "passwords": [{"slot": 1, "password": pw, "label": "P"}], "profile": {"nickname": uid}})
    if not r.get("ok"):
        print(f"register {uid}: {st} {r.get('error')}")
    st, r, _ = call("POST", "/api/login", {"user_id": uid, "password": pw})
    if not r.get("token"):
        print(f"login {uid}: {st} {r}")
    return r.get("token")


def stats(lat):
    lat = sorted(lat)
    n = len(lat)
    return (f"n={n} p50={lat[n//2]:.0f}ms p95={lat[int(n*0.95)-1]:.0f}ms max={lat[-1]:.0f}ms")


def bench(a_tok, b_tok, threads=15, ops=12):
    lat = {"send": [], "inbox": [], "bootstrap": [], "node": [], "chain": []}
    codes, errs = Counter(), []
    lock = threading.Lock()

    def one(tid):
        for i in range(ops):
            kind = ("send", "send", "inbox", "bootstrap", "node", "chain")[i % 6]
            if kind == "send":
                st, r, d = call("POST", "/api/message", {"to": "probe_b", "text": f"load-{tid}-{i}"}, a_tok)
                ok = r.get("ok") is True
            elif kind == "inbox":
                st, r, d = call("GET", "/api/messages?conv=probe_b", token=a_tok)
                ok = st == 200
            elif kind == "bootstrap":
                st, r, d = call("GET", "/api/bootstrap")
                ok = st == 200
            elif kind == "node":
                st, r, d = call("GET", "/api/node", token=a_tok)
                ok = st == 200
            else:
                st, r, d = call("GET", "/api/chain", token=a_tok)
                ok = st == 200
            with lock:
                lat[kind].append(d * 1000)
                codes[st] += 1
                if not ok:
                    errs.append((kind, st, str(r.get("error") or r.get("_err") or r)[:90]))

    t0 = time.time()
    ths = [threading.Thread(target=one, args=(t,)) for t in range(threads)]
    for t in ths: t.start()
    for t in ths: t.join()
    total = time.time() - t0
    print(f"\n=== Concurrency {threads}x{ops} = {threads*ops} requests, {total:.2f}s, {threads*ops/total:.0f} req/s ===")
    print("Status codes:", dict(codes))
    for k, v in lat.items():
        if v:
            print(f"  {k:9s} {stats(v)}")
    print(f"Failed {len(errs)}")
    for e in Counter(x[2] for x in errs).most_common(6):
        print("   ", e[1], "x", e[0])


def soak(a_tok, b_tok, seconds=180):
    print(f"\n=== Sustained load {seconds}s (about 8 mixed read/write requests per second) ===")
    stop = time.time() + seconds
    pid = int(open("/tmp/cc1933stress.realpid").read().strip())
    samples = []

    def rss():
        out = os.popen(f"ps -o rss= -p {pid}").read().strip()
        return int(out) // 1024 if out.isdigit() else -1

    def threads():
        out = os.popen(f"ps -M {pid} | wc -l").read().strip()
        return int(out) - 1 if out.isdigit() else -1

    def worker(tid):
        i = 0
        while time.time() < stop:
            if i % 4 == 0:
                call("POST", "/api/message", {"to": "probe_b", "text": f"soak-{tid}-{i}"}, token=a_tok)
            elif i % 4 == 1:
                call("GET", "/api/messages?conv=probe_b", token=a_tok)
            elif i % 4 == 2:
                call("GET", "/api/bootstrap")
            else:
                call("GET", "/api/node", token=a_tok)
            i += 1
            time.sleep(0.15 + (tid % 3) * 0.05)

    ths = [threading.Thread(target=worker, args=(t,)) for t in range(6)]
    for t in ths: t.start()
    t0 = time.time()
    while time.time() < stop:
        time.sleep(15)
        samples.append((int(time.time() - t0), rss(), threads()))
        print(f"  t={samples[-1][0]:3d}s rss={samples[-1][1]}MB threads={samples[-1][2]}")
    for t in ths: t.join()
    st, r, _ = call("GET", "/api/bootstrap")
    print(f"  final bootstrap {st} height={r.get('height')} ready={r.get('network_ready')}")
    if samples:
        first, last = samples[0], samples[-1]
        print(f"  RSS change {first[1]} -> {last[1]} MB ({(last[1]-first[1]):+d}), threads {first[2]} -> {last[2]}")




def main():
    a_tok = ensure_user("probe_a", "probe-123456") or ""
    b_tok = ensure_user("probe_b", "probe-123456") or ""
    if not a_tok or not b_tok:
        print("Sign-in failed, aborting"); return 1
    bench(a_tok, b_tok)
    soak(a_tok, b_tok, int(sys.argv[1]) if len(sys.argv) > 1 else 180)
    return 0


if __name__ == "__main__":
    sys.exit(main())
