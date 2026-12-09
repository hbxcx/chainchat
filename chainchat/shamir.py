"""Shamir secret sharing (GF(256), k-of-n threshold)"""
from __future__ import annotations

import os
from typing import List, Tuple

# GF(256) multiplication table, primitive polynomial 0x11B, primitive element 3
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    # Multiply by 3: e ^ xtime(e)
    _xt = (((_x << 1) ^ (0x11B if _x & 0x80 else 0)) & 0xFF)
    _x = _x ^ _xt
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("gf256 div by zero")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _eval_poly(coeffs: List[int], x: int) -> int:
    """Horner evaluation; coeffs[0] is the constant term (the secret byte)"""
    acc = 0
    for c in reversed(coeffs):
        acc = _mul(acc, x) ^ c
    return acc


def split_bytes(secret: bytes, n: int, k: int) -> List[Tuple[int, bytes]]:
    """Split secret into n shares, any k of which restore it. Returns [(x, share_bytes)]"""
    if k < 1 or k > n or n > 255:
        raise ValueError("invalid threshold parameters")
    shares = [bytearray() for _ in range(n)]
    for byte in secret:
        coeffs = [byte] + [int.from_bytes(os.urandom(1), "big") for _ in range(k - 1)]
        for idx in range(n):
            x = idx + 1
            shares[idx].append(_eval_poly(coeffs, x))
    return [(i + 1, bytes(s)) for i, s in enumerate(shares)]


def combine(shares: List[Tuple[int, bytes]]) -> bytes:
    """Lagrange interpolation, recovering the secret at x=0"""
    if not shares:
        raise ValueError("no shares")
    length = len(shares[0][1])
    if any(len(s) != length for _, s in shares):
        raise ValueError("share length mismatch")
    secret = bytearray()
    xs = [x for x, _ in shares]
    for pos in range(length):
        acc = 0
        for i, (xi, data) in enumerate(shares):
            num, den = 1, 1
            for j, xj in enumerate(xs):
                if i == j:
                    continue
                num = _mul(num, xj)
                den = _mul(den, xi ^ xj)
            coeff = _mul(num, _div(1, den))
            acc ^= _mul(data[pos], coeff)
        secret.append(acc)
    return bytes(secret)


if __name__ == "__main__":
    data = b"chainchat-shard-test-" + os.urandom(8)
    sh = split_bytes(data, 6, 4)
    assert combine(sh[:4]) == data
    assert combine([sh[0], sh[2], sh[4], sh[5]]) == data
    assert combine(sh[1:5]) == data
    print("[ok] Shamir 4-of-6 split/combine passed")
