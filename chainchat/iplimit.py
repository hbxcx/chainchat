"""IP access control: the administrator configures a set of IP / CIDR ranges that block sign-in style operations.

Notes:
- Only identity-establishing entries are intercepted (sign-in, registration, administrator initialisation, certificate
  import, join network); the signed-in local console is not, so a bad rule never locks the administrator out.
- IPv4/IPv6 loopback is always allowed, so the local window always works.
- Single IP or CIDR (IPv4/IPv6), one per line; invalid entries are ignored."""
from __future__ import annotations

import ipaddress
from typing import Iterable, List


def _normalize_ip(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    # Strip possible ports, brackets and scheme prefixes
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.strip("[]")
    if text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def clean_ip_ranges(value) -> List[str]:
    """Normalise the console text box into a canonical IP/CIDR list, de-duplicated and count-limited."""
    if isinstance(value, str):
        raw = value.replace(",", ",").replace(";", ";")
        raw = raw.replace("\r", "\n").replace(";", "\n").replace(",", "\n")
        items = raw.split("\n")
    elif isinstance(value, (list, tuple)):
        items = [str(x) for x in value]
    else:
        return []
    out, seen = [], set()
    for item in items:
        text = str(item or "").strip()
        if not text or text.startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            single = _normalize_ip(text)
            if not single:
                continue
            network = ipaddress.ip_network(single + ("/128" if ":" in single else "/32"),
                                           strict=False)
        canonical = str(network)
        if canonical in seen:
            continue
        seen.add(canonical)
        out.append(canonical)
        if len(out) >= 200:
            break
    return out


def is_loopback(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(addr or "").strip())
        return ip.is_loopback
    except ValueError:
        return False


def is_blocked(addr: str, ranges: Iterable[str]) -> bool:
    """Whether the address matches a blocked range; loopback is always allowed and invalid addresses count as no match."""
    if is_loopback(addr):
        return False
    try:
        ip = ipaddress.ip_address(str(addr or "").strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    for item in ranges or []:
        try:
            if ip in ipaddress.ip_network(str(item).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False
