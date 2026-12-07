"""The platform's public IP address (what scanned targets and the threat map see).

Set PUBLIC_IP to state it, or PUBLIC_IP_LOOKUP=off to never ask an outside service (air-gapped or
privacy-sensitive installations). Otherwise it is looked up at api.ipify.org once an hour.
"""
from __future__ import annotations

import os
import threading
import time

_lock = threading.Lock()
_cache: dict[str, object] = {"at": 0.0, "ip": ""}
TTL_SECONDS = 3600


def lookup_enabled() -> bool:
    return os.getenv("PUBLIC_IP_LOOKUP", "on").strip().lower() not in {"off", "0", "false", "no"}


def public_ip(timeout: float = 5) -> str:
    fixed = os.getenv("PUBLIC_IP", "").strip()
    if fixed:
        return fixed[:45]
    if not lookup_enabled():
        return ""
    with _lock:
        if time.time() - float(_cache["at"]) < TTL_SECONDS:
            return str(_cache["ip"])
    try:
        import requests

        ip = requests.get("https://api.ipify.org", timeout=timeout).text.strip()[:45]
    except Exception:
        ip = ""
    with _lock:
        _cache.update(at=time.time(), ip=ip)
    return ip
