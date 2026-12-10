"""Attacks aimed at one country, built only from real records.

Each row says: an attack of some type, from a source IP / country, against a destination IP /
hostname in the country, when, and which source reported it. The sources:

  * IDS / firewall / SIEM events sent to this console (`monitoring_events`, POST
    /api/operations/monitoring/events). They can carry every field.
  * Failed sign-ins to this console from public IP addresses (audit log). The destination is this
    console, so they only count for the console's own country.
  * ransomware.live: organisations in the country that ransomware groups claim on their leak sites.
    A claim names the victim and its website but never the attackers' addresses.

The threat map's own feeds (SANS DShield, Feodo Tracker, ThreatFox) say where attacks come from, not
which country they hit, so they cannot list attacks on a country and are not used here.

A field no source supplies is returned as None and the response says which sources could fill it.
Nothing is guessed: a destination counts for a country only when its public IP geolocates there, it
is a private address on this console's own network (placed by the console's public IP), or a
ransomware claim names the country.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.services import live_threat_map as ltm

DNS_TTL_SECONDS = 6 * 3600
DNS_BATCH_SECONDS = 4.0  # the longest one request waits for DNS answers
MAX_EVENTS = 5000  # newest monitoring events / failed sign-ins examined per request

_dns_cache: dict[tuple[str, str], tuple[float, str | None]] = {}
_dns_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="country-attacks-dns")

FIELDS = ("attack_type", "source_ip", "source_country", "destination_ip", "destination_hostname")

SOURCE_LABELS = {
    "monitoring": "IDS / firewall events sent to this console",
    "console_signin": "Failed sign-ins to this console",
    "ransomware_live": "ransomware.live (leak-site claims)",
    "threat_map_feeds": "Threat map feeds (DShield, Feodo Tracker, ThreatFox)",
}

# Where common sensors put each field (Suricata EVE, Snort, Zeek, pfSense, Wazuh, generic webhooks).
SRC_PATHS = (("src_ip",), ("source_ip",), ("srcip",), ("src",), ("attacker_ip",), ("remote_ip",), ("client_ip",),
             ("id.orig_h",), ("data", "srcip"), ("source", "ip"))
DST_PATHS = (("dest_ip",), ("dst_ip",), ("destination_ip",), ("dstip",), ("dst",), ("target_ip",),
             ("id.resp_h",), ("data", "dstip"), ("destination", "ip"))
# Not a bare "host": Suricata uses it for the sensor's own name, which is not the destination.
DST_HOST_PATHS = (("dest_hostname",), ("destination_hostname",), ("dest_host",), ("dst_host",), ("http", "hostname"),
                  ("tls", "sni"), ("agent", "name"), ("destination", "domain"))
TYPE_PATHS = (("attack_type",), ("alert", "signature"), ("signature",), ("rule", "description"), ("alert", "category"),
              ("category",), ("msg",))

EVENT_LABELS = {"ids_alert": "IDS alert", "firewall_block": "Firewall block"}

SIGNIN_REASONS = {
    "bad_credentials": "wrong password",
    "unknown_user": "unknown user name",
    "bad_mfa_code": "wrong MFA code",
    "inactive": "disabled account",
}

FIELD_HELP = {
    "attack_type": "The sensor sent no event type or signature.",
    "source_ip": ("Ransomware leak-site claims never publish the attackers' IP addresses. IDS / firewall alerts from "
                  "the attacked network (Suricata, Snort, Zeek, pfSense, Wazuh) sent to this console carry them."),
    "source_country": ("Comes from geolocating the source IP, so it is known only when the source IP is (or the "
                       "address is not in the geolocation database)."),
    "destination_ip": ("The record gave no address and DNS has none for the named host. IDS / firewall alerts carry "
                       "the attacked address."),
    "destination_hostname": ("No host name was reported, none of your assets has this address, and reverse DNS has no "
                             "name for it."),
}

_HOST_RE = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*")


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------
def _ip(value: Any) -> str | None:
    """A valid IP address from a field (an IPv4 address may carry a :port), else None."""
    text = str(value or "").strip()
    candidates = [text, text.strip("[]")]
    if text.count(":") == 1:
        candidates.append(text.split(":", 1)[0])
    for candidate in candidates:
        if not candidate:
            continue
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def _internal(ip: str) -> bool:
    """Private, loopback, link-local, reserved or multicast: not a place on the internet."""
    return not ltm._public(ip)


def _host(value: Any) -> str | None:
    """A DNS name from a hostname, URL or host:port, lower-cased; None for IP literals and junk."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        host = (urlsplit(text if "//" in text else "//" + text).hostname or "").strip(".").lower()
    except ValueError:
        return None
    if not host or _ip(host) or not _HOST_RE.fullmatch(host):
        return None
    return host


def _dig(data: Any, paths: tuple[tuple[str, ...], ...]) -> Any:
    for path in paths:
        cur = data
        for key in path:
            cur = cur.get(key) if isinstance(cur, dict) else None
        if cur not in (None, "", [], {}):
            return cur
    return None


def _iso(value: Any) -> str | None:
    """ISO 8601 (UTC) from a datetime or a date/time string; None if it cannot be read."""
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value or "").strip()
        if not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


# ---------------------------------------------------------------------------------------------
# DNS: forward for named hosts, reverse for addresses. Cached, and time-boxed per request.
# ---------------------------------------------------------------------------------------------
def _dns_lookup(kind: str, value: str) -> str | None:
    try:
        if kind == "A":
            addrs = [info[4][0] for info in socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)]
            return next((a for a in addrs if ":" not in a), addrs[0] if addrs else None)
        return (socket.gethostbyaddr(value)[0] or "").strip(".").lower() or None
    except (OSError, UnicodeError, ValueError):
        return None


def resolve_many(queries: list[tuple[str, str]]) -> dict[tuple[str, str], str | None]:
    """Answers for ("A", hostname) and ("PTR", ip) queries. Waits at most DNS_BATCH_SECONDS in total;
    a query still unanswered is None this time and is asked again on a later request."""
    now = time.time()
    out: dict[tuple[str, str], str | None] = {}
    pending = {}
    for q in dict.fromkeys(queries):
        cached = _dns_cache.get(q)
        if cached and now - cached[0] < DNS_TTL_SECONDS:
            out[q] = cached[1]
        else:
            pending[q] = _dns_pool.submit(_dns_lookup, *q)
    if pending:
        wait(list(pending.values()), timeout=DNS_BATCH_SECONDS)
        for q, fut in pending.items():
            out[q] = fut.result() if fut.done() else None
            if fut.done():
                _dns_cache[q] = (time.time(), out[q])
    return out


# ---------------------------------------------------------------------------------------------
# Context: this console's address, the user's assets
# ---------------------------------------------------------------------------------------------
def console_hostname() -> str | None:
    """The console's DNS name from FRONTEND_BASE_URL, unless it is a local-only name."""
    host = _host(os.getenv("FRONTEND_BASE_URL", ""))
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".lan", ".internal")):
        return None
    return host


class _Assets:
    """The user's own assets, to name a destination address or to address a destination name."""

    def __init__(self, db: Session):
        from app.models.asset import Asset

        self.by_ip: dict[str, Any] = {}
        self.by_host: dict[str, Any] = {}
        for a in db.query(Asset).filter(Asset.is_active.is_(True)).all():
            ip = _ip(a.ip_address)
            if ip:
                self.by_ip.setdefault(ip, a)
            for name in (a.hostname, a.url, a.asset_name):
                host = _host(name)
                if host:
                    self.by_host.setdefault(host, a)

    def name_for(self, ip: str) -> str | None:
        a = self.by_ip.get(ip)
        return a.hostname.strip() if a and _host(a.hostname) else None

    def ip_for(self, host: str) -> str | None:
        a = self.by_host.get(host)
        return _ip(a.ip_address) if a else None


# ---------------------------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------------------------
def _row(**fields) -> dict:
    row = {
        "time": None, "time_precision": "exact", "reported_at": None, "attack_type": None, "severity": None,
        "source_ip": None, "source_country": None, "source_cc": None,
        "destination_ip": None, "destination_hostname": None, "destination_name": None, "destination_basis": None,
        "data_source": None, "data_source_label": None, "reference": None,
    }
    row.update(fields)
    row["data_source_label"] = row["data_source_label"] or SOURCE_LABELS.get(row["data_source"])
    return row


def _locate_sources(rows: list[dict]) -> None:
    """Source country from the offline geolocation database; internal addresses say so."""
    public = [r["source_ip"] for r in rows if r["source_ip"] and not _internal(r["source_ip"])]
    geo = ltm.geolocate(public) if public else {}
    for r in rows:
        ip = r["source_ip"]
        if not ip:
            continue
        if _internal(ip):
            r["source_country"] = "Internal network"
            continue
        g = geo.get(ip)
        if g:
            r["source_country"] = g.get("country") or None
            r["source_cc"] = (g.get("cc") or "").upper() or None


def _monitoring_rows(db: Session, cc: str, cutoff: datetime, home: dict | None, assets: _Assets) -> tuple[list[dict], dict]:
    from app.models.operations import MonitoringEvent

    received = db.query(MonitoringEvent).count()
    events = (db.query(MonitoringEvent).filter(MonitoringEvent.created_at >= cutoff)
              .order_by(MonitoringEvent.created_at.desc()).limit(MAX_EVENTS).all())

    staged = []
    for ev in events:
        payload = ev.payload if isinstance(ev.payload, dict) else {}
        dst_ip = _ip(_dig(payload, DST_PATHS)) or _ip(ev.target)
        dst_host = _host(_dig(payload, DST_HOST_PATHS)) or _host(ev.target)
        basis = "reported by the sensor"
        if not dst_ip and dst_host and assets.ip_for(dst_host):
            dst_ip, basis = assets.ip_for(dst_host), "address from your assets"
        if dst_ip and not dst_host:
            dst_host = assets.name_for(dst_ip)
        signature = str(_dig(payload, TYPE_PATHS) or "").strip()
        kind = EVENT_LABELS.get(ev.event_type, ev.event_type)
        attack_type = kind or signature or None
        if signature and kind and signature.lower() != kind.lower():
            attack_type = f"{kind}: {signature}"
        count = payload.get("count")
        if attack_type and isinstance(count, int) and count > 1:
            attack_type += f" ({count} attempts)"
        staged.append([ev, dst_ip, dst_host, basis, attack_type, _ip(_dig(payload, SRC_PATHS))])

    # A destination named but not addressed: ask DNS.
    dns = resolve_many([("A", s[2]) for s in staged if not s[1] and s[2]])
    for s in staged:
        if not s[1] and s[2] and dns.get(("A", s[2])):
            s[1], s[3] = dns[("A", s[2])], "address from DNS"
    geo = ltm.geolocate([s[1] for s in staged if s[1] and not _internal(s[1])])
    home_cc = ((home or {}).get("cc") or "").upper()

    rows, unlocated, outbound = [], 0, 0
    for ev, dst_ip, dst_host, basis, attack_type, src_ip in staged:
        if not dst_ip:
            unlocated += 1
            continue
        if src_ip and _internal(src_ip) and not _internal(dst_ip):
            # From inside the network out to the internet (e.g. a malware call-home): the internet
            # address is not the one being attacked, so it is not an attack on that address's country.
            outbound += 1
            continue
        if _internal(dst_ip):
            if not home_cc:
                unlocated += 1
                continue
            if home_cc != cc:
                continue
            basis = f"{basis}; private address on this console's network"
        else:
            g = geo.get(dst_ip)
            if not g:
                unlocated += 1
                continue
            if (g.get("cc") or "").upper() != cc:
                continue
        rows.append(_row(
            time=_iso(ev.created_at), attack_type=attack_type, severity=ev.severity, source_ip=src_ip,
            destination_ip=dst_ip, destination_hostname=dst_host, destination_basis=basis,
            data_source="monitoring", data_source_label=f"{ev.source} (sent to this console)",
        ))

    # A public destination without a name: ask reverse DNS.
    ptr = resolve_many([("PTR", r["destination_ip"]) for r in rows
                        if not r["destination_hostname"] and not _internal(r["destination_ip"])])
    for r in rows:
        name = ptr.get(("PTR", r["destination_ip"])) if not r["destination_hostname"] else None
        if name:
            r["destination_hostname"] = name
            r["destination_basis"] += "; name from reverse DNS"

    if not received:
        return rows, {"status": "no_data", "rows": 0, "note": (
            "No IDS, firewall or SIEM events have been sent to this console. Forward Suricata EVE alerts or pfSense "
            "firewall logs to POST /api/operations/monitoring/alerts with an analyst API key (see the operations "
            "guide) and they appear here.")}
    note = f"{len(events)} event{'' if len(events) == 1 else 's'} in the period, {len(rows)} aimed at this country"
    if outbound:
        note += f"; {outbound} outbound from your network left out"
    note += f"; {unlocated} could not be placed (no usable destination address)." if unlocated else "."
    return rows, {"status": "ok" if rows else "no_data", "rows": len(rows), "note": note}


def _signin_rows(db: Session, cc: str, cutoff: datetime, home: dict | None) -> tuple[list[dict], dict]:
    from app.models.finding import AuditLog
    from app.services.public_ip import public_ip

    if not home:
        return [], {"status": "unavailable", "rows": 0, "note": (
            "This console's location is unknown (its public IP could not be found), so its sign-in failures "
            "cannot be placed in a country.")}
    if (home.get("cc") or "").upper() != cc:
        return [], {"status": "not_applicable", "rows": 0, "note": (
            f"This console is in {home.get('country') or home.get('cc')}; its sign-in failures are listed there.")}

    failures = (db.query(AuditLog).filter(AuditLog.action == "auth.login_failed", AuditLog.created_at >= cutoff)
                .order_by(AuditLog.created_at.desc()).limit(MAX_EVENTS).all())
    console_ip = _ip(public_ip(timeout=5))
    console_host = console_hostname()
    rows, internal = [], 0
    for f in failures:
        details = f.details if isinstance(f.details, dict) else {}
        src = _ip(details.get("ip_address"))
        if not src or _internal(src):
            internal += 1  # someone on the console's own network mistyping is not an attack from outside
            continue
        reason = str(details.get("reason") or "")
        rows.append(_row(
            time=_iso(f.created_at), attack_type=f"Failed sign-in to this console ({SIGNIN_REASONS.get(reason, reason or 'rejected')})",
            source_ip=src, destination_ip=console_ip, destination_hostname=console_host,
            destination_name="This VAPT console", destination_basis="this console", data_source="console_signin",
        ))
    note = f"{len(rows)} from public addresses in the period"
    if internal:
        note += f"; {internal} from inside the network left out (local users, not attacks from outside)"
    if not console_ip:
        note += "; this console's public IP is unknown (PUBLIC_IP_LOOKUP is off or the lookup failed)"
    return rows, {"status": "ok" if rows else "no_data", "rows": len(rows), "note": note + "."}


def _ransomware_rows(cc: str, days: int) -> tuple[list[dict], dict]:
    victims = ltm.country_victims(cc, days=days)
    if f"countryvictims/{cc}" not in ltm._victim_cache:  # never fetched successfully
        detail = (ltm._feed_status.get("ransomware_live") or {}).get("detail") or ""
        return [], {"status": "unavailable", "rows": 0, "note": (
            f"ransomware.live gave no answer ({detail or 'no response'}). It allows about one request a minute per "
            "query, so try again in a minute.")}

    hosts = {v["website"]: _host(v["website"]) for v in victims}
    dns = resolve_many([("A", h) for h in hosts.values() if h])
    rows = []
    for v in victims:
        host = hosts.get(v["website"])
        ip = dns.get(("A", host)) if host else None
        basis = ("website's DNS address" if ip else "website has no DNS address") if host else "the claim names no website"
        attacked = _iso(v.get("attack_date"))  # a date: leak sites publish no time of day
        rows.append(_row(
            time=attacked or _iso(v.get("discovered")), time_precision="day" if attacked else "exact",
            reported_at=_iso(v.get("discovered")),
            attack_type=f"Ransomware: {v['group']}" if v.get("group") else "Ransomware",
            destination_ip=ip, destination_hostname=host, destination_name=v.get("victim") or None,
            destination_basis=basis, data_source="ransomware_live", reference=v.get("url") or None,
        ))
    note = (f"{len(rows)} organisation{'' if len(rows) == 1 else 's'} claimed in the period. A claim names the victim "
            "and its website, never the attackers' IP addresses, and the destination IP shown is the website's "
            "DNS address: the systems actually breached are not published. Claims are not independently verified, "
            "and the attack usually happened days or weeks before the claim.")
    return rows, {"status": "ok" if rows else "no_data", "rows": len(rows), "note": note}


def country_attacks(db: Session, cc: str, *, days: int = 365, limit: int = 100, first_party: bool = True) -> dict:
    """Attacks aimed at one country (ISO 3166-1 alpha-2), newest first. `first_party` is False for a
    caller who may not read this console's monitoring events and audit log."""
    cc = cc.upper()
    cutoff = _now() - timedelta(days=days)
    home = ltm.home_location()

    rows: list[dict] = []
    sources: dict[str, dict] = {}
    if first_party:
        found, sources["monitoring"] = _monitoring_rows(db, cc, cutoff, home, _Assets(db))
        rows += found
        found, sources["console_signin"] = _signin_rows(db, cc, cutoff, home)
        rows += found
    else:
        for key in ("monitoring", "console_signin"):
            sources[key] = {"status": "restricted", "rows": 0,
                            "note": "Shown only to the platform operator's analysts and administrators."}
    found, sources["ransomware_live"] = _ransomware_rows(cc, days)
    rows += found
    sources["threat_map_feeds"] = {"status": "not_applicable", "rows": 0, "note": (
        "They name attacking and botnet IP addresses but not the country they attacked (DShield's sensors are "
        "anonymous volunteers), so they cannot list attacks on a country.")}

    _locate_sources(rows)
    rows.sort(key=lambda r: r["time"] or "", reverse=True)
    shown = rows[:limit]

    field_notes = {}
    for field in FIELDS:
        missing = [r for r in shown if not r[field]]
        if missing:
            field_notes[field] = {
                "missing": len(missing),
                "sources": sorted({r["data_source_label"] for r in missing}),
                "note": FIELD_HELP[field],
            }

    return {
        "cc": cc,
        "country": home.get("country") if home and (home.get("cc") or "").upper() == cc else None,
        "generated_at": _now().isoformat(),
        "days": days,
        "limit": limit,
        "total": len(rows),
        "attacks": shown,
        "sources": [{"key": k, "name": SOURCE_LABELS[k], **v} for k, v in sources.items()],
        "field_notes": field_notes,
        "console": {"country": home.get("country"), "cc": home.get("cc")} if home else None,
        "note": ("Real records only. A field a source does not supply is left empty and shown as unknown; nothing is "
                 "estimated or filled with sample data."),
    }
