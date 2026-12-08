"""Scan authorization: what the platform may scan.

Two layers:
1. A fixed deny list that is always applied: loopback, link-local / cloud metadata, the platform's
   own container network and service names. Scanning those would turn the scanner against the
   platform itself (its database, ZAP API, LLM, ...).
2. Authorized scope (rules of engagement). In "enforce" mode every scan target must fall inside an
   enabled, unexpired scope entry and, if the entry has one, inside its time window. In "open"
   mode (the default for existing installs) any target outside the deny list is allowed.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.finding import AuditLog
from app.models.scope import PlatformSetting, ScanScope

SCOPE_MODES = ("open", "enforce")

_ALWAYS_BLOCKED = [
    "127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "100.100.100.200/32", "168.63.129.16/32", "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128", "fe80::/10", "fd00:ec2::254/128", "::/128",
]
_PLATFORM_HOSTNAMES = {
    "localhost", "api", "db", "redis", "zap", "mobsf", "ollama", "mailpit", "frontend", "gvmd", "scanner",
    "elasticsearch", "kibana", "host.docker.internal", "gateway.docker.internal", "metadata.google.internal",
}


def _env_networks(name: str) -> list:
    nets = []
    for item in os.getenv(name, "").split(","):
        item = item.strip()
        if item:
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                pass
    return nets


def _own_container_networks() -> list:
    """The Docker network(s) this API runs in (e.g. 172.18.0.0/16): home of db, redis, zap, ..."""
    nets = []
    try:
        _, _, addresses = socket.gethostbyname_ex(socket.gethostname())
    except OSError:
        addresses = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if ip.version == 4 and ip in ipaddress.ip_network("172.16.0.0/12"):
            nets.append(ipaddress.ip_network(f"{address}/16", strict=False))
    return nets


def blocked_networks() -> list:
    """Every protected range: the always-blocked ones plus the platform's own Docker network(s)."""
    return _always_blocked() + _platform_networks()


def _always_blocked() -> list:
    """Loopback, link-local / cloud metadata, multicast and SCAN_BLOCKED_CIDRS: never scannable."""
    return [ipaddress.ip_network(n) for n in _ALWAYS_BLOCKED] + _env_networks("SCAN_BLOCKED_CIDRS")


def _platform_networks() -> list:
    """The platform's own Docker network(s). SCAN_ALLOW_PLATFORM_TARGETS=true lifts this block only."""
    if os.getenv("SCAN_ALLOW_PLATFORM_TARGETS", "false").lower() == "true":
        return []
    return _own_container_networks()


def _lab_allow_list() -> tuple[set[str], list]:
    """SCAN_ALLOWED_TARGETS: lab hosts (e.g. dvwa, juice-shop) or CIDRs that share the platform's Docker
    network but may still be scanned. It never unblocks the platform's own services, loopback or metadata."""
    names: set[str] = set()
    nets: list = []
    for item in os.getenv("SCAN_ALLOWED_TARGETS", "").split(","):
        item = item.strip().lower().rstrip(".")
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            if item not in _PLATFORM_HOSTNAMES and not item.startswith("vapt-platform-"):
                names.add(item)
    return names, nets


def _lab_allowed(pt: "ParsedTarget", ip=None, network=None) -> bool:
    names, nets = _lab_allow_list()
    if not names and not nets:
        return False
    if network is not None:
        return any(network.version == n.version and network.subnet_of(n) for n in nets)
    if pt.host and pt.host in names:
        return True
    if ip is None:
        return False
    if any(ip.version == n.version and ip in n for n in nets):
        return True
    return any(ip in _resolve(name) for name in names)  # e.g. 172.18.0.4 when "dvwa" is allowed


@dataclass
class ParsedTarget:
    raw: str
    kind: str  # "ip", "network", "host", "url", "file"
    host: str | None = None
    network: object | None = None  # ipaddress network for "ip"/"network"
    url: str | None = None
    resolved: list = field(default_factory=list)  # ip_address objects


def _resolve(host: str) -> list:
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return []
    out = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return out


def parse_target(target: str, *, resolve: bool = True) -> ParsedTarget:
    raw = (target or "").strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower()
        pt = ParsedTarget(raw=raw, kind="url", host=host, url=raw)
    elif "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            return ParsedTarget(raw=raw, kind="network", network=net)
        except ValueError:
            host = raw.split("/", 1)[0].lower()
            pt = ParsedTarget(raw=raw, kind="host", host=host)
    else:
        host = raw.lower().rstrip(".")
        if ":" in host and host.count(":") == 1:
            host = host.split(":", 1)[0]
        pt = ParsedTarget(raw=raw, kind="host", host=host)
    try:
        ip = ipaddress.ip_address(pt.host or "")
        pt.kind = "ip" if pt.kind == "host" else pt.kind
        pt.network = ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}")
        pt.resolved = [ip]
    except ValueError:
        if resolve and pt.host:
            pt.resolved = _resolve(pt.host)
    return pt


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    mode: str
    scope_id: str | None = None
    scope_name: str | None = None


def get_setting(db: Session, key: str, default=None):
    row = db.get(PlatformSetting, key)
    return row.value if row is not None and row.value is not None else default


def set_setting(db: Session, key: str, value, actor: str | None = None) -> None:
    row = db.get(PlatformSetting, key)
    if row is None:
        row = PlatformSetting(key=key)
        db.add(row)
    row.value = value
    row.updated_by = actor


def scope_mode(db: Session) -> str:
    mode = str(get_setting(db, "scan_scope_mode", os.getenv("SCAN_SCOPE_MODE", "open"))).lower()
    return mode if mode in SCOPE_MODES else "open"


def _denied_reason(pt: ParsedTarget) -> str | None:
    if pt.host and (pt.host in _PLATFORM_HOSTNAMES or pt.host.startswith("vapt-platform-") or pt.host.endswith(".localhost")):
        return f"'{pt.host}' is one of the platform's own services and cannot be scanned."
    always, platform = _always_blocked(), _platform_networks()
    lab_hint = " To scan a lab target on this network, list it in SCAN_ALLOWED_TARGETS (see docs/operations.md)."
    if pt.kind == "network":
        for net in always:
            if pt.network.version == net.version and pt.network.overlaps(net):
                return f"{pt.network} overlaps a protected range ({net}): loopback, link-local/cloud metadata or the platform's own network."
        for net in platform:
            if pt.network.version == net.version and pt.network.overlaps(net) and not _lab_allowed(pt, network=pt.network):
                return (f"{pt.network} overlaps a protected range ({net}): loopback, link-local/cloud metadata or the "
                        f"platform's own network.{lab_hint}")
        return None
    for ip in pt.resolved:
        where = f" ({pt.host} resolves to {ip})" if pt.host and str(ip) != pt.host else ""
        for net in always:
            if ip.version == net.version and ip in net:
                return f"Target{where} is in a protected range ({net}): loopback, link-local/cloud metadata or the platform's own network."
        for net in platform:
            if ip.version == net.version and ip in net and not _lab_allowed(pt, ip=ip):
                return (f"Target{where} is in a protected range ({net}): loopback, link-local/cloud metadata or the "
                        f"platform's own network.{lab_hint}")
    return None


def _in_window(entry: ScanScope, now: datetime) -> bool:
    start, end = entry.window_start_hour, entry.window_end_hour
    if start is None or end is None:
        return True
    hour = now.hour
    return start <= hour < end if start < end else (hour >= start or hour < end)


def _matches(entry: ScanScope, pt: ParsedTarget) -> bool:
    value = (entry.value or "").strip()
    kind = (entry.kind or "").lower()
    if kind == "network":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        if pt.kind == "network":
            return pt.network.version == net.version and pt.network.subnet_of(net)
        return bool(pt.resolved) and all(ip.version == net.version and ip in net for ip in pt.resolved)
    if kind == "domain":
        domain = value.lower().lstrip("*.").rstrip(".")
        host = (pt.host or "").rstrip(".")
        if not host:
            return False
        return host == domain or (bool(entry.include_subdomains) and host.endswith("." + domain))
    if kind == "url":
        if pt.kind != "url":
            return False
        prefix = value.rstrip("/").lower()
        candidate = (pt.url or "").lower()
        return candidate == prefix or candidate.startswith(prefix + "/") or candidate.startswith(prefix + "?")
    return False


def check_target(db: Session, target: str, *, now: datetime | None = None) -> ScopeDecision:
    now = now or datetime.now(timezone.utc)
    mode = scope_mode(db)
    pt = parse_target(target)
    denied = _denied_reason(pt)
    if denied:
        return ScopeDecision(False, denied, mode)
    if mode != "enforce":
        return ScopeDecision(True, "Scope enforcement is off; the target is not in a protected range.", mode)

    matched_outside_window = None
    from app.services.tenancy import effective_tenant

    tenant = effective_tenant(db)
    for entry in db.query(ScanScope).filter(ScanScope.enabled.is_(True), ScanScope.tenant_id == tenant).all():
        expires = entry.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires is not None and expires <= now:
            continue
        if not _matches(entry, pt):
            continue
        if not _in_window(entry, now):
            matched_outside_window = entry
            continue
        return ScopeDecision(True, f"Inside authorized scope '{entry.name}'.", mode, str(entry.id), entry.name)
    if matched_outside_window is not None:
        e = matched_outside_window
        return ScopeDecision(False, f"'{e.name}' only allows scans between {e.window_start_hour:02d}:00 and "
                                    f"{e.window_end_hour:02d}:00 UTC.", mode, str(e.id), e.name)
    return ScopeDecision(False, "The target is not inside any authorized scope. An administrator must add it under Scope "
                                "(with the system owner's authorization) before it can be scanned.", mode)


def assert_scan_allowed(db: Session, target: str, *, actor: str, tool: str | None = None) -> ScopeDecision:
    decision = check_target(db, target)
    if not decision.allowed:
        db.add(AuditLog(actor=actor, action="scan.blocked", resource_type="scan", resource_id="-", outcome="denied",
                        details={"target": target, "tool": tool, "reason": decision.reason, "mode": decision.mode}))
        db.commit()
        raise HTTPException(status_code=403, detail=decision.reason)
    return decision


def scope_metadata(decision: ScopeDecision) -> dict:
    return {"scope": {"mode": decision.mode, "scope_id": decision.scope_id, "scope_name": decision.scope_name}}
