"""External attack surface discovery for a root domain.

1. Certificate transparency (passive): crt.sh, with Cert Spotter as fallback. The root domain is
   sent to these public services; set EASM_CT_SOURCES=none to turn that off.
2. DNS: every name found is resolved, and (optionally) a short list of common sub-domain names is
   tried. Wildcard DNS is detected so it does not flood the results.
3. HTTP(S) probe (active): only for hosts the tenant's scan scope allows, as for any scan.

New hosts are added to the asset inventory and reported to the domain's owner.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import os
import re
import secrets
import socket
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

import requests
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.easm import EasmDomain, EasmHost
from app.services.tenancy import scoped_to

logger = logging.getLogger(__name__)

CT_SOURCES = [s.strip().lower() for s in os.getenv("EASM_CT_SOURCES", "crtsh,certspotter").split(",") if s.strip()]
MAX_HOSTS = int(os.getenv("EASM_MAX_HOSTS", "2000"))
HTTP_TIMEOUT = 8
USER_AGENT = "Mozilla/5.0 (compatible; VAPT-Platform EASM)"
COMMON_NAMES = (
    "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2", "dns", "vpn", "remote", "gateway", "portal",
    "api", "apis", "app", "apps", "dev", "development", "staging", "stage", "test", "qa", "uat", "demo", "sandbox",
    "beta", "admin", "administrator", "intranet", "extranet", "internal", "corp", "sso", "auth", "login", "id",
    "identity", "owa", "autodiscover", "exchange", "lync", "teams", "sip", "ftp", "sftp", "files", "share",
    "sharepoint", "docs", "wiki", "confluence", "jira", "git", "gitlab", "github", "jenkins", "ci", "build",
    "registry", "docker", "k8s", "kubernetes", "grafana", "kibana", "elastic", "monitor", "monitoring", "status",
    "nagios", "zabbix", "prometheus", "db", "database", "mysql", "sql", "backup", "cdn", "static", "assets", "img",
    "images", "media", "shop", "store", "pay", "payments", "billing", "crm", "erp", "hr", "support", "help",
    "helpdesk", "servicedesk", "blog", "news", "m", "mobile", "old", "new", "legacy", "v1", "v2", "cloud", "aws",
    "azure", "s3", "proxy", "firewall", "fw", "router", "citrix", "rdp", "rdweb", "vdi", "mdm", "print",
)
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


class EasmError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_domain(value: str) -> str:
    d = (value or "").strip().lower().rstrip(".")
    d = re.sub(r"^\*\.", "", re.sub(r"^https?://", "", d)).split("/")[0].split(":")[0]
    try:
        ipaddress.ip_address(d)
        raise EasmError("Enter a domain name, not an IP address.")
    except ValueError:
        pass
    if not _DOMAIN_RE.match(d):
        raise EasmError("Enter a registered domain such as example.com.")
    return d


def _in_domain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _clean(name: str, domain: str) -> str | None:
    name = (name or "").strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not name or " " in name or "@" in name or not _in_domain(name, domain):
        return None
    return name if _DOMAIN_RE.match(name) or name == domain else None


# ---------------------------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------------------------
def from_crtsh(domain: str) -> set[str]:
    resp = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=45,
                        headers={"User-Agent": USER_AGENT})
    resp.raise_for_status()
    names: set[str] = set()
    for row in resp.json() or []:
        for value in str(row.get("name_value") or "").splitlines() + [str(row.get("common_name") or "")]:
            n = _clean(value, domain)
            if n:
                names.add(n)
    return names


def from_certspotter(domain: str) -> set[str]:
    resp = requests.get("https://api.certspotter.com/v1/issuances", timeout=45, headers={"User-Agent": USER_AGENT},
                        params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
    resp.raise_for_status()
    names: set[str] = set()
    for row in resp.json() or []:
        for value in row.get("dns_names") or []:
            n = _clean(value, domain)
            if n:
                names.add(n)
    return names


SOURCES: dict[str, Callable[[str], set[str]]] = {"crtsh": from_crtsh, "certspotter": from_certspotter}


def resolve(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({i[4][0] for i in infos})


def _resolve_many(names: Iterable[str], resolver=resolve) -> dict[str, list[str]]:
    names = list(names)
    out: dict[str, list[str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        for name, ips in zip(names, pool.map(resolver, names)):
            out[name] = ips
    return out


def probe(host: str) -> dict[str, Any]:
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    result: dict[str, Any] = {}
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{host}/", timeout=HTTP_TIMEOUT, verify=False, allow_redirects=False,
                             headers={"User-Agent": USER_AGENT}, stream=True)
            body = r.raw.read(65536, decode_content=True) if r.raw else b""
            r.close()
            result[f"{scheme}_status"] = r.status_code
            if not result.get("title"):
                m = _TITLE_RE.search(body.decode("utf-8", "replace"))
                if m:
                    result["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
            result.setdefault("server", (r.headers.get("Server") or "")[:120] or None)
        except requests.RequestException:
            result[f"{scheme}_status"] = None
    return result


# ---------------------------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------------------------
def discover(domain: str, *, brute_force: bool = True, sources: dict | None = None, resolver=resolve
             ) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Return ({hostname: {"ips": [...], "sources": [...]}}, notes)."""
    found: dict[str, set[str]] = {domain: {"dns"}}
    notes: list[str] = []
    for key in CT_SOURCES if sources is None else list(sources):
        fn = (sources or SOURCES).get(key)
        if fn is None:
            continue
        try:
            for name in fn(domain):
                found.setdefault(name, set()).add(key)
            if found:
                break  # one CT source is enough when it answers
        except Exception as exc:  # rate limits and outages are common: fall back to the next source
            notes.append(f"{key} unavailable: {exc.__class__.__name__}")
    wildcard_ips: set[str] = set()
    if brute_force:
        probe_name = f"vapt-{secrets.token_hex(6)}.{domain}"
        wildcard_ips = set(resolver(probe_name))
        if wildcard_ips:
            notes.append("Wildcard DNS detected: guessed names that resolve only to the wildcard were ignored.")
        for label in COMMON_NAMES:
            found.setdefault(f"{label}.{domain}", set()).add("dns-guess")
    names = sorted(found)[:MAX_HOSTS * 2]
    resolved = _resolve_many(names, resolver)
    hosts: dict[str, dict[str, Any]] = {}
    for name in names:
        ips = resolved.get(name) or []
        srcs = found[name]
        guessed_only = srcs == {"dns-guess"}
        if guessed_only and (not ips or (wildcard_ips and set(ips) <= wildcard_ips)):
            continue  # a guess that does not exist (or only hits the wildcard)
        hosts[name] = {"ips": ips, "sources": sorted(s.replace("dns-guess", "dns") for s in srcs)}
        if len(hosts) >= MAX_HOSTS:
            notes.append(f"Stopped at {MAX_HOSTS} hosts (EASM_MAX_HOSTS).")
            break
    return hosts, notes


def _scope_allows(db: Session, host: str) -> tuple[bool, str]:
    from app.services.scope import check_target

    try:
        d = check_target(db, host)
        return d.allowed, d.reason
    except Exception as exc:
        return False, str(exc)


def run_discovery(db: Session, domain_row: EasmDomain, *, discover_fn=discover, probe_fn=probe) -> dict[str, Any]:
    """Discover, record and report. The session is scoped to the domain's tenant by the caller."""
    started = _now()
    hosts, notes = discover_fn(domain_row.domain, brute_force=domain_row.brute_force)
    existing = {h.hostname: h for h in db.query(EasmHost).filter(EasmHost.domain_id == domain_row.id).all()}
    new_names: list[str] = []
    probed = skipped = 0
    for name, info in hosts.items():
        row = existing.get(name)
        if row is None:
            row = EasmHost(domain_id=domain_row.id, hostname=name, first_seen=started, last_seen=started,
                           tenant_id=domain_row.tenant_id)
            db.add(row)
            new_names.append(name)
        row.ips, row.sources, row.resolves, row.last_seen = info["ips"], info["sources"], bool(info["ips"]), started
        if domain_row.probe_http and row.resolves:
            allowed, reason = _scope_allows(db, name)
            if allowed:
                p = probe_fn(name)
                row.http_status, row.https_status = p.get("http_status"), p.get("https_status")
                row.title, row.server = p.get("title"), p.get("server")
                row.live = bool(row.http_status or row.https_status)
                row.probe_note = None
                probed += 1
            else:
                row.probe_note = f"Not probed: {reason}"[:250]
                skipped += 1
        if domain_row.add_to_inventory and row.resolves:
            row.asset_id = _upsert_asset(db, row, domain_row).id
    db.flush()
    summary = {"hosts": len(hosts), "new": len(new_names), "probed": probed, "not_probed": skipped, "notes": notes}
    domain_row.last_run_at = started
    domain_row.last_status = "ok"
    domain_row.last_message = (f"{len(hosts)} host(s), {len(new_names)} new; {probed} probed"
                               + (f", {skipped} outside the scan scope" if skipped else "")
                               + (". " + " ".join(notes) if notes else "."))[:1000]
    db.commit()
    if new_names and domain_row.created_by and existing:  # the first run is the baseline, not news
        try:
            from app.services.notifications import notify

            preview = ", ".join(new_names[:10]) + ("..." if len(new_names) > 10 else "")
            notify(db, [domain_row.created_by], kind="easm.new_hosts", ref=f"{domain_row.id}:{started.isoformat()}",
                   title=f"{len(new_names)} new host(s) under {domain_row.domain}", body=preview,
                   severity="medium", link=f"/easm?domain={domain_row.id}")
        except Exception as exc:
            logger.warning("EASM notification failed: %s", exc)
    summary["new_hosts"] = new_names
    return summary


def _upsert_asset(db: Session, host: EasmHost, domain_row: EasmDomain) -> Asset:
    asset = None
    if host.asset_id:
        asset = db.get(Asset, host.asset_id)
    if asset is None:
        asset = db.query(Asset).filter(Asset.hostname == host.hostname).first()
    url = f"https://{host.hostname}/" if host.https_status else f"http://{host.hostname}/" if host.http_status else None
    if asset is None:
        asset = Asset(asset_name=host.hostname, hostname=host.hostname, ip_address=(host.ips or [""])[0],
                      url=url, asset_type="Website" if url else "Network", classification="External",
                      exposure="external", environment="Production", tags=["easm", "external"],
                      business_unit=None, tenant_id=domain_row.tenant_id)
        db.add(asset)
        db.flush()
    else:
        asset.ip_address = asset.ip_address or (host.ips or [""])[0]
        asset.url = asset.url or url
        asset.tags = sorted(set([*(asset.tags or []), "easm", "external"]))
        asset.classification, asset.exposure = "External", "external"
    return asset


# ---------------------------------------------------------------------------------------------
# Running in the background
# ---------------------------------------------------------------------------------------------
_running: set[str] = set()
_lock = threading.Lock()


def start_discovery(domain_id: str, session_factory=None) -> bool:
    """Run one discovery in a background thread. False when it is already running."""
    with _lock:
        if domain_id in _running:
            return False
        _running.add(domain_id)
    threading.Thread(target=_run_in_background, args=(domain_id, session_factory), daemon=True,
                     name=f"easm-{domain_id}").start()
    return True


def _run_in_background(domain_id: str, session_factory=None) -> None:
    import uuid as _uuid

    if session_factory is None:
        from app.database import SessionLocal as session_factory
    db = session_factory()
    try:
        row = db.get(EasmDomain, _uuid.UUID(domain_id))
        if row is None:
            return
        row.running = True
        db.commit()
        with scoped_to(db, row.tenant_id):
            try:
                run_discovery(db, row)
            except Exception as exc:
                db.rollback()
                row = db.get(EasmDomain, _uuid.UUID(domain_id))
                row.last_run_at, row.last_status = _now(), "error"
                row.last_message = f"Discovery failed: {exc}"[:1000]
                logger.warning("EASM discovery of %s failed: %s", row.domain, exc)
        row.running = False
        db.commit()
    finally:
        db.close()
        with _lock:
            _running.discard(domain_id)


def run_due_discoveries(session_factory=None) -> int:
    """Start the discoveries whose interval has passed (called by the scheduler's housekeeping)."""
    if session_factory is None:
        from app.database import SessionLocal as session_factory
    db = session_factory()
    started = 0
    try:
        now = _now()
        for row in db.query(EasmDomain).filter(EasmDomain.running.is_(True)).all():
            if str(row.id) not in _running:  # left over from a restart
                row.running = False
        db.commit()
        for row in db.query(EasmDomain).filter(EasmDomain.enabled.is_(True), EasmDomain.interval_hours > 0).all():
            last = row.last_run_at
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            if last is None or last + timedelta(hours=row.interval_hours) <= now:
                started += int(start_discovery(str(row.id), session_factory))
    finally:
        db.close()
    return started
