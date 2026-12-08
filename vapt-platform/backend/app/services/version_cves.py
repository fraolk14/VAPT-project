"""Known CVEs for a detected product version, looked up in NVD by its exact CPE.

`nmap -sV` reports a CPE for most services it fingerprints, e.g. `cpe:/a:apache:http_server:2.4.25`.
Given that exact version as `cpeName`, NVD's CVE API returns the CVEs whose applicability statements
include it, with the version ranges evaluated by NVD itself. That is far more precise than matching
product names in CVE descriptions.

- Results are cached in `cpe_cve_cache` for NVD_CPE_CACHE_DAYS (default 7), so a network running the
  same build on many hosts costs one request.
- Requests are paced to NVD's public rate limit: 5 per 30 seconds without a key, 50 with NVD_API_KEY.
- Distribution builds (Debian, Ubuntu, RHEL, ...) often backport fixes without changing the version
  string, so their matches are reported with lower confidence and a capped severity until the package
  patch level is confirmed.
- Set NVD_VERSION_MATCH=off on installations without internet access.
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import requests
from sqlalchemy.orm import Session

from app.models.vulnerability import CpeCveCache
from app.services.severity import severity_from_score

log = logging.getLogger(__name__)

NVD_API_URL = os.getenv("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
PAGE_SIZE = 2000
MAX_PAGES = 5
KEEP_CVES = 300          # stored per CPE, most important first
SHOW_IN_CVE_ID = 5       # listed in the finding's cve_id field
FAILURE_BACKOFF = 600    # seconds before retrying a CPE whose lookup failed

_DISTRO = re.compile(r"\b(debian|ubuntu|raspbian|deb\d+u\d+|red ?hat|rhel|el[5-9]|centos|rocky|alma|fedora|suse|"
                     r"amazon linux|amzn\d|alpine|oracle linux|photon)\b", re.I)
_SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9._\-~]*$")
_VERSION_HEAD = re.compile(r"^(\d[0-9a-z._\-]*)", re.I)
_OPENSSH_STYLE = re.compile(r"^(\d+(?:\.\d+)*)(p\d+)$", re.I)   # 7.4p1 -> version 7.4, update p1

_rate_lock = threading.Lock()
_last_request = [0.0]
_failed: dict[str, float] = {}


def enabled() -> bool:
    return os.getenv("NVD_VERSION_MATCH", "on").strip().lower() not in {"off", "0", "false", "no"}


def _api_key() -> str:
    return os.getenv("NVD_API_KEY", "").strip()


def _interval() -> float:
    override = os.getenv("NVD_REQUEST_INTERVAL")
    if override:
        try:
            return max(0.0, float(override))
        except ValueError:
            pass
    return 0.7 if _api_key() else 6.2


def _cache_days() -> int:
    try:
        return max(1, int(os.getenv("NVD_CPE_CACHE_DAYS", "7")))
    except ValueError:
        return 7


def _max_lookups() -> int:
    try:
        return max(1, int(os.getenv("NVD_VERSION_MATCH_MAX", "60")))
    except ValueError:
        return 60


def cpe23(nmap_cpe: str, version: str | None = None) -> str | None:
    """Turn nmap's CPE 2.2 URI (plus the detected version, if the URI has none) into a CPE 2.3 name.

    Returns None unless part, vendor, product and a numeric version are all known: a CPE without a
    version would match every release of the product."""
    value = (nmap_cpe or "").strip().lower()
    if not value.startswith("cpe:/"):
        return None
    fields = value[5:].split(":")
    if len(fields) < 3:
        return None
    part, vendor, product = fields[0], fields[1], fields[2]
    if part not in {"a", "o", "h"} or not _SAFE_NAME.match(vendor) or not _SAFE_NAME.match(product):
        return None
    # nmap's version field describes the service's application, never an OS or hardware CPE
    fallback = (version or "").strip().split(" ")[0] if part == "a" else ""
    raw_version = fields[3] if len(fields) > 3 and fields[3] else fallback
    head = _VERSION_HEAD.match(raw_version or "")
    if not head:
        return None
    ver = head.group(1).rstrip("._-").lower()
    update = fields[4] if len(fields) > 4 and _SAFE_NAME.match(fields[4] or "") else "*"
    split = _OPENSSH_STYLE.match(ver)
    if split and update == "*":
        ver, update = split.group(1), split.group(2).lower()
    if not ver:
        return None
    return f"cpe:2.3:{part}:{vendor}:{product}:{ver}:{update}:*:*:*:*:*:*"


def backport_possible(*texts: str | None) -> bool:
    return bool(_DISTRO.search(" ".join(t for t in texts if t)))


def _score(metrics: dict[str, Any]) -> float | None:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            base = (entry.get("cvssData") or {}).get("baseScore")
            if isinstance(base, (int, float)):
                return float(base)
    return None


def _summary(cve: dict[str, Any]) -> str:
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en" and d.get("value"):
            return str(d["value"])[:240]
    return ""


def _priority(item: dict[str, Any]) -> tuple:
    return (bool(item.get("kev")), item.get("score") or 0.0, item.get("id") or "")


def _pace() -> None:
    with _rate_lock:
        wait = _last_request[0] + _interval() - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_request[0] = time.monotonic()


def fetch_from_nvd(cpe: str) -> dict[str, Any]:
    """All CVEs NVD lists as affecting this exact CPE. Raises on network or API errors."""
    headers = {"apiKey": _api_key()} if _api_key() else {}
    items: list[dict[str, Any]] = []
    total = 0
    start = 0
    for _ in range(MAX_PAGES):
        _pace()
        response = requests.get(NVD_API_URL, headers=headers, timeout=30, params={
            "cpeName": cpe, "isVulnerable": "", "resultsPerPage": PAGE_SIZE, "startIndex": start})
        response.raise_for_status()
        payload = response.json()
        total = int(payload.get("totalResults") or 0)
        for entry in payload.get("vulnerabilities") or []:
            cve = entry.get("cve") or {}
            if not cve.get("id") or cve.get("vulnStatus") == "Rejected":
                continue
            score = _score(cve.get("metrics") or {})
            items.append({"id": cve["id"], "score": score, "severity": severity_from_score(score) if score is not None else None,
                          "kev": bool(cve.get("cisaExploitAdd")), "published": (cve.get("published") or "")[:10],
                          "summary": _summary(cve)})
        start += PAGE_SIZE
        if start >= total:
            break
    items.sort(key=_priority, reverse=True)
    return {"total": max(total, len(items)), "cves": items[:KEEP_CVES]}


def lookup(db: Session, cpe: str, *, fetch: Callable[[str], dict[str, Any]] = fetch_from_nvd) -> dict[str, Any] | None:
    """Cached CVE list for a CPE: {"total", "cves", "cached"}; None when NVD can't be reached and nothing is cached."""
    now = datetime.now(timezone.utc)
    row = db.get(CpeCveCache, cpe)
    fetched = row.fetched_at if row is not None else None
    if fetched is not None and fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    if row is not None and fetched and now - fetched < timedelta(days=_cache_days()):
        return {"total": row.total, "cves": list(row.cves or []), "cached": True}
    if time.monotonic() - _failed.get(cpe, -FAILURE_BACKOFF - 1) < FAILURE_BACKOFF:
        return {"total": row.total, "cves": list(row.cves or []), "cached": True, "stale": True} if row is not None else None
    try:
        result = fetch(cpe)
    except Exception as exc:  # network, HTTP 403/503 from NVD, bad JSON
        _failed[cpe] = time.monotonic()
        log.warning("NVD lookup for %s failed: %s", cpe, exc)
        return {"total": row.total, "cves": list(row.cves or []), "cached": True, "stale": True} if row is not None else None
    _failed.pop(cpe, None)
    if row is None:
        row = CpeCveCache(cpe=cpe)
        db.add(row)
    row.fetched_at, row.total, row.cves = now, int(result.get("total") or 0), list(result.get("cves") or [])
    db.commit()
    return {"total": row.total, "cves": list(row.cves), "cached": False}


def _label(meta: dict[str, Any], cpe: str) -> str:
    product = (meta.get("nmap_product") or "").strip()
    if product:
        return product
    return cpe.split(":")[4].replace("_", " ")


def _cap(severity: str | None, ceiling: str) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    sev = severity if severity in order else "info"
    return sev if order.index(sev) <= order.index(ceiling) else ceiling


def build_finding(item: dict[str, Any], cpe: str, result: dict[str, Any]) -> dict[str, Any] | None:
    cves = sorted((c for c in result.get("cves") or [] if c.get("id")), key=_priority, reverse=True)
    if not cves:
        return None
    meta = item.get("metadata") or {}
    host = meta.get("host") or ""
    port = int(item.get("port") or 0)
    label = _label(meta, cpe)
    version = cpe.split(":")[5] + ("" if cpe.split(":")[6] == "*" else cpe.split(":")[6])
    total = int(result.get("total") or len(cves))
    kev = [c["id"] for c in cves if c.get("kev")]
    scored = [c for c in cves if isinstance(c.get("score"), (int, float))]
    worst = max(scored, key=lambda c: c["score"]) if scored else None
    max_score = worst["score"] if worst else None
    severity = severity_from_score(max_score) if max_score is not None else "medium"
    distro = backport_possible(meta.get("nmap_version"), meta.get("nmap_extrainfo"), meta.get("nmap_product"))
    if distro:
        severity = _cap(severity, "high" if kev else "medium")
    top = cves[:SHOW_IN_CVE_ID]
    highlights = ", ".join(f"{c['id']} ({c['score']})" if c.get("score") is not None else c["id"] for c in top)
    evidence = (f"Nmap identified {label} {version} on {host}:{port} ({cpe}). NVD lists {total} CVE"
                f"{'' if total == 1 else 's'} affecting this version")
    evidence += f", {len(kev)} of them on CISA's Known Exploited Vulnerabilities list" if kev else ""
    evidence += f". Most important: {highlights}."
    if distro:
        evidence += (f" This looks like a distribution build, which may include backported fixes without a version "
                     f"change, so it is rated {severity} until the package patch level is confirmed"
                     f"{f' (the highest CVSS score is {max_score})' if max_score is not None else ''}.")
    remediation = (f"Upgrade {label} to a currently supported release that fixes these CVEs. "
                   "If it is a distribution package (for example Debian or Ubuntu), compare the installed package "
                   "version with the distribution's security tracker or run a credentialed scan: backported fixes "
                   "keep the upstream version number.")
    return {
        "title": f"{label} {version}: known vulnerabilities for this version",
        "category": "network",
        "source": "nmap",
        "port": port,
        "protocol": item.get("protocol") or "tcp",
        "service": item.get("service"),
        "state": "open",
        "cve_id": ", ".join(c["id"] for c in top),
        "cvss_score": max_score,
        "severity": severity,
        "confidence": 0.55 if distro else 0.8,
        "evidence": evidence,
        "remediation": remediation,
        "compliance_map": ["NIST RA-5", "NIST SI-2", "CIS Controls 7"],
        "metadata": {
            "host": host,
            "hostname": meta.get("hostname"),
            "scanner": "nmap",
            "version_match": True,
            "match_type": "nvd-cpe-version",
            "cpe": cpe,
            "nmap_product": meta.get("nmap_product"),
            "nmap_version": meta.get("nmap_version"),
            "total_cves": total,
            "known_exploited": kev[:50],
            "max_cvss": max_score,
            "backport_possible": distro,
            "cves": cves[:50],
        },
    }


def version_cve_findings(db: Session, nmap_findings: list[dict[str, Any]], *,
                         progress: Callable[[str], None] | None = None,
                         fetch: Callable[[str], dict[str, Any]] = fetch_from_nvd) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One finding per host/port whose detected product version has known CVEs, plus a summary."""
    if not enabled():
        return [], {"status": "off"}
    wanted: list[tuple[dict[str, Any], str]] = []
    seen: set[tuple[str, int, str]] = set()
    for item in nmap_findings:
        meta = item.get("metadata") or {}
        if meta.get("script_id"):
            continue
        raws = [c for c in meta.get("nmap_cpe") or [] if isinstance(c, str)]
        # The detected version may complete a version-less CPE only when it is the service's sole application CPE.
        single_app = sum(1 for c in raws if c.lower().startswith("cpe:/a:")) == 1
        for raw in raws:
            cpe = cpe23(raw, meta.get("nmap_version") if single_app else None)
            key = (str(meta.get("host") or ""), int(item.get("port") or 0), cpe or "")
            if cpe and key not in seen:
                seen.add(key)
                wanted.append((item, cpe))
    unique = list(dict.fromkeys(cpe for _, cpe in wanted))
    limit = _max_lookups()
    results: dict[str, dict[str, Any] | None] = {}
    failed: list[str] = []
    for index, cpe in enumerate(unique[:limit]):
        if progress:
            progress(f"Checking known CVEs for {cpe.split(':')[4]} {cpe.split(':')[5]} in NVD ({index + 1}/{min(len(unique), limit)})…")
        results[cpe] = lookup(db, cpe, fetch=fetch)
        if results[cpe] is None:
            failed.append(cpe)
    findings = []
    for item, cpe in wanted:
        result = results.get(cpe)
        if result:
            finding = build_finding(item, cpe, result)
            if finding:
                findings.append(finding)
    summary: dict[str, Any] = {
        "status": "ok" if not failed else ("unavailable" if len(failed) == len(results) else "partial"),
        "versions_checked": len(results),
        "with_known_cves": sum(1 for r in results.values() if r and r.get("cves")),
        "findings": len(findings),
    }
    if failed:
        summary["failed"] = failed[:20]
        summary["warning"] = "NVD could not be reached for some versions; their known CVEs are missing from this scan."
    if len(unique) > limit:
        summary["skipped"] = len(unique) - limit
        summary["warning"] = (summary.get("warning", "") + f" Only the first {limit} distinct versions were checked "
                              "(NVD_VERSION_MATCH_MAX).").strip()
    return findings, summary
