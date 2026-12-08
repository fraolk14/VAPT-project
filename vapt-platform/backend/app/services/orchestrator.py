import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models.asset import Asset
from app.models.finding import AuditLog, FalsePositiveRule, Finding
from app.models.scan import Scan
from app.services.integrations import MobSFClient, OpenVASClient, ZAPClient
from app.services.mobile_analysis import local_mobile_static_analysis
from app.services.network_assessment import run_network_assessment
from app.services.nmap_scanner import run_nmap_scan
from app.services.scan_correlator import build_correlation_summary, correlate_network_findings
from app.services.vulnerability_correlation import correlate_finding

_active_workers: set[str] = set()
_worker_lock = threading.Lock()


def _mock_results(scan: Scan) -> list[dict[str, Any]]:
    if scan.tool == "zap":
        return ZAPClient().normalize_results(
            [
                {
                    "alert": "Reflected XSS",
                    "port": 443,
                    "protocol": "https",
                    "risk_score": 8.2,
                    "url": scan.target,
                    "solution": "Apply output encoding and CSP.",
                }
            ]
        )
    return MobSFClient().normalize_results(
        [
            {
                "title": "Hardcoded secret",
                "cvss": 8.8,
                "description": "API token embedded in binary resources.",
                "recommendation": "Move the secret to a remote secret manager.",
                "file": scan.target,
            }
        ]
    )


def create_scan(db: Session, scan: Scan) -> Scan:
    label = str((scan.engine_metadata or {}).get("node_label") or "").strip()
    if label and not scan.node_label:
        scan.node_label = label[:60]
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _set_scan_state(
    db: Session,
    scan: Scan,
    *,
    status: str | None = None,
    progress: str | None = None,
    error_message: str | None = None,
) -> None:
    if status is not None:
        scan.status = status
    if progress is not None:
        scan.progress = progress
    scan.error_message = error_message
    db.commit()
    db.refresh(scan)


def _append_audit_log(db: Session, scan: Scan, action: str, details: dict[str, Any] | None = None,
                      actor: str | None = None) -> None:
    db.add(
        AuditLog(
            actor=actor or scan.triggered_by or "system",
            action=action,
            resource_type="scan",
            resource_id=str(scan.id),
            details=details or {"tool": scan.tool, "target": scan.target},
            tenant_id=scan.tenant_id or "default",
        )
    )
    db.commit()
    db.refresh(scan)


def _finding_asset_name(scan: Scan, metadata: dict[str, Any], item: dict[str, Any]) -> str:
    if scan.tool == "mobsf":
        return (
            metadata.get("app_name")
            or metadata.get("package_name")
            or metadata.get("bundle_id")
            or metadata.get("original_file_name")
            or scan.target
        )
    if scan.tool == "zap" or scan.scan_type == "web" or item.get("category") == "web":
        target_str = str(scan.target or "").strip()
        parsed = urlparse(target_str if "://" in target_str else f"https://{target_str}")
        return parsed.hostname or target_str
    if metadata.get("page_title"):
        return str(metadata["page_title"])[:80]
    if metadata.get("host"):
        return str(metadata["host"])
    if metadata.get("url"):
        host = urlparse(str(metadata["url"])).hostname
        return host or str(metadata["url"])[:80]
    return scan.target


def _normalize_dedup_text(value: Any) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value).strip().lower())


def _finding_deduplication_key(item: dict[str, Any] | Finding | Any, *, asset_key: str | None = None) -> tuple[Any, ...]:
    if isinstance(item, Finding):
        title = _normalize_dedup_text(item.title)
        service = _normalize_dedup_text(item.service)
        category = _normalize_dedup_text(item.category)
        source = _normalize_dedup_text(item.source)
        port = item.port or 0
        protocol = _normalize_dedup_text(item.protocol)
        state = _normalize_dedup_text(getattr(item, "state", None))
    else:
        title = _normalize_dedup_text(item.get("title"))
        service = _normalize_dedup_text(item.get("service"))
        category = _normalize_dedup_text(item.get("category"))
        source = _normalize_dedup_text(item.get("source"))
        port = item.get("port") or 0
        protocol = _normalize_dedup_text(item.get("protocol"))
        state = _normalize_dedup_text(item.get("state"))

    asset_identifier = _normalize_dedup_text(asset_key)
    return (asset_identifier, title, category, source, port, protocol, service, state)


def _upsert_asset_from_finding(db: Session, scan: Scan, item: dict[str, Any], metadata: dict[str, Any]) -> Asset | None:
    if scan.tool == "mobsf":
        asset_key = (
            metadata.get("package_name")
            or metadata.get("bundle_id")
            or metadata.get("sha256")
            or metadata.get("stored_file_name")
            or scan.target
        )
        asset = db.query(Asset).filter(Asset.ip_address == str(asset_key)).first()
        platform = (metadata.get("platform") or "mobile").lower()
        if asset:
            asset.asset_name = _finding_asset_name(scan, metadata, item)
            asset.hostname = metadata.get("package_name") or metadata.get("bundle_id") or asset.hostname
            asset.os = asset.os or ("Android" if platform == "android" else "iOS" if platform == "ios" else "Mobile")
            asset.asset_type = "mobile"
            asset.tags = sorted(set([*(asset.tags or []), "scan-discovered", f"mobile:{platform}"]))
            asset.risk_score = max(asset.risk_score or 0, float(item.get("cvss_score") or 0))
            return asset

        asset = Asset(
            asset_name=_finding_asset_name(scan, metadata, item),
            ip_address=str(asset_key),
            url=None,
            hostname=metadata.get("package_name") or metadata.get("bundle_id") or str(asset_key),
            os="Android" if platform == "android" else "iOS" if platform == "ios" else "Mobile",
            asset_type="mobile",
            environment="prod",
            criticality="high" if (item.get("severity") or "").lower() in {"critical", "high"} else "medium",
            owner=None,
            exposure="internal",
            tags=["scan-discovered", f"mobile:{platform}"],
            business_unit="Mobile",
            risk_score=float(item.get("cvss_score") or 0),
        )
        db.add(asset)
        db.flush()
        return asset

    # For Web Scans (ZAP / direct web assessment): anchor asset to target URL
    if scan.tool == "zap" or scan.scan_type == "web" or item.get("category") == "web":
        target_raw = str(scan.target or "").strip()
        if not target_raw.startswith(("http://", "https://")):
            target_raw = f"https://{target_raw}"
        parsed_target = urlparse(target_raw)
        scan_host = parsed_target.hostname or target_raw
        scan_url = f"{parsed_target.scheme}://{parsed_target.netloc}/" if parsed_target.netloc else target_raw

        asset = (
            db.query(Asset)
            .filter(
                (Asset.url == scan_url)
                | (Asset.url == target_raw)
                | (Asset.hostname == scan_host)
                | (Asset.ip_address == scan_host)
            )
            .first()
        )

        if asset:
            asset.url = asset.url or scan_url
            asset.hostname = scan_host
            asset.asset_name = scan_host
            asset.risk_score = max(asset.risk_score or 0, float(item.get("cvss_score") or 0))
            return asset

        asset = Asset(
            asset_name=scan_host,
            ip_address=scan_host,
            url=scan_url,
            hostname=scan_host,
            os=metadata.get("os_family") or "Web Application",
            asset_type="web",
            environment="prod",
            criticality="high" if (item.get("severity") or "").lower() in {"critical", "high"} else "medium",
            owner=None,
            exposure="external",
            tags=["scan-discovered", "web"],
            business_unit="Web Applications",
            risk_score=float(item.get("cvss_score") or 0),
        )
        db.add(asset)
        db.flush()
        return asset

    host = metadata.get("host")
    url = metadata.get("url") or (scan.target if scan.tool == "zap" and "://" in scan.target else None)
    hostname = metadata.get("hostname") or (urlparse(str(url)).hostname if url else None)
    ip_address = str(host or hostname or "").strip()
    if not ip_address and not url:
        return None

    asset = None
    if url:
        asset = db.query(Asset).filter(Asset.url == str(url)).first()
    if not asset and ip_address:
        asset = db.query(Asset).filter(Asset.ip_address == ip_address).first()
    if not asset and hostname:
        asset = db.query(Asset).filter(Asset.hostname == hostname).first()

    asset_type = "web" if url or item.get("service") in {"http", "https", "apache", "nginx", "iis"} else "host"
    exposure = "internal"
    if url and hostname and not hostname.endswith((".local", ".lan")):
        exposure = "external"

    if asset:
        asset.hostname = asset.hostname or hostname or ip_address or ""
        asset.url = asset.url or url
        asset.asset_type = asset.asset_type or asset_type
        asset.os = asset.os or metadata.get("os_family")
        asset.tags = sorted(set([*(asset.tags or []), "scan-discovered", f"service:{item.get('service') or 'unknown'}"]))
        asset.risk_score = max(asset.risk_score or 0, float(item.get("cvss_score") or 0))
        return asset

    asset = Asset(
        asset_name=_finding_asset_name(scan, metadata, item),
        ip_address=ip_address or str(url) or "",
        url=str(url) if url else None,
        hostname=hostname or ip_address or str(url) or "unresolved-host",
        os=metadata.get("os_family"),
        asset_type=asset_type,
        environment="prod",
        criticality="high" if (item.get("severity") or "").lower() in {"critical", "high"} else "medium",
        owner=None,
        exposure=exposure,
        tags=["scan-discovered", f"service:{item.get('service') or 'unknown'}"],
        business_unit="Discovered",
        risk_score=float(item.get("cvss_score") or 0),
    )
    db.add(asset)
    db.flush()
    return asset


def _scope_to_scan(db: Session, scan: Scan) -> None:
    """Worker sessions see and create only the scan's tenant's data (assets, triage, scope)."""
    from app.services.tenancy import DEFAULT_TENANT, scope_session

    scope_session(db, scan.tenant_id or DEFAULT_TENANT)


def _store_findings(db: Session, scan: Scan, normalized_findings: list[dict[str, Any]]) -> None:
    from app.services.tenancy import scoped_to

    with scoped_to(db, scan.tenant_id):
        try:
            from app.services.plugins import run_scan_hooks

            normalized_findings = run_scan_hooks(db, scan, list(normalized_findings or []))
        except Exception as exc:  # plugins must never cost the scan its results
            import logging

            logging.getLogger(__name__).warning("Plugins skipped for scan %s: %s", scan.id, exc)
        _store_findings_scoped(db, scan, normalized_findings)


def _store_findings_scoped(db: Session, scan: Scan, normalized_findings: list[dict[str, Any]]) -> None:
    if not normalized_findings:
        return

    from app.services.finding_workflow import deletion_key

    rules = db.query(FalsePositiveRule).filter(FalsePositiveRule.enabled.is_(True)).all()
    correlated_findings = [correlate_finding(item, db=db) for item in normalized_findings]
    deleted_keys = set((scan.engine_metadata or {}).get("deleted_finding_keys", []))

    for item in correlated_findings:
        status = "open"
        metadata = item.get("metadata", {})
        if deleted_keys and deletion_key(item["title"], item["port"], item["protocol"], metadata) in deleted_keys:
            continue  # deleted by an analyst; re-processing this scan must not bring it back
        for rule in rules:
            title_match = rule.title_pattern.lower() in item["title"].lower()
            cve_match = not rule.cve_id or rule.cve_id == item.get("cve_id")
            source_match = (not rule.source or rule.source == item["source"]
                            or (rule.source == "zap" and item["source"] in {"web", "nuclei", "testssl"}))
            if title_match and cve_match and source_match:
                status = "false_positive"
                metadata = {
                    **metadata,
                    "triage": {
                        **metadata.get("triage", {}),
                        "suppressed_by_rule": str(rule.id),
                    },
                }
                break
        asset = _upsert_asset_from_finding(db, scan, item, metadata)

        # Deduplicate within the SAME scan by (title, port, protocol, and URL/path).
        # This ensures distinct endpoints with the same vulnerability type are ALL preserved.
        url_path = (metadata.get("url") or metadata.get("path") or "").strip().lower()
        same_scan_candidates = (
            db.query(Finding)
            .filter(
                Finding.scan_id == scan.id,
                Finding.title == item["title"],
                Finding.port == item["port"],
                Finding.protocol == item["protocol"],
            )
            .order_by(Finding.last_seen.desc())
            .all()
        )
        existing = None
        for cand in same_scan_candidates:
            cand_meta = cand.finding_metadata or {}
            cand_url = (cand_meta.get("url") or cand_meta.get("path") or "").strip().lower()
            if cand_url == url_path:
                existing = cand
                break

        if existing:
            # Only update timestamp/status for an exact same-endpoint duplicate in this scan
            existing.last_seen = datetime.now(timezone.utc)
            existing.status = status

        else:
            carried: dict[str, Any] = {}
            if status == "open":
                from app.services.finding_workflow import inherited_triage

                inherited = inherited_triage(db, asset_id=asset.id if asset else None, title=item["title"],
                                             port=item["port"], protocol=item["protocol"], metadata=metadata)
                if inherited:
                    status = inherited.pop("status")
                    source_finding = inherited.pop("from_finding")
                    carried = inherited
                    triage = {**metadata.get("triage", {}), "carried_from": source_finding}
                    if status == "false_positive":
                        triage["mark_false_positive"] = True
                    metadata = {**metadata, "triage": triage}
            db.add(
                Finding(
                    **carried,
                    scan_id=scan.id,
                    tenant_id=scan.tenant_id or "default",
                    asset_id=asset.id if asset else None,
                    title=item["title"],
                    category=item["category"],
                    source=item["source"],
                    status=status,
                    port=item["port"],
                    protocol=item["protocol"],
                    service=item.get("service"),
                    state=item.get("state", "open"),
                    cve_id=item.get("cve_id"),
                    cvss_score=item.get("cvss_score"),
                    severity=item.get("severity"),
                    confidence=item.get("confidence", 0.86),
                    evidence=item.get("evidence"),
                    remediation=item.get("remediation"),
                    compliance_map=item.get("compliance_map", []),
                    finding_metadata=metadata,
                )
            )


    scan.result_summary = {
        **scan.result_summary,
        "finding_count": len(correlated_findings),
        "sources": [scan.tool],
        "target": scan.target,
        "correlation_sources": used_correlation_sources(correlated_findings),
        "ingested": True,
    }


_SOURCE_LABELS = {"nvd": "NVD", "osv": "OSV", "local_cve_catalog": "Local CVE catalog",
                  "greenbone_feed": "Greenbone Community Feed", "nasl": "Greenbone NASL tests"}


def used_correlation_sources(findings: list[dict[str, Any]]) -> list[str]:
    """The data sources that actually contributed to these findings (not merely linked to)."""
    used: list[str] = []
    for item in findings:
        metadata = item.get("metadata") or {}
        if metadata.get("version_match"):
            used.append("NVD (CVEs for the detected version)")
        sources = (metadata.get("correlation") or {}).get("sources") or {}
        used.extend(_SOURCE_LABELS.get(key, key) for key, state in sources.items() if state == "matched")
    return list(dict.fromkeys(used))


def replace_scan_findings(db: Session, scan: Scan, normalized_findings: list[dict[str, Any]]) -> Scan:
    db.query(Finding).filter(Finding.scan_id == scan.id).delete()
    scan.result_summary = {**scan.result_summary, "ingested": False}
    db.commit()
    _store_findings(db, scan, normalized_findings)
    scan.finished_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan)
    return scan


def reprocess_scan_results(db: Session, scan: Scan) -> Scan:
    if scan.tool in {"openvas", "nmap"}:
        metadata = scan.engine_metadata or {}
        report_id = metadata.get("remote_report_id")
        if report_id:
            normalized_findings = OpenVASClient().get_report_results(str(report_id), task_id=str(metadata.get("remote_task_id") or ""))
            replace_scan_findings(db, scan, normalized_findings)
        else:
            run_direct_network_scan(db, scan)
    elif scan.tool == "zap":
        target = (scan.engine_metadata or {}).get("target") or scan.target
        normalized_findings = ZAPClient().normalize_results(ZAPClient().get_alerts(target))
        replace_scan_findings(db, scan, normalized_findings)
    else:
        try:
            normalized_findings, scan_metadata = analyze_mobile_scan(scan)
            scan.engine_metadata = {**(scan.engine_metadata or {}), **scan_metadata}
            db.commit()
            db.refresh(scan)
        except Exception as exc:
            raise RuntimeError(f"Unable to reprocess mobile results: {exc}") from exc
        replace_scan_findings(db, scan, normalized_findings)

    _append_audit_log(db, scan, "scan.reprocess")
    return scan


def run_mock_scan(db: Session, scan: Scan) -> Scan:
    scan.status = "running"
    scan.started_at = datetime.now(timezone.utc)
    scan.progress = "35"
    db.commit()

    normalized_findings = _mock_results(scan)
    _store_findings(db, scan, normalized_findings)

    scan.status = "completed"
    scan.progress = "100"
    scan.finished_at = datetime.now(timezone.utc)
    db.add(
        AuditLog(
            actor=scan.triggered_by or "system",
            action="scan.execute",
            resource_type="scan",
            resource_id=str(scan.id),
            details={"tool": scan.tool, "target": scan.target},
        )
    )
    db.commit()
    db.refresh(scan)
    return scan


def run_direct_network_scan(db: Session, scan: Scan) -> Scan:
    """
    Dual-engine network scan:
      1. Nmap (service detection + NSE scripts) ── runs in a thread
      2. Python socket scanner (deep port sweep + banner analysis) ── runs in a thread
    Both run in parallel, then findings are correlated and merged.
    """
    import concurrent.futures

    try:
        scan.status = "running"
        scan.started_at = scan.started_at or datetime.now(timezone.utc)
        scan.progress = "5"
        scan.error_message = "Dual-engine network scan started: Nmap + socket scanner running in parallel."
        scan.engine_metadata = {
            **scan.engine_metadata,
            "engine": "nmap+socket",
            "execution_mode": "dual-engine-correlation",
        }
        db.commit()
        db.refresh(scan)

        # ── Shared progress state ─────────────────────────────────────────────
        # We map socket scanner progress (10-95) to overall 30-75 range
        # and let Nmap cover 10-30. Correlation is 75-95.
        nmap_findings: list[dict[str, Any]] = []
        socket_findings: list[dict[str, Any]] = []
        nmap_meta: dict[str, Any] = {}
        nmap_error: str | None = None
        socket_error: str | None = None

        def _update_progress(progress: int, message: str) -> None:
            """Thread-safe progress write with fresh DB session per call."""
            local_db = SessionLocal()
            try:
                s = local_db.get(Scan, scan.id)
                if s:
                    s.progress = str(progress)
                    s.error_message = message
                    local_db.commit()
            except Exception:
                local_db.rollback()
            finally:
                local_db.close()

        # ── Engine 1: Nmap ───────────────────────────────────────────────────
        def _run_nmap() -> None:
            nonlocal nmap_findings, nmap_meta, nmap_error
            try:
                _update_progress(10, "🔍 Nmap: launching service version scan + NSE scripts…")
                findings, meta = run_nmap_scan(scan.target)
                nmap_findings = findings
                nmap_meta = meta
                _update_progress(28, f"🔍 Nmap: completed — {len(findings)} raw findings.")
            except Exception as exc:
                nmap_error = str(exc)
                _update_progress(28, f"⚠️ Nmap scan failed: {exc}")

        # ── Engine 2: Python socket scanner ──────────────────────────────────
        def _run_socket() -> None:
            nonlocal socket_findings, socket_error
            last_pct = [30]

            def _socket_progress(inner_pct: int, detail: dict[str, Any]) -> None:
                # Map inner 10-95 → overall 30-72
                outer = 30 + int((inner_pct / 100) * 42)
                if outer > last_pct[0]:
                    last_pct[0] = outer
                    _update_progress(
                        outer,
                        f"🔌 Socket scanner: {detail.get('message', 'scanning…')} ({inner_pct}%)",
                    )

            try:
                findings = run_network_assessment(scan.target, progress_callback=_socket_progress)
                socket_findings = findings
            except Exception as exc:
                socket_error = str(exc)
                _update_progress(72, f"⚠️ Socket scanner failed: {exc}")

        # ── Run both engines in parallel ──────────────────────────────────────
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            nmap_future   = pool.submit(_run_nmap)
            socket_future = pool.submit(_run_socket)
            concurrent.futures.wait([nmap_future, socket_future])

        # ── Authenticated checks (SSH) on hosts where SSH is open ─────────────
        credential_findings: list[dict[str, Any]] = []
        credential_results: list[dict[str, Any]] = []
        credential_ids = list((scan.engine_metadata or {}).get("credential_ids") or [])
        if credential_ids:
            ssh_hosts = _ssh_hosts(nmap_findings + socket_findings, scan.target)
            _update_progress(73, f"🔑 Authenticated checks: signing in to {len(ssh_hosts)} host(s) over SSH…")
            cred_db = SessionLocal()
            try:
                from app.services.credentialed_scan import run_credentialed_checks

                credential_findings, credential_results = run_credentialed_checks(
                    cred_db, credential_ids, ssh_hosts,
                    progress=lambda i, n, h: _update_progress(73, f"🔑 Authenticated checks: {h} ({i + 1}/{n})…"),
                )
            except Exception as exc:
                credential_results = [{"error": f"Authenticated checks failed: {exc}"}]
            finally:
                cred_db.close()

        # ── Correlation phase ─────────────────────────────────────────────────
        _update_progress(75, "⚙️ Correlating findings from both engines…")

        correlated = correlate_network_findings(nmap_findings, socket_findings) + credential_findings
        correlation_summary = build_correlation_summary(
            correlated,
            nmap_count=len(nmap_findings),
            socket_count=len(socket_findings),
        )

        _update_progress(80, f"📊 Correlation complete: {len(correlated)} unique findings (Nmap: {len(nmap_findings)}, Socket: {len(socket_findings)}).")

        # ── Known CVEs for the exact product versions Nmap identified (NVD, by CPE) ──
        version_summary: dict[str, Any] = {}
        if nmap_findings:
            from app.services.version_cves import version_cve_findings

            version_db = SessionLocal()
            try:
                version_findings, version_summary = version_cve_findings(
                    version_db, nmap_findings, progress=lambda message: _update_progress(85, f"🧬 {message}"))
                correlated = correlated + version_findings
            except Exception as exc:  # never lose the scan over an enrichment step
                version_db.rollback()
                version_summary = {"status": "error", "warning": f"Known-CVE lookup failed: {exc}"}
            finally:
                version_db.close()

        _update_progress(90, f"📊 Saving {len(correlated)} findings…")

        # ── Store correlated findings with fresh DB session ────────────────────
        finish_db = SessionLocal()
        try:
            target_scan = finish_db.get(Scan, scan.id)
            if target_scan:
                _store_findings(finish_db, target_scan, correlated)
                target_scan.status = "completed"
                target_scan.progress = "100"
                target_scan.finished_at = datetime.now(timezone.utc)
                target_scan.error_message = None

                error_notes: list[str] = []
                if nmap_error:
                    error_notes.append(f"Nmap error: {nmap_error}")
                if socket_error:
                    error_notes.append(f"Socket error: {socket_error}")
                if error_notes:
                    target_scan.error_message = " | ".join(error_notes)

                target_scan.engine_metadata = {
                    **(target_scan.engine_metadata or {}),
                    **nmap_meta,
                    "execution_mode": "dual-engine-correlation",
                    "correlation": correlation_summary,
                    "nmap_available": nmap_meta.get("nmap_available", False),
                    "scan_depth": "deep",
                    **({"version_cves": version_summary} if version_summary else {}),
                    **({"scan_warnings": list((target_scan.engine_metadata or {}).get("scan_warnings") or [])
                        + [version_summary["warning"]]} if version_summary.get("warning") else {}),
                    **({"authenticated_checks": {
                        "hosts": len(credential_results),
                        "authenticated": sum(1 for r in credential_results if r.get("authenticated")),
                        "results": credential_results[:200],
                    }} if credential_ids else {}),
                }
                finish_db.commit()
        finally:
            finish_db.close()

        return scan

    except Exception as exc:
        scan.status = "failed"
        scan.error_message = f"Dual-engine network assessment failed: {exc}"
        db.commit()
        db.refresh(scan)
        return scan


def _ssh_hosts(findings: list[dict[str, Any]], target: str) -> list[tuple[str, int]]:
    """(host, port) pairs where a scan engine saw SSH."""
    hosts: dict[tuple[str, int], None] = {}
    for item in findings:
        port = item.get("port")
        service = str(item.get("service") or "").lower()
        if not isinstance(port, int) or port <= 0 or not (port == 22 or "ssh" in service):
            continue
        host = str((item.get("metadata") or {}).get("host") or "").strip() or target.split("/")[0]
        if "/" in host:
            continue
        hosts[(host, port)] = None
    return list(hosts)


def _env_seconds(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _stamp(scan: Scan, name: str, since: datetime | None = None, value: float | None = None) -> None:
    """Record how long a stage took, in seconds, under engine_metadata['timings']."""
    if value is None:
        if since is None:
            return
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        value = (datetime.now(timezone.utc) - since).total_seconds()
    meta = dict(scan.engine_metadata or {})
    meta["timings"] = {**(meta.get("timings") or {}), name: round(value)}
    scan.engine_metadata = meta


def _augment_web_findings(db: Session, scan: Scan, target: str, findings: list[dict[str, Any]], zap_client: Any | None) -> list[dict[str, Any]]:
    """Run the extra web engines and the false-positive controls on a web scan's results."""
    from app.services import web_pipeline as wp

    warnings: list[str] = []
    stages: dict[str, Any] = {}

    def status(progress: int, text: str) -> None:
        scan.progress = str(progress)
        scan.error_message = text
        db.commit()

    eff = (scan.engine_metadata or {}).get("pace_effective") or wp.resolve_pace((scan.engine_metadata or {}).get("pace"), target)
    crawled = list((scan.engine_metadata or {}).get("crawled_urls") or [])
    if not crawled and not (scan.engine_metadata or {}).get("katana_done"):
        # Only when Katana never ran (the no-ZAP fallback path); an empty result is a result.
        status(91, "Katana: discovering JavaScript endpoints and sitemap URLs...")
        crawled, w = wp.katana_crawl(target, pace_name=eff)
        warnings += w
    stages["katana_urls"] = len(crawled)

    status(92, "Waiting for the target to respond normally again before the next engines...")
    # Already known to be blocking: one short check instead of a three-minute wait.
    blocked_before = bool((scan.engine_metadata or {}).get("target_blocked"))
    ready, waited, answered = wp.wait_for_target(target, max_wait=30 if blocked_before else None)
    stages["target_recovery_seconds"] = waited
    if not answered:
        # Nothing to test: don't spend 25 minutes of Nuclei and confirmation on a target that is gone.
        if not blocked_before:
            warnings.append(f"The target stopped answering (no response for {int(waited)}s), so Nuclei, testssl.sh "
                            "and the confirmation tools were skipped. " + wp.blocked_advice(wp._host_port(target)[0]))
        stages["skipped_unreachable"] = True
        wp.cancel_background_checks(str(scan.id))
        scan.engine_metadata = {
            **(scan.engine_metadata or {}),
            "pipeline": stages,
            "scan_warnings": list((scan.engine_metadata or {}).get("scan_warnings") or []) + warnings,
        }
        db.commit()
        return wp.merge_findings(findings)
    if not ready:
        warnings.append(f"The target was still slow {int(waited)}s after the active scan; later engine results may be incomplete.")

    bg = None
    if (scan.engine_metadata or {}).get("parallel_checks"):
        status(93, "Finishing Nuclei and testssl.sh (started alongside the active scan)...")
        w0 = datetime.now(timezone.utc)
        bg = wp.collect_background_checks(str(scan.id), timeout=_env_seconds("NUCLEI_MAX_SECONDS", 1500) + 600)
        _stamp(scan, "waited_for_parallel_seconds", since=w0)
    if bg and not bg.get("cancelled"):
        nuclei, tls = bg["nuclei"], bg["tls"]
        warnings += bg["nuclei_warnings"] + bg["tls_warnings"]
        _stamp(scan, "nuclei_seconds", value=bg["nuclei_seconds"])
        _stamp(scan, "testssl_seconds", value=bg["testssl_seconds"])
        stages["parallel"] = True
        if any("?" in u for u in crawled):
            status(94, "Nuclei: fuzzing the parameters of crawled URLs...")
            d0 = datetime.now(timezone.utc)
            dast, w = wp.run_nuclei(target, crawled, pace_name=eff, signature=False)
            nuclei = nuclei + dast
            warnings += w
            _stamp(scan, "nuclei_dast_seconds", since=d0)
    else:
        status(92, "Nuclei: checking known CVEs, exposed files and misconfigurations...")
        n0 = datetime.now(timezone.utc)
        nuclei, w = wp.run_nuclei(target, crawled, pace_name=eff)
        warnings += w
        _stamp(scan, "nuclei_seconds", since=n0)
        status(95, "testssl.sh: checking TLS protocols, ciphers and certificate...")
        t0 = datetime.now(timezone.utc)
        tls, w = wp.run_testssl(target)
        warnings += w
        _stamp(scan, "testssl_seconds", since=t0)
    stages["nuclei_findings"] = len(nuclei)
    stages["testssl_findings"] = len(tls)

    combined = findings + nuclei + tls
    if zap_client is not None:
        wp.wait_for_target(target)
        status(97, "Confirming XSS with Dalfox and SQL injection with sqlmap (detection only)...")
        warnings += wp.confirm_injections(combined, zap_client)
    if any((f.get("metadata") or {}).get("time_based") for f in combined):
        status(97, "Re-checking timing-based hits on a quiet target to rule out slow-response false positives...")
        wp.wait_for_target(target)
        warnings += wp.reverify_time_based(combined)
    confirmations = [((f.get("metadata") or {}).get("confirmation") or {}).get("status") for f in combined]
    stages["confirmed"] = confirmations.count("confirmed")
    stages["not_reproduced"] = confirmations.count("not_reproduced")
    stages["inconclusive"] = confirmations.count("inconclusive")

    status(98, "Merging the same issue reported by several engines...")
    merged = wp.merge_findings(combined)
    stages["before_merge"] = len(combined)
    stages["after_merge"] = len(merged)
    stages["corroborated"] = sum(1 for f in merged if (f.get("metadata") or {}).get("corroborated"))

    scan.engine_metadata = {
        **(scan.engine_metadata or {}),
        "pipeline": stages,
        "scan_warnings": list((scan.engine_metadata or {}).get("scan_warnings") or []) + warnings,
    }
    db.commit()
    return merged


def run_direct_web_scan(db: Session, scan: Scan) -> Scan:
    from app.services.web_assessment import run_web_assessment
    try:
        scan.status = "running"
        scan.started_at = scan.started_at or datetime.now(timezone.utc)
        scan.progress = "10"
        scan.error_message = "Direct web scanning assessment is running. Testing surface forms and headers..."
        scan.engine_metadata = {
            **scan.engine_metadata,
            "engine": "web-db",
            "execution_mode": "direct-correlation",
        }
        db.commit()
        db.refresh(scan)

        def _progress_callback(progress: int, detail: dict[str, Any]) -> None:
            scan.progress = str(progress)
            scan.error_message = detail.get("message")
            scan.engine_metadata = {
                **scan.engine_metadata,
                "assessment_phase": detail.get("phase"),
                "assessment_detail": detail,
            }
            db.commit()
            db.refresh(scan)

        normalized_findings = run_web_assessment(scan.target, progress_callback=_progress_callback)
        normalized_findings = _augment_web_findings(db, scan, scan.target, normalized_findings, zap_client=None)
        scan.progress = "99"
        scan.error_message = "Direct assessment completed. Storing findings..."
        db.commit()
        db.refresh(scan)
        _store_findings(db, scan, normalized_findings)
        scan.status = "completed"
        scan.progress = "100"
        scan.finished_at = datetime.now(timezone.utc)
        scan.error_message = None
        scan.engine_metadata = {
            **scan.engine_metadata,
            "execution_mode": "direct-correlation",
            "web_alerts_count": len(normalized_findings),
        }
        db.commit()
        db.refresh(scan)
        return scan
    except Exception as exc:
        scan.status = "failed"
        scan.error_message = str(exc)
        db.commit()
        db.refresh(scan)
        return scan


def launch_zap_scan(db: Session, scan: Scan) -> Scan:
    # Fail fast, with the real reason, when the scanner cannot reach the target at all.
    from app.services import web_pipeline as wp

    reachable, detail = wp.probe_target(scan.target)
    scan.engine_metadata = {**(scan.engine_metadata or {}), "preflight": {"reachable": reachable, "detail": detail}}
    if not reachable:
        scan.status = "failed"
        scan.progress = "100"
        scan.finished_at = datetime.now(timezone.utc)
        scan.error_message = f"Target unreachable: {detail}"
        db.commit()
        db.refresh(scan)
        return scan
    from app.services import web_pipeline as wp

    client = ZAPClient()
    try:
        eff = wp.resolve_pace((scan.engine_metadata or {}).get("pace"), scan.target)
        scan.engine_metadata = {**(scan.engine_metadata or {}), "pace_effective": eff}
        metadata = client.launch_scan(scan.target, scan.profile, pace_name=eff)
        if os.getenv("WEB_PARALLEL_CHECKS", "1") == "1":
            # Nuclei's signature checks and testssl.sh need only the site's address, not ZAP's crawl:
            # start them now, alongside ZAP's spider and active scan. Nuclei's parameter-fuzzing (DAST)
            # pass, which does need the crawled URLs, runs at the end.
            wp.start_background_checks(str(scan.id), metadata.get("target") or scan.target, [], eff)
            metadata = {**metadata, "parallel_checks": True}
    except Exception as exc:
        print(f"[ZAP] Launch failed ({exc}), falling back to direct deep web assessment.")
        # Say so on the scan: without ZAP there is no spider or active scan, so coverage is lower.
        scan.engine_metadata = {
            **(scan.engine_metadata or {}),
            "zap_unavailable": True,
            "scan_warnings": list((scan.engine_metadata or {}).get("scan_warnings") or [])
            + ["ZAP was unreachable, so this scan ran without ZAP's spider and active scan "
               "(Katana, Nuclei, testssl.sh and the built-in checks only). Re-run once ZAP is back for full coverage."],
        }
        db.commit()
        return run_direct_web_scan(db, scan)

    scan.target = metadata["target"]
    scan.status = "queued"
    scan.started_at = datetime.now(timezone.utc)
    scan.progress = "5"
    scan.error_message = None
    scan.engine_metadata = {**scan.engine_metadata, **metadata}
    db.add(
        AuditLog(
            actor=scan.triggered_by or "system",
            action="scan.launch",
            resource_type="scan",
            resource_id=str(scan.id),
            details={"tool": scan.tool, "target": scan.target, "phase": "spider", "remote_task_id": metadata["remote_task_id"]},
        )
    )
    db.commit()
    db.refresh(scan)
    return refresh_zap_scan(db, scan)



def launch_mobsf_scan(db: Session, scan: Scan) -> Scan:
    client = MobSFClient()
    file_path = (scan.engine_metadata or {}).get("stored_file_path")
    metadata = client.launch_scan(scan.target, file_path=file_path)
    scan.status = "queued"
    scan.started_at = datetime.now(timezone.utc)
    scan.progress = "10"
    scan.error_message = None
    scan.engine_metadata = {**scan.engine_metadata, **metadata, "phase": "upload"}
    db.add(
        AuditLog(
            actor=scan.triggered_by or "system",
            action="scan.launch",
            resource_type="scan",
            resource_id=str(scan.id),
            details={"tool": scan.tool, "target": scan.target, "phase": "upload", "remote_task_id": metadata["remote_task_id"]},
        )
    )
    db.commit()
    db.refresh(scan)
    return scan


def analyze_mobile_scan(scan: Scan) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    metadata = scan.engine_metadata or {}
    file_path = metadata.get("stored_file_path")
    file_name = metadata.get("original_file_name") or scan.target
    if not file_path:
        normalized = _mock_results(scan)
        return normalized, {"analysis_engine": "mock-mobile", "fallback_reason": "no-stored-binary"}

    client = MobSFClient()
    try:
        findings, remote_metadata = client.scan_binary(str(file_path), str(file_name))
        if findings:
            return findings, {**metadata, **remote_metadata}
    except Exception as exc:
        local_findings, local_metadata = local_mobile_static_analysis(str(file_path), str(file_name))
        return local_findings, {**metadata, **local_metadata, "fallback_reason": str(exc)}

    local_findings, local_metadata = local_mobile_static_analysis(str(file_path), str(file_name))
    return local_findings, {**metadata, **local_metadata, "fallback_reason": "mobsf-returned-no-findings"}


def refresh_openvas_scan(db: Session, scan: Scan) -> Scan:
    metadata = scan.engine_metadata or {}
    remote_task_id = metadata.get("remote_task_id")
    if not remote_task_id:
        return scan

    client = OpenVASClient()
    try:
        status = client.get_task_status(remote_task_id)
        report_id = status.get("remote_report_id") or metadata.get("remote_report_id")

        scan.status = status["status"]
        scan.progress = str(status.get("progress", "0"))
        scan.error_message = None
        scan.engine_metadata = {
            **scan.engine_metadata,
            "status_text": status.get("status_text"),
            "remote_report_id": report_id,
        }

        if scan.status == "completed" and report_id and not scan.result_summary.get("ingested"):
            try:
                normalized_findings = client.get_report_results(report_id, task_id=str(remote_task_id))
            except Exception as exc:
                scan.status = "completed"
                scan.error_message = f"Report retrieval pending: {exc}"
                scan.engine_metadata = {
                    **scan.engine_metadata,
                    "report_retry_pending": True,
                }
            else:
                _store_findings(db, scan, normalized_findings)
                scan.finished_at = datetime.now(timezone.utc)
                scan.error_message = None
                scan.engine_metadata = {
                    **scan.engine_metadata,
                    "report_retry_pending": False,
                }
    except Exception as exc:
        scan.status = "failed"
        scan.error_message = str(exc)

    db.commit()
    db.refresh(scan)
    return scan


ZAP_MAX_ACTIVE_MINUTES = int(os.getenv("ZAP_MAX_ACTIVE_MINUTES", "120"))
ZAP_MAX_STATUS_FAILURES = int(os.getenv("ZAP_MAX_STATUS_FAILURES", "12"))
ZAP_POLL_SECONDS = 10
BLOCK_PROBE_SECONDS = int(os.getenv("WEB_BLOCK_PROBE_SECONDS", "60"))
BLOCK_ABORT_SECONDS = int(os.getenv("WEB_BLOCK_ABORT_SECONDS", "180"))


def _watch_for_block(metadata: dict[str, Any], target: str) -> tuple[dict[str, Any], bool]:
    """Probe the target about once a minute while ZAP runs. Returns (metadata, blocked) where blocked
    means it has sent nothing back for BLOCK_ABORT_SECONDS: further scanning would test nothing."""
    from app.services import web_pipeline as wp

    now = datetime.now(timezone.utc)
    last = metadata.get("block_probe_at")
    if last and (now - datetime.fromisoformat(last)).total_seconds() < BLOCK_PROBE_SECONDS:
        return metadata, False
    metadata = {**metadata, "block_probe_at": now.isoformat()}
    if wp.target_answers(target):
        return {**metadata, "unreachable_since": None}, False
    since = metadata.get("unreachable_since") or now.isoformat()
    metadata = {**metadata, "unreachable_since": since}
    return metadata, (now - datetime.fromisoformat(since)).total_seconds() >= BLOCK_ABORT_SECONDS


def refresh_zap_scan(db: Session, scan: Scan) -> Scan:
    client = ZAPClient()
    metadata = scan.engine_metadata or {}
    phase = metadata.get("phase", "spider")
    target = metadata.get("target") or scan.target

    try:
        if phase == "spider":
            spider_scan_id = metadata.get("spider_scan_id")
            if not spider_scan_id:
                raise RuntimeError("ZAP spider scan id is missing.")

            spider_status = client.get_spider_status(str(spider_scan_id))
            spider_progress = spider_status["progress"]
            mapped_progress = round(spider_progress * 0.4)
            scan.status = "running"
            scan.progress = str(min(mapped_progress, 40))
            scan.error_message = f"🕷️ ZAP Spider: {spider_progress}% complete. Discovering web pages and application routes..."
            scan.engine_metadata = {**metadata, "phase": "spider", "spider_progress": spider_progress}

            if spider_status["status"] != "completed":
                watched, blocked = _watch_for_block(scan.engine_metadata, target)
                scan.engine_metadata = watched
                if blocked:
                    from app.services import web_pipeline as wp

                    client.stop_spider(str(spider_scan_id))
                    client.stop_ajax_spider()
                    wp.cancel_background_checks(str(scan.id))
                    host = wp._host_port(target)[0]
                    scan.engine_metadata = {
                        **scan.engine_metadata, "target_blocked": True, "blocked_during": "spider",
                        "scan_warnings": list(scan.engine_metadata.get("scan_warnings") or [])
                        + [f"The target stopped answering during crawling ({spider_progress}%). " + wp.blocked_advice(host)],
                    }
                    spider_status = {"status": "completed", "progress": spider_progress}

            if spider_status["status"] == "completed":
                # Katana finds endpoints ZAP's spider misses (JavaScript routes, sitemap, robots.txt);
                # requesting them through ZAP puts them in scope for the active scan.
                from app.services import web_pipeline as wp

                scan.error_message = "Katana: crawling JavaScript-heavy pages for endpoints the spider missed..."
                db.commit()
                client.stop_ajax_spider()
                eff = scan.engine_metadata.get("pace_effective")
                _stamp(scan, "crawl_seconds", since=scan.started_at)
                k0 = datetime.now(timezone.utc)
                crawled, crawl_warnings = ([], []) if scan.engine_metadata.get("target_blocked") else wp.katana_crawl(target, pace_name=eff)
                _stamp(scan, "katana_seconds", since=k0)
                fed = wp.feed_urls_to_zap(client, crawled) if crawled else 0
                scan.engine_metadata = {
                    **scan.engine_metadata,
                    "crawled_urls": crawled[:300],
                    "katana_done": True,
                    "katana_fed_to_zap": fed,
                    "scan_warnings": list(scan.engine_metadata.get("scan_warnings") or []) + crawl_warnings,
                }
                active_metadata = (
                    {"active_scan_id": None, "active_scan_error": "Active scan skipped: the target had stopped answering."}
                    if scan.engine_metadata.get("target_blocked") else client.launch_active_scan(target)
                )
                if (active_metadata.get("active_scan_id") is not None and not scan.engine_metadata.get("parallel_checks")
                        and os.getenv("WEB_PARALLEL_CHECKS", "1") == "1"):
                    # Nuclei and testssl.sh don't need ZAP's results: run them now, side by side.
                    wp.start_background_checks(str(scan.id), target, crawled, eff)
                    active_metadata = {**active_metadata, "parallel_checks": True}
                scan.status = "running"
                scan.progress = "40"
                scan.error_message = "⚡ ZAP Active Scan launched. Probing discovered routes for security vulnerabilities..."
                scan.engine_metadata = {
                    **scan.engine_metadata,
                    **active_metadata,
                    "phase": "active",
                    "active_progress": 0,
                }
        elif phase == "active":
            # NOTE: ZAP numbers scans from 0, so "0" is a real scan id and must be polled.
            active_scan_id = metadata.get("active_scan_id")
            warnings = list(metadata.get("scan_warnings") or [])
            if active_scan_id is None or str(active_scan_id).strip() == "":
                warnings.append(metadata.get("active_scan_error") or "ZAP active scan did not start; results come from spidering and passive checks only.")
                active_status = {"status": "completed", "progress": 100}
            else:
                started = metadata.get("active_started_at")
                if not started:
                    started = datetime.now(timezone.utc).isoformat()
                    metadata = {**metadata, "active_started_at": started}
                elapsed_min = (datetime.now(timezone.utc) - datetime.fromisoformat(started)).total_seconds() / 60
                try:
                    active_status = client.get_active_scan_status(str(active_scan_id))
                    metadata = {**metadata, "status_failures": 0}
                except Exception as status_exc:
                    failures = int(metadata.get("status_failures") or 0) + 1
                    metadata = {**metadata, "status_failures": failures}
                    if failures < ZAP_MAX_STATUS_FAILURES:
                        # Transient ZAP/API hiccup: keep the scan running and try again next poll.
                        scan.engine_metadata = metadata
                        db.commit()
                        db.refresh(scan)
                        return scan
                    warnings.append(f"Lost contact with ZAP while the active scan was running ({status_exc}); results may be incomplete.")
                    active_status = {"status": "completed", "progress": int(metadata.get("active_progress") or 0)}
                if active_status["status"] != "completed":
                    metadata, blocked = _watch_for_block(metadata, target)
                    if blocked:
                        from app.services import web_pipeline as wp

                        wp.cancel_background_checks(str(scan.id))
                        client.stop_active_scan(str(active_scan_id))
                        warnings.append(f"The target stopped answering {active_status.get('progress', 0)}% into the active scan. "
                                        + wp.blocked_advice(wp._host_port(target)[0]))
                        metadata = {**metadata, "target_blocked": True, "blocked_during": "active"}
                        active_status = {"status": "completed", "progress": active_status.get("progress", 0)}
                if active_status["status"] != "completed" and elapsed_min >= ZAP_MAX_ACTIVE_MINUTES:
                    client.stop_active_scan(str(active_scan_id))
                    warnings.append(
                        f"Active scan stopped after the {ZAP_MAX_ACTIVE_MINUTES}-minute limit at {active_status.get('progress', 0)}%; results are partial."
                    )
                    active_status = {"status": "completed", "progress": active_status.get("progress", 0)}
            metadata = {**metadata, "scan_warnings": warnings}

            active_progress = active_status.get("progress", 100)
            mapped_progress = 40 + round(active_progress * 0.58)
            scan.status = "running"
            scan.progress = str(min(mapped_progress, 98))
            scan.error_message = f"⚡ ZAP Active Scan: {active_progress}% complete. Probing target for SQLi, XSS, SSRF, & auth vulnerabilities..."
            scan.engine_metadata = {**metadata, "phase": "active", "active_progress": active_progress}
            metadata = scan.engine_metadata

            if active_status["status"] == "completed":
                if metadata.get("active_started_at"):
                    _stamp(scan, "active_seconds", since=datetime.fromisoformat(metadata["active_started_at"]))
                scan.progress = "99"
                scan.error_message = "📊 Processing and ingesting ZAP vulnerability findings..."
                db.commit()
                try:
                    raw_alerts = client.get_alerts(target)
                    normalized_findings = client.normalize_results(raw_alerts)
                except Exception as exc:
                    fetch_failures = int(metadata.get("alert_fetch_failures") or 0) + 1
                    print(f"[ZAP] Failed to fetch alerts for {target} (attempt {fetch_failures}): {exc}")
                    if fetch_failures < ZAP_MAX_STATUS_FAILURES:
                        # Do not finish the scan with zero ZAP results; try again on the next poll.
                        scan.engine_metadata = {**metadata, "alert_fetch_failures": fetch_failures}
                        db.commit()
                        db.refresh(scan)
                        return scan
                    scan.engine_metadata = {
                        **metadata,
                        "alert_fetch_failures": fetch_failures,
                        "scan_warnings": list(metadata.get("scan_warnings") or [])
                        + [f"ZAP alerts could not be retrieved ({exc}); only built-in web checks are included."],
                    }
                    normalized_findings = []

                # ALWAYS run web_assessment in addition to ZAP — not just as fallback.
                # web_assessment does deep API/header/cookie/path scanning that ZAP misses on SPAs.
                from app.services.web_assessment import run_web_assessment
                from app.services.web_pipeline import target_answers

                try:
                    # A target that has stopped answering would only make every built-in check time out.
                    if (scan.engine_metadata or {}).get("target_blocked") and not target_answers(target):
                        raise RuntimeError("target is not answering; built-in checks skipped")
                    web_findings = run_web_assessment(target)
                    # Merge: keep findings with distinct title and URL/path
                    existing_keys = {
                        (
                            f.get("title", "").strip().lower(),
                            ((f.get("metadata") or {}).get("url") or (f.get("metadata") or {}).get("path") or "").strip().lower(),
                        )
                        for f in normalized_findings
                    }
                    for wf in web_findings:
                        wf_meta = wf.get("metadata") or {}
                        wf_key = (
                            wf.get("title", "").strip().lower(),
                            (wf_meta.get("url") or wf_meta.get("path") or "").strip().lower(),
                        )
                        if wf_key not in existing_keys:
                            normalized_findings.append(wf)
                            existing_keys.add(wf_key)
                except Exception as web_exc:
                    print(f"[WebAssessment] Failed: {web_exc}")

                try:
                    normalized_findings = _augment_web_findings(db, scan, target, normalized_findings, zap_client=client)
                except Exception as aug_exc:
                    print(f"[WebPipeline] Failed: {aug_exc}")
                    scan.engine_metadata = {
                        **scan.engine_metadata,
                        "scan_warnings": list(scan.engine_metadata.get("scan_warnings") or [])
                        + [f"Extra web engines failed ({aug_exc}); ZAP and built-in results are still included."],
                    }

                _store_findings(db, scan, normalized_findings)
                scan.status = "completed"
                scan.progress = "100"
                scan.finished_at = datetime.now(timezone.utc)
                _stamp(scan, "total_seconds", since=scan.started_at)
                scan_warnings = (scan.engine_metadata or {}).get("scan_warnings") or []
                scan.error_message = " ".join(scan_warnings) if scan_warnings else None
                scan.engine_metadata = {
                    **scan.engine_metadata,
                    "phase": "completed",
                    "alert_count": len(normalized_findings),
                }

        elif phase == "completed":
            scan.status = "completed"
            scan.progress = "100"
            scan.error_message = None
        else:
            raise RuntimeError(f"Unsupported ZAP scan phase '{phase}'.")
    except Exception as exc:
        print(f"[ZAP] Refresh/probe failed ({exc}), executing direct deep web assessment fallback.")
        return run_direct_web_scan(db, scan)

    db.commit()
    db.refresh(scan)
    return scan



def _background_openvas_worker(scan_id: str) -> None:
    try:
        for _ in range(240):
            db = SessionLocal()
            try:
                scan = db.get(Scan, scan_id)
                if not scan or _lost_claim(scan):
                    return
                _scope_to_scan(db, scan)

                report_retry_pending = bool((scan.engine_metadata or {}).get("report_retry_pending"))
                if scan.status in {"failed", "cancelled"}:
                    return
                if scan.status == "completed" and scan.result_summary.get("ingested"):
                    return
                if scan.status == "completed" and not report_retry_pending and not scan.result_summary.get("ingested"):
                    refresh_openvas_scan(db, scan)
                    scan = db.get(Scan, scan_id)
                    if scan and scan.result_summary.get("ingested"):
                        return

                if scan.status == "paused":
                    time.sleep(10)
                    continue

                if not scan.started_at:
                    scan.started_at = datetime.now(timezone.utc)
                    db.commit()
                    db.refresh(scan)

                remote_task_id = (scan.engine_metadata or {}).get("remote_task_id")

                if not remote_task_id:
                    run_direct_network_scan(db, scan)
                    return
                else:
                    refresh_openvas_scan(db, scan)
                    scan = db.get(Scan, scan_id)
                    if scan and (scan.status == "cancelled" or (scan.status == "completed" and scan.result_summary.get("ingested"))):
                        return
            finally:
                db.close()

            time.sleep(30)
    finally:
        with _worker_lock:
            _active_workers.discard(scan_id)


def _lost_claim(scan: Scan) -> bool:
    from app.services import scan_queue

    if scan_queue.lost_claim(scan):
        print(f"[orchestrator] Scan {scan.id} is now held by {scan.claimed_by}; stopping the local worker.", flush=True)
        return True
    return False


_paused_local: set[str] = set()


def _local_web_checks(scan_id: str, action: str) -> None:
    """Pause/resume the web check processes of a scan running on this node. pause_scan() does this
    directly when the request lands on the same process; on a dedicated node the worker does it when
    it sees the new status."""
    if (action == "pause") == (scan_id in _paused_local):
        return
    from app.services import web_pipeline as wp

    try:
        getattr(wp, f"{action}_background_checks")(scan_id)
    except Exception as exc:
        print(f"[orchestrator] Could not {action} web checks of {scan_id}: {exc}", flush=True)
    if action == "pause":
        _paused_local.add(scan_id)
    else:
        _paused_local.discard(scan_id)


def _stop_local_checks_if_cancelled(scan_id: str) -> None:
    _paused_local.discard(scan_id)
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is not None and scan.status == "cancelled":
            from app.services import web_pipeline as wp

            wp.resume_background_checks(scan_id)
            wp.cancel_background_checks(scan_id)
    except Exception as exc:
        print(f"[orchestrator] Could not stop web checks of {scan_id}: {exc}", flush=True)
    finally:
        db.close()


def _prepare_web_auth(db: Session, scan: Scan) -> bool:
    """Sign in with the scan's web auth profile (if any) and make every engine send the session.
    Returns False (and fails the scan) when sign-in fails: an unauthenticated scan would look
    complete while missing everything behind the login."""
    from app.services import web_auth
    from app.services import web_pipeline as wp

    try:
        ctx = web_auth.context_for_scan(db, scan)
    except web_auth.WebAuthError as exc:
        _set_scan_state(db, scan, status="failed", error_message=f"Sign-in to the application failed: {exc}")
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
        _append_audit_log(db, scan, "scan.failed", {"tool": scan.tool, "reason": f"web sign-in failed: {exc}"})
        return False
    if ctx is None:
        wp.set_thread_auth(None)
        return True
    wp.set_thread_auth(ctx.headers, ctx.exclude_regex)
    auth_meta: dict[str, Any] = {"profile": ctx.profile_name, "headers": ctx.header_names()}
    try:
        client = ZAPClient()
        auth_meta["zap_rules"] = client.add_auth_rules(str(scan.id), web_auth.origin_regex(ctx.origin), ctx.headers)
        for regex in ctx.exclude_regex:
            client.exclude_from_scan(regex)
    except Exception as exc:
        auth_meta["zap_error"] = f"ZAP could not be given the session ({exc}); the other engines are authenticated."
    scan.engine_metadata = {**(scan.engine_metadata or {}), "auth": auth_meta}
    db.commit()
    return True


def _cleanup_web_auth(scan_id: str, force: bool = False) -> None:
    """Remove the scan's ZAP header rules and forget its session once the scan is over."""
    from app.services import web_auth
    from app.services import web_pipeline as wp

    wp.set_thread_auth(None)
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None or (not force and scan.status not in {"completed", "failed", "cancelled"}):
            return
        rules = ((scan.engine_metadata or {}).get("auth") or {}).get("zap_rules") or []
        if rules:
            try:
                ZAPClient().remove_auth_rules(rules)
            except Exception:
                pass
        web_auth.forget_scan(scan_id)
    finally:
        db.close()


def _background_zap_worker(scan_id: str) -> None:
    auth_ready = False
    try:
        max_polls = int((ZAP_MAX_ACTIVE_MINUTES + 60) * 60 / ZAP_POLL_SECONDS)
        for _ in range(max_polls):
            db = SessionLocal()
            try:
                scan = db.get(Scan, scan_id)
                if not scan or _lost_claim(scan):
                    return
                _scope_to_scan(db, scan)
                if scan.status in {"completed", "failed", "cancelled"}:
                    return
                if scan.status == "paused":
                    _local_web_checks(scan_id, "pause")
                    time.sleep(5)
                    continue
                _local_web_checks(scan_id, "resume")
                if not auth_ready:
                    if not _prepare_web_auth(db, scan):
                        return
                    auth_ready = True

                if not scan.started_at:
                    scan.started_at = datetime.now(timezone.utc)
                    db.commit()
                    db.refresh(scan)

                metadata = scan.engine_metadata or {}
                if not metadata.get("spider_scan_id") and not metadata.get("active_scan_id"):
                    try:
                        launch_zap_scan(db, scan)
                    except Exception as exc:
                        # Mark as FAILED so the user sees the real error — do NOT silently
                        # replace with a shallow HTTP probe that completes in seconds.
                        _set_scan_state(
                            db, scan,
                            status="failed",
                            error_message=f"ZAP scanner unavailable: {exc}. Ensure the ZAP container is running (docker compose up -d) and ZAP_API_KEY is set correctly, then retry.",
                        )
                        _append_audit_log(db, scan, "scan.failed", {"tool": scan.tool, "reason": str(exc)})
                        return
                else:
                    refresh_zap_scan(db, scan)

                scan = db.get(Scan, scan_id)
                if scan and scan.status in {"completed", "failed", "cancelled"}:
                    return
            except Exception as loop_exc:
                print(f"[ZAP worker] Loop error for scan {scan_id}: {loop_exc}")
            finally:
                db.close()

            time.sleep(10)
    finally:
        with _worker_lock:
            _active_workers.discard(scan_id)
        _stop_local_checks_if_cancelled(scan_id)
        _cleanup_web_auth(scan_id)


def _background_mobsf_worker(scan_id: str) -> None:
    try:
        for _ in range(30):
            db = SessionLocal()
            try:
                scan = db.get(Scan, scan_id)
                if not scan or _lost_claim(scan):
                    return
                _scope_to_scan(db, scan)
                if scan.status in {"completed", "failed", "cancelled"}:
                    return
                if scan.status == "paused":
                    time.sleep(5)
                    continue

                if not scan.started_at:
                    scan.started_at = datetime.now(timezone.utc)
                    db.commit()
                    db.refresh(scan)

                metadata = scan.engine_metadata or {}
                phase = metadata.get("phase", "queued")
                if not metadata.get("remote_task_id"):
                    launch_mobsf_scan(db, scan)
                elif phase == "upload":
                    scan.status = "running"
                    scan.progress = "45"
                    scan.error_message = None
                    scan.engine_metadata = {**metadata, "phase": "analysis"}
                    db.commit()
                    db.refresh(scan)
                elif phase == "analysis":
                    scan.status = "running"
                    scan.progress = "80"
                    scan.error_message = None
                    normalized_findings, mobile_metadata = analyze_mobile_scan(scan)
                    _store_findings(db, scan, normalized_findings)
                    scan.status = "completed"
                    scan.progress = "100"
                    scan.finished_at = datetime.now(timezone.utc)
                    scan.engine_metadata = {**metadata, **mobile_metadata, "phase": "completed"}
                    db.commit()
                    db.refresh(scan)
                    return
            finally:
                db.close()
            time.sleep(5)
    finally:
        with _worker_lock:
            _active_workers.discard(scan_id)


def enqueue_openvas_scan(scan_id: str) -> None:
    """The scan is already stored as queued/waiting: wake this process's scanner node so it claims
    it now. Dedicated scanner nodes find it at their next poll (services/scan_queue.py)."""
    from app.services import scan_queue

    scan_queue.nudge()


def enqueue_mobsf_scan(scan_id: str) -> None:
    """The scan is already stored as queued/waiting: wake this process's scanner node so it claims
    it now. Dedicated scanner nodes find it at their next poll (services/scan_queue.py)."""
    from app.services import scan_queue

    scan_queue.nudge()


def _engine_control(scan: Scan, action: str) -> list[str]:
    """Pause or resume the scan engines themselves, not just the platform's status."""
    meta = scan.engine_metadata or {}
    done: list[str] = []
    try:
        if scan.tool == "zap":
            client = ZAPClient()
            if meta.get("active_scan_id") not in (None, ""):
                getattr(client, f"{action}_active_scan")(str(meta["active_scan_id"]))
                done.append(f"zap active scan {action}d")
            elif meta.get("spider_scan_id") not in (None, ""):
                getattr(client, f"{action}_spider")(str(meta["spider_scan_id"]))
                done.append(f"zap spider {action}d")
            from app.services import web_pipeline as wp

            count = getattr(wp, f"{action}_background_checks")(str(scan.id))
            if count:
                done.append(f"{count} web check process(es) {action}d")
        elif scan.tool in {"openvas", "nmap"} and meta.get("remote_task_id"):
            client = OpenVASClient()
            if action == "pause":
                client.stop_task(str(meta["remote_task_id"]))
                done.append("openvas task stopped")
            else:
                client.resume_task(str(meta["remote_task_id"]))
                done.append("openvas task resumed")
    except Exception as exc:  # the status change still applies; record what the engine said
        done.append(f"engine {action} failed: {exc}")
    return done


def pause_scan(db: Session, scan: Scan, actor: str | None = None) -> Scan:
    if scan.status in {"completed", "failed", "cancelled"}:
        return scan
    engine = _engine_control(scan, "pause")
    _set_scan_state(
        db,
        scan,
        status="paused",
        error_message="Assessment paused. Resume when you are ready to continue.",
    )
    _append_audit_log(db, scan, "scan.pause", {"tool": scan.tool, "target": scan.target, "engine": engine}, actor=actor)
    return scan


def resume_scan(db: Session, scan: Scan, actor: str | None = None) -> Scan:
    if scan.status != "paused":
        return scan

    metadata = scan.engine_metadata or {}
    remote_task_id = metadata.get("remote_task_id")
    next_status = "running" if not remote_task_id else "queued"
    if scan.tool in {"zap", "web"}:
        message = None if remote_task_id else "Web engine resumed. Assessment running in background."
    elif scan.tool in {"mobsf", "mobile"}:
        message = None if remote_task_id else "Mobile engine resumed. Analysis running in background."
    else:
        message = None if remote_task_id else "Network engine resumed. Dual-engine scan running in background."
    engine = _engine_control(scan, "resume")
    scan.attempts = 0
    scan.engine_metadata = {**(scan.engine_metadata or {}), "resumed_at": datetime.now(timezone.utc).isoformat()}
    _set_scan_state(db, scan, status=next_status, error_message=message)
    _append_audit_log(db, scan, "scan.resume", {"tool": scan.tool, "target": scan.target, "engine": engine}, actor=actor)

    # A worker that is still alive (sleeping while paused) picks the scan up again. Otherwise the scan
    # queue hands it to a scanner node (the enqueue calls only wake the local node).
    if scan.tool in {"openvas", "nmap"}:
        enqueue_openvas_scan(str(scan.id))
    elif scan.tool == "zap":
        enqueue_zap_scan(str(scan.id))
    elif scan.tool == "mobsf":
        enqueue_mobsf_scan(str(scan.id))
    return scan


def cancel_scan(db: Session, scan: Scan, actor: str | None = None) -> Scan:
    if scan.status in {"completed", "failed", "cancelled"}:
        return scan

    metadata = scan.engine_metadata or {}
    remote_task_id = metadata.get("remote_task_id")
    engine: list[str] = []
    try:
        if scan.tool == "openvas" and remote_task_id:
            OpenVASClient().stop_task(str(remote_task_id))
            engine.append("openvas task stopped")
        elif scan.tool == "zap":
            client = ZAPClient()
            if metadata.get("active_scan_id") not in (None, ""):
                client.stop_active_scan(str(metadata["active_scan_id"]))
                engine.append("zap active scan stopped")
            if metadata.get("spider_scan_id") not in (None, ""):
                client.stop_spider(str(metadata["spider_scan_id"]))
                engine.append("zap spider stopped")
            from app.services import web_pipeline as wp

            wp.resume_background_checks(str(scan.id))  # a stopped process must be resumed to die cleanly
            wp.cancel_background_checks(str(scan.id))
            engine.append("web checks cancelled")
            _cleanup_web_auth(str(scan.id), force=True)
    except Exception as exc:
        engine.append(f"engine stop failed: {exc}")

    _set_scan_state(
        db,
        scan,
        status="cancelled",
        error_message="Assessment cancelled by operator.",
    )
    scan.finished_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan)
    _append_audit_log(db, scan, "scan.cancel", {"tool": scan.tool, "target": scan.target, "engine": engine}, actor=actor)
    return scan


def enqueue_zap_scan(scan_id: str) -> None:
    """The scan is already stored as queued/waiting: wake this process's scanner node so it claims
    it now. Dedicated scanner nodes find it at their next poll (services/scan_queue.py)."""
    from app.services import scan_queue

    scan_queue.nudge()


_WORKERS = {"openvas": "_background_openvas_worker", "zap": "_background_zap_worker",
            "mobsf": "_background_mobsf_worker"}


def _run_claimed(worker, scan_id: str) -> None:
    try:
        worker(scan_id)
    finally:
        from app.services import scan_queue

        scan_queue.release(scan_id)


def start_worker(tool: str, scan_id: str) -> bool:
    """Run a claimed scan in a background thread of this process. False if one already runs it."""
    worker = globals()[_WORKERS[tool]]
    with _worker_lock:
        if scan_id in _active_workers:
            return False
        _active_workers.add(scan_id)
    threading.Thread(target=_run_claimed, args=(worker, scan_id), daemon=True, name=f"{tool}-scan-{scan_id}").start()
    return True
