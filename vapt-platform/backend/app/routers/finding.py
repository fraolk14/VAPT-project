import logging
import re
import uuid
from datetime import datetime, timezone
from itertools import chain

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.alert import AlertRule
from app.models.asset import Asset
from app.database import get_db
from app.models.finding import AuditLog, FalsePositiveRule, Finding, FindingComment
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import (
    BatchDeleteRequest,
    FalsePositiveRuleOut,
    FindingCommentIn,
    FindingCommentOut,
    FindingOut,
    FindingUpdate,
)
from app.schemas.scan import ScanResponse
from app.services.alerts import queue_alert_events
from app.services.finding_workflow import accept_risk, clear_risk
from app.services.mail import send_finding_assignment_email
from app.services.orchestrator import create_scan, enqueue_mobsf_scan, enqueue_openvas_scan, enqueue_zap_scan
from app.services.security import effective_role, enforce_roles, get_current_user

router = APIRouter(prefix="/findings", tags=["Findings"])
logger = logging.getLogger(__name__)

SEVERITY_SORT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _get_finding(db: Session, finding_id: str) -> Finding:
    try:
        finding = db.get(Finding, uuid.UUID(str(finding_id)))
    except ValueError:
        finding = None
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


def _comment_counts(db: Session, finding_ids=None) -> dict:
    query = db.query(FindingComment.finding_id, func.count(FindingComment.id)).group_by(FindingComment.finding_id)
    if finding_ids is not None:
        query = query.filter(FindingComment.finding_id.in_(list(finding_ids)))
    return {str(fid): count for fid, count in query.all()}


def _finding_target(finding: Finding, asset: Asset | None = None) -> str:
    metadata = finding.finding_metadata or {}
    if asset:
        if asset.hostname and asset.hostname != "unresolved-host":
            return asset.hostname
        if asset.asset_name and asset.asset_name != "unresolved-host":
            return asset.asset_name
        if asset.url:
            return asset.url
        if asset.ip_address:
            return asset.ip_address

    if finding.source in {"mobsf", "mobile"} or finding.category == "mobile":
        return metadata.get("file") or metadata.get("package_name") or metadata.get("stored_file_name") or "n/a"

    return (
        metadata.get("host")
        or metadata.get("url")
        or metadata.get("ip_address")
        or metadata.get("hostname")
        or (finding.target if hasattr(finding, "target") and finding.target else None)
        or "n/a"
    )





def _display_identifier(payload: dict) -> str | None:
    cve_id = payload.get("cve_id")
    if cve_id:
        return cve_id

    metadata = payload.get("finding_metadata") or {}
    cve_refs = metadata.get("cve_refs") or []
    if cve_refs:
        return ", ".join(cve_refs)

    cwe_id = metadata.get("cwe_id")
    if cwe_id not in {None, "", "0"}:
        return f"CWE-{cwe_id}"

    plugin_id = metadata.get("plugin_id")
    if plugin_id:
        return f"Plugin {plugin_id}"
    return None


def _finding_details_text(finding: Finding) -> str:
    correlation = (finding.finding_metadata or {}).get("correlation", {})
    return correlation.get("correlation_summary") or finding.evidence or finding.remediation or "Finding requires review."


def _target_details(finding: Finding, asset: Asset | None = None) -> dict:
    metadata = finding.finding_metadata or {}
    return {
        "asset_name": asset.asset_name if asset else None,
        "asset_type": asset.asset_type if asset else None,
        "asset_os": asset.os if asset else None,
        "hostname": (asset.hostname if asset and asset.hostname != "unresolved-host" else None) or metadata.get("hostname"),
        "host": (asset.ip_address if asset else None) or metadata.get("host") or metadata.get("ip_address"),
        "url": (asset.url if asset else None) or metadata.get("url") or metadata.get("affected_url"),
        "service": finding.service,
        "port": finding.port,
        "protocol": finding.protocol,
        "state": finding.state,
        "banner": metadata.get("banner"),
        "server": metadata.get("server"),
        "technology": metadata.get("technology"),
        "generator": metadata.get("generator"),
        "os_family": metadata.get("os_family"),
        "cis_benchmark": metadata.get("cis_benchmark"),
    }


def _serialize_finding(finding: Finding, scan_finished_at, asset: Asset | None = None, comment_count: int = 0) -> dict:
    triage = (finding.finding_metadata or {}).get("triage", {})
    normalized_status = finding.status or "open"
    if finding.verification_state == "verified":
        normalized_status = "resolved"
    elif finding.verification_state == "scheduled" and normalized_status == "open":
        normalized_status = "in_progress"

    target_val = _finding_target(finding, asset) or (asset.asset_name if asset else None) or (asset.hostname if asset else None)

    payload = {
        **finding.__dict__,
        "target": target_val or "n/a",
        "status": normalized_status,
        "scan_finished_at": scan_finished_at,
        "duplicate_count": 1,
        "group_key": str(finding.id),
        "asset_name": asset.asset_name if asset else (asset.hostname if asset else None),
        "resolved_by": triage.get("resolved_by") or finding.assigned_to,
        "target_details": _target_details(finding, asset),
        "comment_count": comment_count,
    }
    payload["display_id"] = _display_identifier(payload)
    return payload


@router.get("/", response_model=list[FindingOut])
def list_findings(
    response: Response,
    db: Session = Depends(get_db),
    status: list[str] | None = Query(default=None, description="Only these statuses (repeatable)"),
    severity: list[str] | None = Query(default=None, description="Only these severities (repeatable)"),
    scan_id: uuid.UUID | None = Query(default=None, description="Only findings of this scan"),
    limit: int | None = Query(default=None, ge=1, le=5000, description="Page size; omit for every finding"),
    offset: int = Query(default=0, ge=0),
):
    """Findings grouped by target and issue, most severe first. Filters run in the database; with
    `limit`, the grouped list is paged and the X-Total-Count header carries the total."""
    query = (
        db.query(Finding, Scan.finished_at, Asset)
        .outerjoin(Scan, Scan.id == Finding.scan_id)
        .outerjoin(Asset, Asset.id == Finding.asset_id)
    )
    if status:
        query = query.filter(Finding.status.in_([s.strip().lower() for s in status]))
    if severity:
        query = query.filter(func.lower(Finding.severity).in_([s.strip().lower() for s in severity]))
    if scan_id:
        query = query.filter(Finding.scan_id == scan_id)
    rows = query.all()
    grouped_findings: dict[tuple, dict] = {}
    comment_counts = _comment_counts(db)
    for finding, finished_at, asset in rows:
        payload = _serialize_finding(finding, finished_at, asset, comment_counts.get(str(finding.id), 0))

        host_target = (
            (asset.asset_name if asset else None)
            or (asset.hostname if asset else None)
            or (payload.get("target_details", {}).get("hostname"))
            or _finding_target(finding, asset)
        ).strip().lower()

        clean_target = host_target
        if "://" in clean_target:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(clean_target)
                clean_target = parsed.netloc or parsed.path
            except Exception:
                pass
        clean_target = clean_target.rstrip("/")

        # Group by target, title, port, protocol, and status so same findings on the same target use the Count column!
        group_key = (
            clean_target,
            finding.title.strip().lower(),
            finding.port or 0,
            (finding.protocol or "").lower(),
            (finding.status or "open").lower(),
        )

        existing = grouped_findings.get(group_key)
        if existing is None:
            payload["group_key"] = "|".join(str(part) for part in group_key if part not in {None, ""})
            grouped_findings[group_key] = payload
            continue

        existing["duplicate_count"] += 1
        existing["comment_count"] = existing.get("comment_count", 0) + payload.get("comment_count", 0)

        # Track distinct subdirectories & endpoints
        first_url = (existing.get("finding_metadata") or {}).get("url") or (existing.get("target_details") or {}).get("url")
        new_url = (payload.get("finding_metadata") or {}).get("url") or (payload.get("target_details") or {}).get("url")
        existing.setdefault("finding_metadata", {})
        affected = existing["finding_metadata"].setdefault("affected_urls", [])
        if first_url and first_url not in affected:
            affected.append(first_url)
        if new_url and new_url not in affected:
            affected.append(new_url)

        existing["compliance_map"] = sorted(
            dict.fromkeys(chain(existing.get("compliance_map", []), payload.get("compliance_map", [])))
        )
        merged_refs = sorted(
            dict.fromkeys(
                chain(
                    (existing.get("finding_metadata") or {}).get("cve_refs", []),
                    (payload.get("finding_metadata") or {}).get("cve_refs", []),
                )
            )
        )
        existing["finding_metadata"]["cve_refs"] = merged_refs

        if not existing.get("display_id") and payload.get("display_id"):
            existing["display_id"] = payload["display_id"]
        if payload.get("evidence"):
            if not existing.get("evidence") or len(str(payload.get("evidence"))) > len(str(existing.get("evidence") or "")):
                existing["evidence"] = payload["evidence"]
        if payload.get("remediation"):
            if not existing.get("remediation") or len(str(payload.get("remediation"))) > len(str(existing.get("remediation") or "")):
                existing["remediation"] = payload["remediation"]
        if "nmap+socket" in (payload.get("source") or ""):
            existing["source"] = "nmap+socket"
        if (payload.get("cvss_score") or 0) > (existing.get("cvss_score") or 0):
            for key in [
                "severity",
                "cvss_score",
                "service",
                "state",
                "finding_metadata",
                "display_id",
                "cve_id",
            ]:
                existing[key] = payload.get(key)

        if payload["detected_at"] > existing["detected_at"]:
            existing["detected_at"] = payload["detected_at"]
        if payload.get("scan_finished_at") and (
            not existing.get("scan_finished_at") or payload["scan_finished_at"] > existing["scan_finished_at"]
        ):
            existing["scan_finished_at"] = payload["scan_finished_at"]

    findings = [FindingOut.model_validate(item) for item in grouped_findings.values()]
    findings.sort(
        key=lambda item: (
            SEVERITY_SORT.get((item.severity or "info").lower(), 0),
            item.duplicate_count,
            item.cvss_score or 0,
            item.detected_at,
        ),
        reverse=True,
    )
    response.headers["X-Total-Count"] = str(len(findings))
    if limit is not None or offset:
        findings = findings[offset:offset + limit] if limit is not None else findings[offset:]
    return findings


# Must be declared before /{finding_id}, otherwise FastAPI treats the path as a finding id.
@router.get("/assignees")
def list_assignees(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """People and teams a finding can be assigned to. Analysts need this; /iam/users is admin-only."""
    from app.models.iam import Group

    enforce_roles(current_user, "admin", "analyst")
    users = db.query(User).filter(User.is_active.is_(True)).order_by(User.username).all()
    return {
        "users": [{"username": u.username, "full_name": u.full_name or u.username} for u in users],
        "groups": [g.name for g in db.query(Group).order_by(Group.name).all()],
    }


@router.get("/false-positive-rules", response_model=list[FalsePositiveRuleOut])
def list_false_positive_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin")
    return db.query(FalsePositiveRule).order_by(FalsePositiveRule.created_at.desc()).all()


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding_detail(finding_id: str, db: Session = Depends(get_db)):
    finding = _get_finding(db, finding_id)
    scan_finished_at = db.query(Scan.finished_at).filter(Scan.id == finding.scan_id).scalar()
    asset = db.get(Asset, finding.asset_id) if finding.asset_id else None
    count = _comment_counts(db, [finding.id]).get(str(finding.id), 0)
    return FindingOut.model_validate(_serialize_finding(finding, scan_finished_at, asset, count))


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    finding = _get_finding(db, finding_id)
    before = {
        "status": finding.status,
        "severity": finding.severity,
        "assigned_to": finding.assigned_to,
        "team_name": finding.team_name,
        "verification_state": finding.verification_state,
        "risk_expires_at": finding.risk_expires_at.isoformat() if finding.risk_expires_at else None,
    }

    if payload.status == "risk_accepted":
        if effective_role(current_user) != "admin":
            raise HTTPException(status_code=403, detail="Only an administrator can accept a risk. Add a comment "
                                                        "with the business reason and ask an administrator to approve it.")
        clear_risk(finding, ended_by=current_user.username, why="renewed")
        accept_risk(finding, actor=current_user.username, reason=payload.risk_reason, expires_at=payload.risk_expires_at)
    elif (payload.mark_false_positive or payload.status) and finding.status == "risk_accepted":
        clear_risk(finding, ended_by=current_user.username, why=f"status changed to {payload.status or 'false_positive'}")

    if payload.status == "risk_accepted":
        pass
    elif payload.mark_false_positive:
        finding.status = "false_positive"
        finding.finding_metadata = {
            **(finding.finding_metadata or {}),
            "triage": {**((finding.finding_metadata or {}).get("triage", {})), "mark_false_positive": True,
                       "marked_by": current_user.username},
        }
    elif payload.status:
        finding.status = payload.status
        if payload.status in {"open", "in_progress"}:
            # Reopened: it is no longer fixed, and no longer a false positive.
            finding.resolved_at = None
            triage = {**((finding.finding_metadata or {}).get("triage", {}))}
            had_flags = "mark_false_positive" in triage or "resolved_by" in triage
            triage.pop("mark_false_positive", None)
            triage.pop("resolved_by", None)
            if had_flags:
                finding.finding_metadata = {**(finding.finding_metadata or {}), "triage": triage}
        if payload.status == "resolved":
            finding.resolved_at = datetime.now(timezone.utc)
            finding.finding_metadata = {
                **(finding.finding_metadata or {}),
                "triage": {
                    **((finding.finding_metadata or {}).get("triage", {})),
                    "resolved_by": finding.assigned_to or current_user.username,
                },
            }

    if payload.severity:
        finding.severity = payload.severity
        finding.finding_metadata = {
            **(finding.finding_metadata or {}),
            "triage": {
                **((finding.finding_metadata or {}).get("triage", {})),
                "manual_severity": payload.severity,
            },
        }

    assignment_email: dict | None = None
    if payload.assigned_to is not None:
        previous_assignee = finding.assigned_to
        finding.assigned_to = payload.assigned_to
        if payload.assigned_to and payload.assigned_to != previous_assignee:
            try:
                from app.services.notifications import notify_finding_assigned

                notify_finding_assigned(finding, payload.assigned_to, current_user.username, target=_finding_target(finding))
            except Exception:
                pass  # a notification problem must never block the assignment itself
            assigned_user = db.query(User).filter(User.username == payload.assigned_to).first()
            # No e-mail for assigning yourself: you already know (matches the in-app notification).
            if (
                assigned_user
                and assigned_user.email
                and assigned_user.is_active
                and assigned_user.username != current_user.username
            ):
                assignment_email = {"email": assigned_user.email, "username": assigned_user.username}
    if payload.team_name is not None:
        finding.team_name = payload.team_name
    if payload.sla_due_at is not None:
        finding.sla_due_at = payload.sla_due_at
    if payload.verification_state is not None:
        finding.verification_state = payload.verification_state
        triage = {**((finding.finding_metadata or {}).get("triage", {}))}
        if payload.verification_state == "scheduled":
            finding.status = "in_progress"
        elif payload.verification_state == "verified":
            finding.status = "resolved"
            finding.resolved_at = datetime.now(timezone.utc)
            triage["resolved_by"] = finding.assigned_to or current_user.username
        finding.finding_metadata = {
            **(finding.finding_metadata or {}),
            "triage": triage,
        }

    after = {
        "status": finding.status,
        "severity": finding.severity,
        "assigned_to": finding.assigned_to,
        "team_name": finding.team_name,
        "verification_state": finding.verification_state,
        "risk_expires_at": finding.risk_expires_at.isoformat() if finding.risk_expires_at else None,
    }
    if finding.status == "risk_accepted" and payload.status == "risk_accepted":
        after["risk_reason"] = finding.risk_reason
    db.add(
        AuditLog(
            actor=current_user.username,
            action="finding.risk_accept" if payload.status == "risk_accepted" else "finding.update",
            resource_type="finding",
            resource_id=str(finding.id),
            details={"title": finding.title, "before": before, "after": after},
        )
    )
    db.commit()
    db.refresh(finding)
    rules = db.query(AlertRule).filter(AlertRule.enabled.is_(True)).all()
    queue_alert_events(db, finding, rules)
    scan_finished_at = db.query(Scan.finished_at).filter(Scan.id == finding.scan_id).scalar()
    asset = db.get(Asset, finding.asset_id) if finding.asset_id else None
    if assignment_email:
        # Sent only after the assignment is saved, and in the background so a slow or
        # unreachable mail server never delays or fails the assignment itself.
        background_tasks.add_task(
            _send_assignment_email_safe,
            **assignment_email,
            finding_id=str(finding.id),
            finding_title=finding.title,
            severity=finding.severity or "info",
            target=_finding_target(finding, asset),
            details=_finding_details_text(finding),
            assigned_by=current_user.username,
            team_name=finding.team_name,
            service=finding.service,
            port=finding.port,
            protocol=finding.protocol,
            cve_id=finding.cve_id,
            cvss_score=finding.cvss_score,
            remediation=finding.remediation,
            description=(finding.finding_metadata or {}).get("description"),
            affected_urls=(finding.finding_metadata or {}).get("affected_urls")
            or (finding.finding_metadata or {}).get("url"),
            references=(finding.finding_metadata or {}).get("reference"),
            sla_due_at=finding.sla_due_at,
            detected_at=finding.detected_at,
        )
    count = _comment_counts(db, [finding.id]).get(str(finding.id), 0)
    return FindingOut.model_validate(_serialize_finding(finding, scan_finished_at, asset, count))


def _send_assignment_email_safe(**fields) -> None:
    try:
        send_finding_assignment_email(**fields)
    except Exception as exc:  # never let a mail problem surface as a request error
        logger.warning("Finding assignment e-mail to %s failed: %s", fields.get("username"), exc)


def _same_issue(db: Session, finding: Finding) -> list[Finding]:
    """The rows the findings list shows as one line: same issue, same asset (or scan), same port."""
    query = db.query(Finding).filter(func.lower(Finding.title) == (finding.title or "").strip().lower(),
                                     Finding.port == finding.port, Finding.protocol == finding.protocol)
    if finding.asset_id:
        query = query.filter(Finding.asset_id == finding.asset_id)
    else:
        query = query.filter(Finding.scan_id == finding.scan_id)
    return query.all() or [finding]


def _delete_rows(db: Session, rows: list[Finding]) -> int:
    """Delete findings. Re-processing the same scan will not bring them back; a NEW scan that finds
    the issue again reports it again (the vulnerability is still there). To hide an issue for good,
    mark it a false positive or accept the risk instead: both carry forward to later scans."""
    from app.services.finding_workflow import deletion_key

    scans: dict = {}
    for row in rows:
        scans.setdefault(row.scan_id, set()).add(deletion_key(row.title, row.port, row.protocol, row.finding_metadata))
    for scan_id, keys in scans.items():
        scan = db.get(Scan, scan_id) if scan_id else None
        if scan is not None:
            meta = dict(scan.engine_metadata or {})
            meta["deleted_finding_keys"] = sorted(set(meta.get("deleted_finding_keys", [])) | keys)[-5000:]
            scan.engine_metadata = meta
    for row in rows:
        db.delete(row)
    return len(rows)


@router.delete("/{finding_id}", status_code=200)
def delete_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    try:
        finding = db.get(Finding, uuid.UUID(str(finding_id)))
    except ValueError:
        finding = None
    if not finding:
        return {"message": "Finding already deleted", "id": finding_id}

    title = finding.title
    deleted_count = _delete_rows(db, _same_issue(db, finding))
    db.add(
        AuditLog(
            actor=current_user.username,
            action="finding.delete",
            resource_type="finding",
            resource_id=finding_id,
            details={"title": title, "deleted_count": deleted_count, "asset_id": str(finding.asset_id or "")},
        )
    )
    db.commit()
    return {"message": f"Deleted {deleted_count} finding record(s).", "id": finding_id}


@router.post("/batch-delete", status_code=200)
def batch_delete_findings(
    payload: BatchDeleteRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    ids = []
    for raw in payload.finding_ids or []:
        try:
            ids.append(uuid.UUID(str(raw)))
        except ValueError:
            continue
    if not ids:
        return {"deleted_count": 0}

    rows: dict = {}
    for finding in db.query(Finding).filter(Finding.id.in_(ids)).all():
        for row in _same_issue(db, finding):
            rows[row.id] = row
    total_deleted = _delete_rows(db, list(rows.values()))
    db.add(
        AuditLog(
            actor=current_user.username,
            action="finding.batch_delete",
            resource_type="finding",
            resource_id="batch",
            details={"deleted_count": total_deleted, "ids": [str(i) for i in ids[:50]]},
        )
    )
    db.commit()
    return {"deleted_count": total_deleted, "message": f"Deleted {total_deleted} finding record(s)."}


@router.post("/{finding_id}/suppress-global", response_model=FalsePositiveRuleOut)
def suppress_globally(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin")
    finding = _get_finding(db, finding_id)

    rule = FalsePositiveRule(
        title_pattern=finding.title,
        cve_id=finding.cve_id,
        source=finding.source,
        reason="Promoted to global false-positive from developer console.",
        enabled=True,
    )
    db.add(rule)
    similar_findings = (
        db.query(Finding)
        .filter(Finding.title == finding.title, Finding.source == finding.source)
        .all()
    )
    for item in similar_findings:
        item.status = "false_positive"
        item.finding_metadata = {
            **(item.finding_metadata or {}),
            "triage": {
                **((item.finding_metadata or {}).get("triage", {})),
                "suppressed_globally": True,
            },
        }
    db.add(
        AuditLog(
            actor=current_user.username,
            action="finding.suppress_global",
            resource_type="finding",
            resource_id=str(finding.id),
            details={"title": finding.title, "source": finding.source, "affected_findings": len(similar_findings)},
        )
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.post("/{finding_id}/validate-fix", response_model=ScanResponse)
def validate_fix(
    finding_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    finding = _get_finding(db, finding_id)
    source_scan = db.get(Scan, finding.scan_id)
    if not source_scan:
        raise HTTPException(status_code=404, detail="Source scan not found")

    validation_scan = Scan(
        scan_name=f"Validation {source_scan.target}",
        scan_type=source_scan.scan_type,
        tool=source_scan.tool,
        target=source_scan.target,
        profile="validation",
        schedule=None,
        engine_metadata={
            "validation_for_finding_id": str(finding.id),
            "validation_for_scan_id": str(source_scan.id),
        },
        status="waiting",
        progress="0",
        error_message="Validation scan queued. A follow-up assessment will verify remediation in the background.",
        triggered_by=current_user.id,
        tenant_id=source_scan.tenant_id or "default",
    )
    validation_scan = create_scan(db, validation_scan)
    finding.verification_state = "scheduled"
    db.add(
        AuditLog(
            actor=current_user.username,
            action="finding.validate_fix",
            resource_type="finding",
            resource_id=str(finding.id),
            details={"validation_scan_id": str(validation_scan.id), "source_scan_id": str(source_scan.id)},
            tenant_id=finding.tenant_id or "default",
        )
    )
    db.commit()
    db.refresh(finding)

    if validation_scan.tool == "openvas":
        background_tasks.add_task(enqueue_openvas_scan, str(validation_scan.id))
    elif validation_scan.tool == "zap":
        background_tasks.add_task(enqueue_zap_scan, str(validation_scan.id))
    elif validation_scan.tool == "mobsf":
        background_tasks.add_task(enqueue_mobsf_scan, str(validation_scan.id))
    else:
        validation_scan.status = "completed"
        validation_scan.progress = "100"
        validation_scan.finished_at = datetime.now(timezone.utc)
        validation_scan.error_message = "Validation recorded. Re-run the external pipeline hook to confirm remediation from upstream tooling."
        db.commit()
        db.refresh(validation_scan)
    return validation_scan


# ---------------------------------------------------------------------------------------------
# Comments
# ---------------------------------------------------------------------------------------------
_MENTION = re.compile(r"(?<![\w@])@([A-Za-z0-9_.\-]{2,64})")


@router.get("/{finding_id}/comments", response_model=list[FindingCommentOut])
def list_comments(finding_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    finding = _get_finding(db, finding_id)
    return (db.query(FindingComment).filter(FindingComment.finding_id == finding.id)
            .order_by(FindingComment.created_at.asc()).all())


@router.post("/{finding_id}/comments", response_model=FindingCommentOut)
def add_comment(finding_id: str, payload: FindingCommentIn, db: Session = Depends(get_db),
                current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    finding = _get_finding(db, finding_id)
    body = payload.body.strip()
    if not body:
        raise HTTPException(status_code=400, detail="The comment is empty.")
    comment = FindingComment(finding_id=finding.id, author=current_user.username, body=body)
    db.add(comment)
    db.flush()
    db.add(AuditLog(actor=current_user.username, action="finding.comment", resource_type="finding",
                    resource_id=str(finding.id), details={"title": finding.title, "comment_id": str(comment.id)}))
    db.commit()
    db.refresh(comment)

    recipients = {m for m in _MENTION.findall(body)}
    if finding.assigned_to:
        recipients.add(finding.assigned_to)
    recipients.discard(current_user.username)
    if recipients:
        try:
            from app.services.notifications import notify

            active = [u.username for u in db.query(User).filter(User.username.in_(recipients), User.is_active.is_(True))]
            notify(db, sorted(active), kind="finding_comment", ref=str(comment.id),
                   title=f"{current_user.username} commented on: {finding.title}", body=body[:500],
                   severity=finding.severity, link=f"/findings?id={finding.id}")
        except Exception as exc:
            logger.warning("Comment notification failed: %s", exc)
    return comment


@router.delete("/{finding_id}/comments/{comment_id}")
def delete_comment(finding_id: str, comment_id: str, db: Session = Depends(get_db),
                   current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    finding = _get_finding(db, finding_id)
    try:
        comment = db.get(FindingComment, uuid.UUID(comment_id))
    except ValueError:
        comment = None
    if not comment or comment.finding_id != finding.id:
        raise HTTPException(status_code=404, detail="Comment not found")
    if comment.author != current_user.username and effective_role(current_user) != "admin":
        raise HTTPException(status_code=403, detail="You can only delete your own comments.")
    db.add(AuditLog(actor=current_user.username, action="finding.comment_delete", resource_type="finding",
                    resource_id=str(finding.id), details={"comment_id": comment_id, "author": comment.author,
                                                         "body": comment.body[:2000]}))
    db.delete(comment)
    db.commit()
    return {"message": "Comment deleted."}
