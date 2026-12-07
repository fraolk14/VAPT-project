import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.services.tenancy import effective_tenant
from app.database import get_db
from app.models.finding import AuditLog
from app.models.schedule import ScheduledScan
from app.models.user import User
from app.schemas.schedule import SCHEDULABLE_TOOLS, ScheduledScanCreate, ScheduledScanResponse
from app.routers.scan import _check_scan_secrets
from app.services.integrations import ZAPClient
from app.services.scheduler import launch_scheduled_scan, schedule_job
from app.services.scope import assert_scan_allowed
from app.services.security import enforce_roles, get_current_user

router = APIRouter(prefix="/schedules", tags=["Schedules"])


def _get(db: Session, schedule_id: str) -> ScheduledScan:
    try:
        job = db.get(ScheduledScan, uuid.UUID(str(schedule_id)))
    except ValueError:
        job = None
    if not job:
        raise HTTPException(status_code=404, detail="Scheduled scan not found")
    return job


def _normalized_target(payload: ScheduledScanCreate) -> str:
    if payload.tool != "zap":
        return payload.target
    try:
        return ZAPClient().normalize_target(payload.target)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _first_run(payload: ScheduledScanCreate) -> datetime:
    now = datetime.now(timezone.utc)
    first = payload.first_run_at
    if first is not None:
        if first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        return max(first, now)
    return now + timedelta(minutes=payload.cadence_minutes)


def _audit(db: Session, user: User, action: str, job: ScheduledScan, details: dict | None = None) -> None:
    db.add(AuditLog(actor=user.username, action=action, resource_type="schedule", resource_id=str(job.id),
                    details={"job_name": job.job_name, "tool": job.tool, "target": job.target, **(details or {})}))


@router.get("/", response_model=list[ScheduledScanResponse])
def list_schedules(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    return db.query(ScheduledScan).order_by(ScheduledScan.created_at.desc()).all()


@router.post("/", response_model=ScheduledScanResponse)
def create_schedule(payload: ScheduledScanCreate, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    target = _normalized_target(payload)
    assert_scan_allowed(db, target, actor=current_user.username, tool=payload.tool)
    _check_scan_secrets(db, credential_ids=payload.options.get("credential_ids"),
                        auth_profile_id=payload.options.get("auth_profile_id"), target=target)
    job = ScheduledScan(
        job_name=payload.job_name.strip(),
        scan_type=SCHEDULABLE_TOOLS[payload.tool],
        tool=payload.tool,
        target=target,
        profile=payload.profile,
        cadence_minutes=str(payload.cadence_minutes),
        options=payload.options,
        enabled=payload.enabled,
        next_run_at=_first_run(payload),
        created_by=current_user.username,
        tenant_id=effective_tenant(db),
    )
    db.add(job)
    db.flush()
    _audit(db, current_user, "schedule.create", job, {"cadence_minutes": payload.cadence_minutes})
    return schedule_job(db, job)


@router.put("/{schedule_id}", response_model=ScheduledScanResponse)
def update_schedule(schedule_id: str, payload: ScheduledScanCreate, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    job = _get(db, schedule_id)
    target = _normalized_target(payload)
    assert_scan_allowed(db, target, actor=current_user.username, tool=payload.tool)
    _check_scan_secrets(db, credential_ids=payload.options.get("credential_ids"),
                        auth_profile_id=payload.options.get("auth_profile_id"), target=target)
    before = {"tool": job.tool, "target": job.target, "cadence_minutes": job.cadence_minutes, "enabled": job.enabled}
    job.job_name = payload.job_name.strip()
    job.tool = payload.tool
    job.scan_type = SCHEDULABLE_TOOLS[payload.tool]
    job.target = target
    job.profile = payload.profile
    job.cadence_minutes = str(payload.cadence_minutes)
    job.options = payload.options
    job.enabled = payload.enabled
    job.next_run_at = _first_run(payload)
    job.created_by = current_user.username  # the editor now owns the authority the schedule runs under
    _audit(db, current_user, "schedule.update", job, {"before": before})
    db.commit()
    db.refresh(job)
    return job


@router.post("/{schedule_id}/toggle", response_model=ScheduledScanResponse)
def toggle_schedule(schedule_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    job = _get(db, schedule_id)
    job.enabled = not job.enabled
    if job.enabled and (not job.next_run_at or job.next_run_at.replace(tzinfo=job.next_run_at.tzinfo or timezone.utc)
                        < datetime.now(timezone.utc)):
        job.next_run_at = datetime.now(timezone.utc) + timedelta(minutes=int(job.cadence_minutes))
    _audit(db, current_user, "schedule.enable" if job.enabled else "schedule.disable", job)
    db.commit()
    db.refresh(job)
    return job


@router.post("/{schedule_id}/run", response_model=ScheduledScanResponse)
def run_schedule_now(schedule_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    job = _get(db, schedule_id)
    assert_scan_allowed(db, job.target, actor=current_user.username, tool=job.tool)
    _audit(db, current_user, "schedule.run_now", job)
    launch_scheduled_scan(db, job, actor=current_user, advance=False)
    db.refresh(job)
    return job


@router.delete("/{schedule_id}")
def delete_schedule(schedule_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    job = _get(db, schedule_id)
    _audit(db, current_user, "schedule.delete", job)
    db.delete(job)
    db.commit()
    return {"message": "Scheduled scan deleted."}
