"""Recurring scans.

Each schedule runs on the authority of the user who created (or last edited) it: when that account
is disabled, deleted or no longer an analyst/admin, the schedule stops launching scans. Every run
re-checks the scan scope, so a target that falls out of scope (or out of its time window) is
skipped and the skip is audited. Due schedules are claimed with SELECT ... FOR UPDATE SKIP LOCKED,
so several API processes never launch the same run twice.
"""
from __future__ import annotations

import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models.finding import AuditLog
from app.models.scan import Scan
from app.models.schedule import ScheduledScan
from app.models.user import User
from app.services.orchestrator import create_scan, enqueue_openvas_scan, enqueue_zap_scan
from app.services.scope import check_target, scope_metadata
from app.services.security import normalize_role

_scheduler_lock = threading.Lock()
_scheduler_started = False
SCHEDULER_ACTOR = "scheduler"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def initialize_next_run(job: ScheduledScan) -> None:
    if not job.next_run_at:
        job.next_run_at = _now() + timedelta(minutes=int(job.cadence_minutes))


def schedule_job(db: Session, job: ScheduledScan) -> ScheduledScan:
    initialize_next_run(job)
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def _schedule_owner(db: Session, job: ScheduledScan) -> User | None:
    if not job.created_by:
        return None
    # The owner may be a platform operator outside the schedule's tenant.
    return (db.query(User).filter(User.username == job.created_by)
            .execution_options(all_tenants=True).first())


def _owner_problem(owner: User | None, job: ScheduledScan) -> str | None:
    if not job.created_by:
        return None  # legacy schedule from before ownership was recorded
    if owner is None:
        return f"The schedule's owner '{job.created_by}' no longer exists. Edit the schedule to take it over."
    if not owner.is_active:
        return f"The schedule's owner '{owner.username}' is disabled. Edit the schedule to take it over."
    if normalize_role(owner.role) not in {"admin", "analyst"}:
        return f"The schedule's owner '{owner.username}' may no longer launch scans."
    return None


def _record(db: Session, job: ScheduledScan, status: str, message: str, scan_id: str | None = None,
            actor: str = SCHEDULER_ACTOR) -> None:
    job.last_status = status
    job.last_message = message
    if scan_id:
        job.last_scan_id = scan_id
    db.add(AuditLog(actor=actor, action=f"schedule.{status}", resource_type="schedule", resource_id=str(job.id),
                    outcome="success" if status == "launched" else "denied",
                    details={"job_name": job.job_name, "tool": job.tool, "target": job.target, "message": message,
                             "scan_id": scan_id, "owner": job.created_by}))


def launch_scheduled_scan(db: Session, job: ScheduledScan, *, actor: User | None = None, advance: bool = True) -> Scan | None:
    """Launch one run of a schedule. Returns the scan, or None when the run was blocked. The run
    belongs to the schedule's tenant: its scope entries authorize it and the scan is stored there."""
    from app.services.tenancy import scoped_to

    with scoped_to(db, job.tenant_id):
        return _launch_scheduled_scan(db, job, actor=actor, advance=advance)


def _launch_scheduled_scan(db: Session, job: ScheduledScan, *, actor: User | None, advance: bool) -> Scan | None:
    now = _now()
    if advance:
        job.last_run_at = now
        job.next_run_at = now + timedelta(minutes=int(job.cadence_minutes))

    owner = actor or _schedule_owner(db, job)
    problem = None if actor else _owner_problem(owner, job)
    if problem:
        _record(db, job, "blocked", problem)
        db.commit()
        return None
    decision = check_target(db, job.target)
    if not decision.allowed:
        _record(db, job, "blocked", decision.reason, actor=actor.username if actor else SCHEDULER_ACTOR)
        db.commit()
        return None

    scan = Scan(
        scan_name=f"{job.job_name} ({now.strftime('%Y-%m-%d %H:%M')} UTC)",
        scan_type=job.scan_type,
        tool=job.tool,
        target=job.target,
        profile="Full and fast" if job.tool == "openvas" else "spider-active",
        schedule=f"every {job.cadence_minutes} minutes",
        engine_metadata={**(job.options or {}), **scope_metadata(decision), "scheduled_job_id": str(job.id)},
        status="waiting",
        progress="0",
        error_message="Scheduled assessment queued automatically.",
        triggered_by=owner.id if owner else None,
        tenant_id=job.tenant_id or "default",
    )
    if not advance:
        job.last_run_at = now
    scan = create_scan(db, scan)
    _record(db, job, "launched", "Scan queued.", scan_id=str(scan.id),
            actor=actor.username if actor else SCHEDULER_ACTOR)
    db.commit()
    if job.tool == "openvas":
        enqueue_openvas_scan(str(scan.id))
    elif job.tool == "zap":
        enqueue_zap_scan(str(scan.id))
    return scan


def run_due_schedules() -> int:
    """Launch every due schedule once. Returns how many runs were attempted."""
    db = SessionLocal()
    attempted = 0
    try:
        now = _now()
        due_ids = [
            row.id for row in db.query(ScheduledScan.id, ScheduledScan.next_run_at)
            .filter(ScheduledScan.enabled.is_(True)).all()
            if row.next_run_at is None or _aware(row.next_run_at) <= now
        ]
        for job_id in due_ids:
            # Claim the row: another API process that got here first holds the lock and we skip it.
            job = (
                db.query(ScheduledScan)
                .filter(ScheduledScan.id == job_id)
                .with_for_update(skip_locked=True)
                .first()
            )
            if job is None or not job.enabled:
                db.rollback()
                continue
            if job.next_run_at is None:
                initialize_next_run(job)
                db.commit()
                continue
            if _aware(job.next_run_at) > now:  # another process already ran it
                db.rollback()
                continue
            attempted += 1
            try:
                launch_scheduled_scan(db, job)
            except Exception as exc:  # keep the other schedules running
                db.rollback()
                job = db.get(ScheduledScan, job_id)
                if job is not None:
                    job.last_run_at = now
                    job.next_run_at = now + timedelta(minutes=int(job.cadence_minutes))
                    _record(db, job, "failed", f"Could not launch: {exc}")
                    db.commit()
    finally:
        db.close()
    return attempted


TICKET_SYNC_SECONDS = int(os.getenv("TICKET_SYNC_SECONDS", "900"))
_last_ticket_sync = 0.0


def attach_compliance_reports(db: Session, now: datetime | None = None) -> int:
    """A scheduled scan with a compliance pack gets the pack's result for its target once it completes."""
    from app.services.compliance_packs import PACK_IDS, evaluate
    from app.services.notifications import notify
    from app.services.tenancy import scoped_to

    now = now or _now()
    recent = (db.query(Scan).filter(Scan.status == "completed", Scan.finished_at >= now - timedelta(days=2))
              .execution_options(all_tenants=True).all())
    done = 0
    for scan in recent:
        meta = scan.engine_metadata or {}
        pack = meta.get("compliance_pack")
        if not pack or pack not in PACK_IDS or meta.get("compliance"):
            continue
        with scoped_to(db, scan.tenant_id):
            report = evaluate(db, pack, targets=[scan.target], now=now)
            summary = {"pack": pack, "pack_name": report["pack"]["name"], "generated_at": report["generated_at"],
                       **report["summary"],
                       "failing_controls": [c["id"] for c in report["controls"] if c["status"] == "fail"][:50]}
            scan.engine_metadata = {**meta, "compliance": summary}
            owner = None
            if meta.get("scheduled_job_id"):
                try:
                    job = db.get(ScheduledScan, uuid.UUID(str(meta["scheduled_job_id"])))
                    owner = job.created_by if job else None
                except ValueError:
                    owner = None
            db.commit()
            if owner:
                score = summary["score"]
                notify(db, [owner], kind="compliance.report", ref=str(scan.id),
                       title=f"{summary['pack_name']}: {summary['fail']} failing control(s) on {scan.target}",
                       body=f"Score {score}%." if score is not None else "No control could be tested by this scan.",
                       severity="high" if summary["fail"] else "info",
                       link=f"/compliance?pack={pack}&targets={scan.target}")
        done += 1
    return done


def run_housekeeping() -> None:
    """Time-based workflow rules: reopen findings whose risk acceptance expired; follow ticket status."""
    global _last_ticket_sync
    from app.services.connectors import sync_open_tickets
    from app.services.finding_workflow import reopen_expired_risk_acceptances

    db = SessionLocal()
    try:
        reopen_expired_risk_acceptances(db)
        try:
            from app.services.easm import run_due_discoveries

            run_due_discoveries()
        except Exception as exc:
            print(f"[scheduler] EASM discovery failed: {exc}")
        try:
            attach_compliance_reports(db)
        except Exception as exc:
            db.rollback()
            print(f"[scheduler] compliance reports failed: {exc}")
        if TICKET_SYNC_SECONDS > 0 and time.monotonic() - _last_ticket_sync > TICKET_SYNC_SECONDS:
            _last_ticket_sync = time.monotonic()
            try:
                sync_open_tickets(db)
            except Exception as exc:
                db.rollback()
                print(f"[scheduler] ticket sync failed: {exc}")
    finally:
        db.close()


def _scheduler_loop() -> None:
    last_housekeeping = 0.0
    while True:
        try:
            run_due_schedules()
        except Exception as exc:
            print(f"[scheduler] run failed: {exc}")
        if time.monotonic() - last_housekeeping > 300:
            last_housekeeping = time.monotonic()
            try:
                run_housekeeping()
            except Exception as exc:
                print(f"[scheduler] housekeeping failed: {exc}")
        time.sleep(30)


def start_scheduler() -> None:
    global _scheduler_started
    with _scheduler_lock:
        if _scheduler_started:
            return
        _scheduler_started = True

    worker = threading.Thread(target=_scheduler_loop, daemon=True, name="scheduled-scan-runner")
    worker.start()
