"""Finding workflow rules shared by the API, the ingestion pipeline and the background loop.

- Risk acceptance is an administrator's decision with a reason and an end date; it expires on its
  own and the finding is reopened (and the assignee / approver notified).
- Triage carries forward: when a later scan finds the same issue on the same asset and endpoint,
  an unexpired risk acceptance or a per-finding false-positive mark applies to the new finding too,
  so analysts do not re-triage the same thing after every scan.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.finding import AuditLog, Finding
from app.schemas.finding import MAX_RISK_ACCEPTANCE_DAYS

logger = logging.getLogger(__name__)
SYSTEM_ACTOR = "system"


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def accept_risk(finding: Finding, *, actor: str, reason: str | None, expires_at: datetime | None) -> None:
    reason = (reason or "").strip()
    if len(reason) < 10:
        raise HTTPException(status_code=400, detail="Explain why the risk is accepted (at least 10 characters), "
                                                    "e.g. the compensating control or business reason.")
    now = datetime.now(timezone.utc)
    expires_at = _aware(expires_at)
    if expires_at is None:
        raise HTTPException(status_code=400, detail="A risk acceptance needs an end date (risk_expires_at).")
    if expires_at <= now:
        raise HTTPException(status_code=400, detail="The end date of a risk acceptance must be in the future.")
    if expires_at > now + timedelta(days=MAX_RISK_ACCEPTANCE_DAYS + 1):
        raise HTTPException(status_code=400, detail=f"A risk can be accepted for at most {MAX_RISK_ACCEPTANCE_DAYS} days; "
                                                    "review and renew it after that.")
    finding.status = "risk_accepted"
    finding.risk_reason = reason
    finding.risk_accepted_by = actor
    finding.risk_accepted_at = now
    finding.risk_expires_at = expires_at
    finding.resolved_at = None


def clear_risk(finding: Finding, *, ended_by: str, why: str) -> None:
    """Move the current acceptance into the finding's history and clear it."""
    if not finding.risk_accepted_by and not finding.risk_reason:
        return
    history = list((finding.finding_metadata or {}).get("risk_history", []))
    history.append({
        "reason": finding.risk_reason, "accepted_by": finding.risk_accepted_by,
        "accepted_at": finding.risk_accepted_at.isoformat() if finding.risk_accepted_at else None,
        "expires_at": finding.risk_expires_at.isoformat() if finding.risk_expires_at else None,
        "ended_by": ended_by, "ended_at": datetime.now(timezone.utc).isoformat(), "ended_because": why,
    })
    finding.finding_metadata = {**(finding.finding_metadata or {}), "risk_history": history[-20:]}
    finding.risk_reason = None
    finding.risk_accepted_by = None
    finding.risk_accepted_at = None
    finding.risk_expires_at = None


def reopen_expired_risk_acceptances(db: Session, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    rows = (db.query(Finding)
            .filter(Finding.status == "risk_accepted", Finding.risk_expires_at.isnot(None))
            .all())
    reopened = []
    for finding in rows:
        if _aware(finding.risk_expires_at) > now:
            continue
        approver = finding.risk_accepted_by
        clear_risk(finding, ended_by=SYSTEM_ACTOR, why="expired")
        finding.status = "open"
        db.add(AuditLog(actor=SYSTEM_ACTOR, action="finding.risk_expired", resource_type="finding",
                        resource_id=str(finding.id), details={"title": finding.title, "approved_by": approver}))
        reopened.append((finding, approver))
    if not reopened:
        return 0
    db.commit()
    try:
        from app.services.notifications import notify

        for finding, approver in reopened:
            notify(db, [u for u in (finding.assigned_to, approver) if u], kind="risk_expired",
                   ref=f"{finding.id}:{finding.risk_accepted_at or ''}",
                   title=f"Risk acceptance expired: {finding.title}",
                   body="The accepted-risk period ended and the finding is open again. Fix it or renew the acceptance.",
                   severity=finding.severity, link=f"/findings?id={finding.id}")
    except Exception as exc:  # notifications are best effort
        logger.warning("Could not notify about expired risk acceptances: %s", exc)
    return len(reopened)


def _endpoint(metadata: dict[str, Any] | None) -> str:
    metadata = metadata or {}
    return str(metadata.get("url") or metadata.get("path") or "").strip().lower()


def deletion_key(title: str | None, port, protocol: str | None, metadata: dict[str, Any] | None) -> str:
    return f"{(title or '').strip().lower()}|{port or 0}|{(protocol or '').lower()}|{_endpoint(metadata)}"


def inherited_triage(db: Session, *, asset_id, title: str, port: int, protocol: str,
                     metadata: dict[str, Any]) -> dict[str, Any] | None:
    """The triage decision an earlier finding of the same issue still carries, if any."""
    if asset_id is None:
        return None
    now = datetime.now(timezone.utc)
    endpoint = _endpoint(metadata)
    previous = (db.query(Finding)
                .filter(Finding.asset_id == asset_id, Finding.title == title, Finding.port == port,
                        Finding.protocol == protocol, Finding.status.in_(["risk_accepted", "false_positive"]))
                .order_by(Finding.detected_at.desc())
                .limit(20).all())
    for prior in previous:
        if _endpoint(prior.finding_metadata) != endpoint:
            continue
        if prior.status == "risk_accepted":
            if prior.risk_expires_at is None or _aware(prior.risk_expires_at) <= now:
                continue
            return {"status": "risk_accepted", "risk_reason": prior.risk_reason, "risk_accepted_by": prior.risk_accepted_by,
                    "risk_accepted_at": prior.risk_accepted_at, "risk_expires_at": prior.risk_expires_at,
                    "from_finding": str(prior.id)}
        triage = (prior.finding_metadata or {}).get("triage", {})
        if triage.get("mark_false_positive"):
            return {"status": "false_positive", "from_finding": str(prior.id)}
    return None
