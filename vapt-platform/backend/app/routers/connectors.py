"""Connectors: Jira / ServiceNow tickets for findings, and SIEM forwarding (Splunk HEC, syslog CEF/JSON).

Administrators manage connectors; analysts can list them and open tickets. Secrets are encrypted at
rest and never returned. Every change, test and ticket is audited.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.connector import Connector, FindingTicket
from app.models.finding import AuditLog
from app.models.user import User
from app.routers.finding import _get_finding
from app.services import connectors as svc
from app.services.crypto import encrypt_secret
from app.services.security import enforce_roles, get_current_user

router = APIRouter(tags=["Connectors"])


def _audit(db: Session, user: User, action: str, resource_id: str, details: dict, outcome: str = "success") -> None:
    db.add(AuditLog(actor=user.username, action=action, resource_type="connector", resource_id=resource_id,
                    outcome=outcome, details=details))


def _get(db: Session, connector_id: str) -> Connector:
    try:
        c = db.get(Connector, uuid.UUID(str(connector_id)))
    except ValueError:
        c = None
    if c is None:
        raise HTTPException(status_code=404, detail="Connector not found")
    return c


class ConnectorIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(min_length=1, max_length=40)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    secret: str | None = Field(default=None, max_length=8000)  # empty on update = keep the stored one


@router.get("/connectors")
def list_connectors(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    rows = db.query(Connector).order_by(Connector.kind, Connector.name).all()
    return [svc.public_view(c) for c in rows]


@router.get("/connectors/forwarder")
def forwarder_status(current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    return svc.forwarder_status()


@router.post("/connectors")
def create_connector(payload: ConnectorIn, db: Session = Depends(get_db),
                     current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    kind = payload.kind.strip().lower()
    try:
        config = svc.validate_config(kind, payload.config, has_secret=bool(payload.secret))
    except svc.ConnectorError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    c = Connector(name=payload.name.strip(), kind=kind, enabled=payload.enabled, config=config,
                  secret=encrypt_secret(payload.secret) if payload.secret else None, created_by=current_user.username)
    db.add(c)
    db.flush()
    _audit(db, current_user, "connector.create", str(c.id), {"name": c.name, "kind": kind})
    db.commit()
    svc.invalidate_cache()
    return svc.public_view(c)


@router.put("/connectors/{connector_id}")
def update_connector(connector_id: str, payload: ConnectorIn, db: Session = Depends(get_db),
                     current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    c = _get(db, connector_id)
    if payload.kind.strip().lower() != c.kind:
        raise HTTPException(status_code=400, detail="A connector's type cannot change; create a new one instead.")
    try:
        config = svc.validate_config(c.kind, payload.config, has_secret=bool(payload.secret or c.secret))
    except svc.ConnectorError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    c.name, c.enabled, c.config = payload.name.strip(), payload.enabled, config
    if payload.secret:
        c.secret = encrypt_secret(payload.secret)
    c.updated_at = datetime.now(timezone.utc)
    _audit(db, current_user, "connector.update", connector_id,
           {"name": c.name, "enabled": c.enabled, "secret_changed": bool(payload.secret)})
    db.commit()
    svc.invalidate_cache()
    return svc.public_view(c)


@router.delete("/connectors/{connector_id}")
def delete_connector(connector_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    c = _get(db, connector_id)
    # Tickets stay on their findings (with a link to the external system) after the connector goes.
    db.query(FindingTicket).filter(FindingTicket.connector_id == c.id).update({FindingTicket.connector_id: None},
                                                                              synchronize_session=False)
    _audit(db, current_user, "connector.delete", connector_id, {"name": c.name, "kind": c.kind})
    db.delete(c)
    db.commit()
    svc.invalidate_cache()
    return {"message": "Connector deleted."}


@router.post("/connectors/{connector_id}/test")
def test_connector(connector_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    c = _get(db, connector_id)
    try:
        message, ok = svc.test_connector(c), True
    except svc.ConnectorError as exc:
        message, ok = str(exc), False
    svc._record(c, ok, message)
    _audit(db, current_user, "connector.test", connector_id, {"name": c.name, "ok": ok},
           outcome="success" if ok else "failure")
    db.commit()
    return {"ok": ok, "message": message}


class BackfillIn(BaseModel):
    since: datetime


@router.post("/connectors/{connector_id}/backfill")
def backfill(connector_id: str, payload: BackfillIn, db: Session = Depends(get_db),
             current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    c = _get(db, connector_id)
    if c.kind not in svc.SIEM:
        raise HTTPException(status_code=400, detail="Only SIEM connectors can be backfilled.")
    if not c.enabled:
        raise HTTPException(status_code=400, detail="Turn the connector on first.")
    since = payload.since if payload.since.tzinfo else payload.since.replace(tzinfo=timezone.utc)
    if since < datetime.now(timezone.utc) - timedelta(days=90):
        raise HTTPException(status_code=400, detail="Backfill goes back at most 90 days.")
    queued = svc.backfill(db, c, since)
    _audit(db, current_user, "connector.backfill", connector_id, {"name": c.name, "since": since.isoformat(),
                                                                   "queued": queued})
    db.commit()
    return {"queued": queued, "message": f"Queued {queued} finding(s) for {c.name}." if queued else
            "Nothing to send (no findings in that period, or the forwarder is not running)."}


# ---------------------------------------------------------------------------------------------
# Tickets
# ---------------------------------------------------------------------------------------------
class TicketIn(BaseModel):
    connector_id: str


class BulkTicketIn(BaseModel):
    finding_ids: list[str] = Field(min_length=1, max_length=100)


def _ticket_connector(db: Session, connector_id: str) -> Connector:
    c = _get(db, connector_id)
    if c.kind not in svc.TICKETING:
        raise HTTPException(status_code=400, detail="Pick a Jira or ServiceNow connector.")
    if not c.enabled:
        raise HTTPException(status_code=400, detail="This connector is turned off.")
    return c


@router.get("/findings/{finding_id}/tickets")
def list_tickets(finding_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    finding = _get_finding(db, finding_id)
    rows = db.query(FindingTicket).filter(FindingTicket.finding_id == finding.id).order_by(FindingTicket.created_at).all()
    names = {c.id: c.name for c in db.query(Connector).all()}
    return [svc.ticket_view(t, names.get(t.connector_id)) for t in rows]


@router.post("/findings/{finding_id}/tickets")
def create_ticket(finding_id: str, payload: TicketIn, response: Response, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    finding = _get_finding(db, finding_id)
    c = _ticket_connector(db, payload.connector_id)
    try:
        ticket, created = svc.create_ticket(db, c, finding, actor=current_user.username)
    except svc.ConnectorError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    response.status_code = 201 if created else 200
    return {**svc.ticket_view(ticket, c.name), "created": created}


@router.post("/connectors/{connector_id}/tickets")
def create_tickets_bulk(connector_id: str, payload: BulkTicketIn, db: Session = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    c = _ticket_connector(db, connector_id)
    results = []
    for fid in dict.fromkeys(payload.finding_ids):
        try:
            finding = _get_finding(db, fid)
            ticket, created = svc.create_ticket(db, c, finding, actor=current_user.username)
            results.append({"finding_id": fid, "ok": True, "created": created, "key": ticket.external_key,
                            "url": ticket.external_url})
        except HTTPException as exc:
            results.append({"finding_id": fid, "ok": False, "error": exc.detail})
        except svc.ConnectorError as exc:
            results.append({"finding_id": fid, "ok": False, "error": str(exc)})
            if "HTTP 401" in str(exc) or "Could not reach" in str(exc):
                break  # the remaining ones would fail the same way
    return {"results": results, "created": sum(1 for r in results if r.get("created")),
            "failed": sum(1 for r in results if not r["ok"])}


@router.post("/connectors/tickets/sync")
def sync_tickets(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    checked = svc.sync_open_tickets(db)
    return {"checked": checked}
