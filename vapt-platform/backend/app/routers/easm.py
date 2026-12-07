"""External attack surface management: watched root domains and the hosts found under them."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.easm import EasmDomain, EasmHost
from app.models.finding import AuditLog
from app.models.user import User
from app.services import easm as svc
from app.services.security import enforce_roles, get_current_user

router = APIRouter(prefix="/easm", tags=["EASM"])


class DomainIn(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    enabled: bool = True
    interval_hours: int = Field(default=24, ge=0, le=24 * 30)
    brute_force: bool = True
    probe_http: bool = True
    add_to_inventory: bool = True


def _iso(v):
    return v.isoformat() if v else None


def _domain_out(d: EasmDomain, counts: dict | None = None) -> dict:
    c = (counts or {}).get(d.id, {})
    return {"id": str(d.id), "domain": d.domain, "enabled": d.enabled, "interval_hours": d.interval_hours,
            "brute_force": d.brute_force, "probe_http": d.probe_http, "add_to_inventory": d.add_to_inventory,
            "created_by": d.created_by, "created_at": _iso(d.created_at), "running": d.running,
            "last_run_at": _iso(d.last_run_at), "last_status": d.last_status, "last_message": d.last_message,
            "hosts": c.get("hosts", 0), "live": c.get("live", 0)}


def _host_out(h: EasmHost) -> dict:
    return {"id": str(h.id), "hostname": h.hostname, "ips": h.ips or [], "sources": h.sources or [],
            "resolves": h.resolves, "live": h.live, "http_status": h.http_status, "https_status": h.https_status,
            "title": h.title, "server": h.server, "probe_note": h.probe_note,
            "asset_id": str(h.asset_id) if h.asset_id else None, "first_seen": _iso(h.first_seen),
            "last_seen": _iso(h.last_seen)}


def _get(db: Session, domain_id: str) -> EasmDomain:
    try:
        row = db.get(EasmDomain, uuid.UUID(str(domain_id)))
    except ValueError:
        row = None
    if row is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    return row


def _audit(db: Session, user: User, action: str, row: EasmDomain, details: dict | None = None) -> None:
    db.add(AuditLog(actor=user.username, action=action, resource_type="easm_domain", resource_id=str(row.id),
                    details={"domain": row.domain, **(details or {})}))


@router.get("/domains")
def list_domains(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    rows = db.query(EasmDomain).order_by(EasmDomain.domain).all()
    counts: dict = {}
    for h in db.query(EasmHost).all():
        c = counts.setdefault(h.domain_id, {"hosts": 0, "live": 0})
        c["hosts"] += 1
        c["live"] += int(bool(h.live))
    return [_domain_out(r, counts) for r in rows]


@router.post("/domains")
def add_domain(payload: DomainIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    try:
        name = svc.normalize_domain(payload.domain)
    except svc.EasmError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if db.query(EasmDomain).filter(EasmDomain.domain == name).first():
        raise HTTPException(status_code=400, detail=f"{name} is already watched.")
    row = EasmDomain(domain=name, enabled=payload.enabled, interval_hours=payload.interval_hours,
                     brute_force=payload.brute_force, probe_http=payload.probe_http,
                     add_to_inventory=payload.add_to_inventory, created_by=current_user.username)
    db.add(row)
    db.flush()
    _audit(db, current_user, "easm.domain.create", row)
    db.commit()
    if row.enabled:
        svc.start_discovery(str(row.id))
    return _domain_out(row)


@router.put("/domains/{domain_id}")
def update_domain(domain_id: str, payload: DomainIn, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    row = _get(db, domain_id)
    row.enabled, row.interval_hours = payload.enabled, payload.interval_hours
    row.brute_force, row.probe_http, row.add_to_inventory = payload.brute_force, payload.probe_http, payload.add_to_inventory
    _audit(db, current_user, "easm.domain.update", row, {"enabled": row.enabled, "interval_hours": row.interval_hours})
    db.commit()
    return _domain_out(row)


@router.delete("/domains/{domain_id}")
def delete_domain(domain_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    row = _get(db, domain_id)
    _audit(db, current_user, "easm.domain.delete", row)
    db.query(EasmHost).filter(EasmHost.domain_id == row.id).delete(synchronize_session=False)
    db.delete(row)
    db.commit()
    return {"message": "Domain removed. Assets it added stay in the inventory."}


@router.post("/domains/{domain_id}/run")
def run_now(domain_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    row = _get(db, domain_id)
    started = svc.start_discovery(str(row.id))
    if started:
        _audit(db, current_user, "easm.run", row)
        db.commit()
    return {"started": started, "message": "Discovery started." if started else "A discovery is already running."}


@router.get("/domains/{domain_id}/hosts")
def list_hosts(domain_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    row = _get(db, domain_id)
    hosts = db.query(EasmHost).filter(EasmHost.domain_id == row.id).order_by(EasmHost.hostname).all()
    return [_host_out(h) for h in hosts]
