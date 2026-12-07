"""Authorized scan scope (rules of engagement)."""
from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.finding import AuditLog
from app.models.scope import ScanScope
from app.models.user import User
from app.services.scope import SCOPE_MODES, check_target, scope_mode, set_setting
from app.services.security import enforce_roles, get_current_user

router = APIRouter(prefix="/scope", tags=["Scan scope"])


class ScopeIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str
    value: str = Field(min_length=1, max_length=500)
    include_subdomains: bool = True
    owner: str | None = None
    authorization_ref: str | None = None
    notes: str | None = None
    window_start_hour: int | None = Field(default=None, ge=0, le=23)
    window_end_hour: int | None = Field(default=None, ge=0, le=23)
    expires_at: datetime | None = None
    enabled: bool = True

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        v = (v or "").strip().lower()
        if v not in {"network", "domain", "url"}:
            raise ValueError("kind must be network, domain or url")
        return v


class ScopeModeIn(BaseModel):
    mode: str


class CheckIn(BaseModel):
    target: str


def _validate_value(kind: str, value: str) -> str:
    value = value.strip()
    if kind == "network":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Enter an IP address or CIDR range, e.g. 10.20.0.0/16.") from exc
        if net.version == 4 and net.prefixlen < 8:
            raise HTTPException(status_code=400, detail="Ranges larger than /8 are not accepted as a scope.")
        return str(net)
    if kind == "domain":
        domain = value.lower().lstrip("*.").rstrip(".")
        if "." not in domain or "/" in domain or " " in domain:
            raise HTTPException(status_code=400, detail="Enter a domain such as example.com.")
        return domain
    if not value.lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="URL scopes must start with http:// or https://")
    return value.rstrip("/")


def _out(entry: ScanScope) -> dict:
    return {
        "id": str(entry.id), "name": entry.name, "kind": entry.kind, "value": entry.value,
        "include_subdomains": entry.include_subdomains, "owner": entry.owner,
        "authorization_ref": entry.authorization_ref, "notes": entry.notes,
        "window_start_hour": entry.window_start_hour, "window_end_hour": entry.window_end_hour,
        "expires_at": entry.expires_at.isoformat() if entry.expires_at else None, "enabled": entry.enabled,
        "created_by": entry.created_by, "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


def _get(db: Session, scope_id: str) -> ScanScope:
    try:
        entry = db.get(ScanScope, uuid.UUID(scope_id))
    except ValueError:
        entry = None
    if not entry:
        raise HTTPException(status_code=404, detail="Scope entry not found")
    return entry


def _audit(db: Session, actor: User, action: str, entry_id: str, details: dict) -> None:
    db.add(AuditLog(actor=actor.username, action=action, resource_type="scope", resource_id=entry_id, details=details))


@router.get("")
def list_scope(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    rows = db.query(ScanScope).order_by(ScanScope.created_at.desc()).all()
    return {"mode": scope_mode(db), "modes": list(SCOPE_MODES), "entries": [_out(r) for r in rows]}


@router.post("")
def create_scope(payload: ScopeIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    entry = ScanScope(**payload.model_dump(), created_by=current_user.username)
    entry.value = _validate_value(payload.kind, payload.value)
    db.add(entry)
    db.flush()
    _audit(db, current_user, "scope.create", str(entry.id), {"kind": entry.kind, "value": entry.value, "owner": entry.owner,
                                                             "authorization_ref": entry.authorization_ref})
    db.commit()
    return _out(entry)


@router.put("/{scope_id}")
def update_scope(scope_id: str, payload: ScopeIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    entry = _get(db, scope_id)
    before = _out(entry)
    for key, value in payload.model_dump().items():
        setattr(entry, key, value)
    entry.value = _validate_value(payload.kind, payload.value)
    _audit(db, current_user, "scope.update", scope_id, {"before": before, "after": _out(entry)})
    db.commit()
    return _out(entry)


@router.delete("/{scope_id}")
def delete_scope(scope_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    entry = _get(db, scope_id)
    _audit(db, current_user, "scope.delete", scope_id, _out(entry))
    db.delete(entry)
    db.commit()
    return {"message": "Scope entry deleted."}


@router.put("/settings/mode")
def set_scope_mode(payload: ScopeModeIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    mode = (payload.mode or "").lower()
    if mode not in SCOPE_MODES:
        raise HTTPException(status_code=400, detail="mode must be 'open' or 'enforce'")
    if mode == "enforce" and not db.query(ScanScope).filter(ScanScope.enabled.is_(True)).count():
        raise HTTPException(status_code=400, detail="Add at least one authorized scope entry before enforcing scope.")
    before = scope_mode(db)
    set_setting(db, "scan_scope_mode", mode, current_user.username)
    _audit(db, current_user, "scope.mode", "scan_scope_mode", {"before": before, "after": mode})
    db.commit()
    return {"mode": mode}


@router.post("/check")
def check_scope(payload: CheckIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Would this target be allowed right now? (Used by the scan form before launching.)"""
    enforce_roles(current_user, "admin", "analyst")
    decision = check_target(db, payload.target)
    return {"allowed": decision.allowed, "reason": decision.reason, "mode": decision.mode,
            "scope_id": decision.scope_id, "scope_name": decision.scope_name}
