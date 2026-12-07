"""Credential vault: SSH credentials for network scans and sign-in profiles for web scans.

Administrators manage entries; analysts can list them (names only) to pick one for a scan.
Secrets are encrypted at rest and are never returned. Every change and test is audited.
"""
from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.credential import ScanCredential, SSHHostKey, WebAuthProfile
from app.models.finding import AuditLog
from app.models.user import User
from app.services.crypto import encrypt_secret
from app.services.scope import assert_scan_allowed
from app.services.security import enforce_roles, get_current_user
from app.services.web_auth import AUTH_METHODS, WebAuthError, build_context, origin_of, same_origin

router = APIRouter(prefix="/credentials", tags=["Credentials"])


def _audit(db: Session, user: User, action: str, resource_id: str, details: dict) -> None:
    db.add(AuditLog(actor=user.username, action=action, resource_type="credential", resource_id=resource_id,
                    details=details))


def _uuid(value: str):
    try:
        return uuid.UUID(str(value))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc


# ---------------------------------------------------------------------------------------------
# SSH credentials
# ---------------------------------------------------------------------------------------------
class SSHCredentialIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = "ssh_password"
    username: str = Field(min_length=1, max_length=120)
    secret: str | None = Field(default=None, max_length=20000)  # password or private key; empty on update = keep
    passphrase: str | None = Field(default=None, max_length=500)
    port: int = Field(default=22, ge=1, le=65535)
    host_scope: str | None = Field(default=None, max_length=1000)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool = True

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        v = (v or "").strip().lower()
        if v not in {"ssh_password", "ssh_key"}:
            raise ValueError("kind must be ssh_password or ssh_key")
        return v

    @field_validator("host_scope")
    @classmethod
    def _scope(cls, v: str | None) -> str | None:
        if not v:
            return None
        items = [i.strip() for i in v.split(",") if i.strip()]
        for item in items:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                if " " in item or "/" in item:
                    raise ValueError(f"'{item}' is neither a CIDR range nor a host name")
        return ",".join(items)


def _ssh_out(c: ScanCredential) -> dict:
    return {"id": str(c.id), "name": c.name, "kind": c.kind, "username": c.username, "port": c.port,
            "host_scope": c.host_scope, "description": c.description, "enabled": c.enabled, "has_secret": bool(c.secret),
            "created_by": c.created_by, "created_at": c.created_at.isoformat() if c.created_at else None,
            "last_used_at": c.last_used_at.isoformat() if c.last_used_at else None}


@router.get("/ssh")
def list_ssh(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    return [_ssh_out(c) for c in db.query(ScanCredential).order_by(ScanCredential.name).all()]


@router.post("/ssh")
def create_ssh(payload: SSHCredentialIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    if not payload.secret:
        raise HTTPException(status_code=400, detail="Enter the password or private key.")
    cred = ScanCredential(name=payload.name.strip(), kind=payload.kind, username=payload.username.strip(),
                          secret=encrypt_secret(payload.secret), passphrase=encrypt_secret(payload.passphrase or None),
                          port=payload.port, host_scope=payload.host_scope, description=payload.description,
                          enabled=payload.enabled, created_by=current_user.username)
    db.add(cred)
    db.flush()
    _audit(db, current_user, "credential.create", str(cred.id), {"name": cred.name, "kind": cred.kind,
                                                                  "username": cred.username, "host_scope": cred.host_scope})
    db.commit()
    return _ssh_out(cred)


@router.put("/ssh/{cred_id}")
def update_ssh(cred_id: str, payload: SSHCredentialIn, db: Session = Depends(get_db),
               current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    cred = db.get(ScanCredential, _uuid(cred_id))
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    cred.name, cred.kind, cred.username = payload.name.strip(), payload.kind, payload.username.strip()
    cred.port, cred.host_scope, cred.description, cred.enabled = payload.port, payload.host_scope, payload.description, payload.enabled
    if payload.secret:
        cred.secret = encrypt_secret(payload.secret)
        cred.passphrase = encrypt_secret(payload.passphrase or None)
    cred.updated_at = datetime.now(timezone.utc)
    _audit(db, current_user, "credential.update", cred_id, {"name": cred.name, "secret_changed": bool(payload.secret)})
    db.commit()
    return _ssh_out(cred)


@router.delete("/ssh/{cred_id}")
def delete_ssh(cred_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    cred = db.get(ScanCredential, _uuid(cred_id))
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    _audit(db, current_user, "credential.delete", cred_id, {"name": cred.name})
    db.delete(cred)
    db.commit()
    return {"message": "Credential deleted."}


class SSHTestIn(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)


@router.post("/ssh/{cred_id}/test")
def test_ssh(cred_id: str, payload: SSHTestIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Sign in to one host with the credential (scope rules apply) and report what was found."""
    from app.services.credentialed_scan import HostKeyChanged, check_host, credential_applies

    enforce_roles(current_user, "admin")
    cred = db.get(ScanCredential, _uuid(cred_id))
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    host = payload.host.strip()
    assert_scan_allowed(db, host, actor=current_user.username, tool="credential-test")
    if not credential_applies(cred, host):
        raise HTTPException(status_code=400, detail="This credential is restricted to other hosts (host scope).")
    _audit(db, current_user, "credential.test", cred_id, {"name": cred.name, "host": host})
    db.commit()
    try:
        findings, summary = check_host(db, cred, host, payload.port or cred.port)
    except HostKeyChanged as exc:
        return {"ok": False, "message": str(exc)}
    except Exception as exc:
        return {"ok": False, "message": f"{type(exc).__name__}: {str(exc)[:300]}"}
    return {"ok": True, "message": f"Signed in to {host} as {cred.username}.", "summary": summary,
            "findings": [{"title": f["title"], "severity": f["severity"]} for f in findings[:50]]}


@router.delete("/ssh-host-keys/{host}")
def reset_host_key(host: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Forget a host's remembered SSH key (after the host was legitimately rebuilt)."""
    enforce_roles(current_user, "admin")
    removed = db.query(SSHHostKey).filter(SSHHostKey.host == host).delete()
    _audit(db, current_user, "credential.hostkey_reset", host, {"host": host, "removed": removed})
    db.commit()
    return {"removed": removed}


# ---------------------------------------------------------------------------------------------
# Web sign-in profiles
# ---------------------------------------------------------------------------------------------
class WebAuthIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    method: str
    target_origin: str = Field(min_length=1, max_length=500)
    login_url: str | None = Field(default=None, max_length=1000)
    username: str | None = Field(default=None, max_length=200)
    password: str | None = Field(default=None, max_length=2000)  # basic/form/json; empty on update = keep
    headers: dict[str, str] | None = None  # method "header"; empty on update = keep
    username_field: str | None = Field(default=None, max_length=120)
    password_field: str | None = Field(default=None, max_length=120)
    extra_fields: dict[str, str] = Field(default_factory=dict)
    token_path: str | None = Field(default=None, max_length=200)
    logged_in_regex: str | None = Field(default=None, max_length=500)
    exclude_regex: list[str] = Field(default_factory=lambda: [r"(?i)log-?out|sign-?out"])

    @field_validator("method")
    @classmethod
    def _method(cls, v: str) -> str:
        v = (v or "").strip().lower()
        if v not in AUTH_METHODS:
            raise ValueError(f"method must be one of: {', '.join(AUTH_METHODS)}")
        return v

    @field_validator("exclude_regex")
    @classmethod
    def _regexes(cls, v: list[str]) -> list[str]:
        import re

        for pattern in v:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid exclude pattern '{pattern}': {exc}")
        return v[:20]


def _web_out(p: WebAuthProfile) -> dict:
    return {"id": str(p.id), "name": p.name, "method": p.method, "target_origin": p.target_origin,
            "login_url": p.login_url, "username": p.username, "username_field": p.username_field,
            "password_field": p.password_field, "extra_fields": p.extra_fields or {}, "token_path": p.token_path,
            "logged_in_regex": p.logged_in_regex, "exclude_regex": p.exclude_regex or [], "has_secret": bool(p.secret),
            "created_by": p.created_by, "created_at": p.created_at.isoformat() if p.created_at else None,
            "last_used_at": p.last_used_at.isoformat() if p.last_used_at else None,
            "last_test_ok": p.last_test_ok, "last_test_message": p.last_test_message}


def _apply_web(profile: WebAuthProfile, payload: WebAuthIn, creating: bool) -> None:
    try:
        origin = origin_of(payload.target_origin)
    except WebAuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.method in {"form", "json"}:
        if not payload.login_url:
            raise HTTPException(status_code=400, detail="Enter the login URL.")
        from urllib.parse import urljoin

        if not same_origin(urljoin(origin + "/", payload.login_url), origin):
            raise HTTPException(status_code=400, detail="The login URL must be on the same site as the target.")
    profile.name, profile.method, profile.target_origin = payload.name.strip(), payload.method, origin
    profile.login_url, profile.username = payload.login_url, payload.username
    profile.username_field, profile.password_field = payload.username_field, payload.password_field
    profile.extra_fields, profile.token_path = payload.extra_fields, payload.token_path
    profile.logged_in_regex, profile.exclude_regex = payload.logged_in_regex, payload.exclude_regex
    if payload.method == "header":
        if payload.headers:
            profile.secret = encrypt_secret(json.dumps(payload.headers))
        elif creating:
            raise HTTPException(status_code=400, detail="Enter at least one header.")
    elif payload.password:
        profile.secret = encrypt_secret(payload.password)
    elif creating:
        raise HTTPException(status_code=400, detail="Enter the password.")


@router.get("/web")
def list_web(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    return [_web_out(p) for p in db.query(WebAuthProfile).order_by(WebAuthProfile.name).all()]


@router.post("/web")
def create_web(payload: WebAuthIn, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    profile = WebAuthProfile(created_by=current_user.username)
    _apply_web(profile, payload, creating=True)
    db.add(profile)
    db.flush()
    _audit(db, current_user, "web_auth.create", str(profile.id), {"name": profile.name, "method": profile.method,
                                                                    "origin": profile.target_origin})
    db.commit()
    return _web_out(profile)


@router.put("/web/{profile_id}")
def update_web(profile_id: str, payload: WebAuthIn, db: Session = Depends(get_db),
               current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    profile = db.get(WebAuthProfile, _uuid(profile_id))
    if not profile:
        raise HTTPException(status_code=404, detail="Sign-in profile not found")
    _apply_web(profile, payload, creating=False)
    profile.updated_at = datetime.now(timezone.utc)
    _audit(db, current_user, "web_auth.update", profile_id, {"name": profile.name, "origin": profile.target_origin,
                                                             "secret_changed": bool(payload.password or payload.headers)})
    db.commit()
    return _web_out(profile)


@router.delete("/web/{profile_id}")
def delete_web(profile_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    profile = db.get(WebAuthProfile, _uuid(profile_id))
    if not profile:
        raise HTTPException(status_code=404, detail="Sign-in profile not found")
    _audit(db, current_user, "web_auth.delete", profile_id, {"name": profile.name})
    db.delete(profile)
    db.commit()
    return {"message": "Sign-in profile deleted."}


@router.post("/web/{profile_id}/test")
def test_web(profile_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Sign in now and report whether it worked (header names only, never their values)."""
    enforce_roles(current_user, "admin")
    profile = db.get(WebAuthProfile, _uuid(profile_id))
    if not profile:
        raise HTTPException(status_code=404, detail="Sign-in profile not found")
    assert_scan_allowed(db, profile.target_origin, actor=current_user.username, tool="web-auth-test")
    try:
        ctx = build_context(profile)
        profile.last_test_ok, profile.last_test_message = True, f"Signed in; scanners will send: {', '.join(ctx.header_names())}."
    except WebAuthError as exc:
        profile.last_test_ok, profile.last_test_message = False, str(exc)
    _audit(db, current_user, "web_auth.test", profile_id, {"name": profile.name, "ok": profile.last_test_ok})
    db.commit()
    return {"ok": profile.last_test_ok, "message": profile.last_test_message}
