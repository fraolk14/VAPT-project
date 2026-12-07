"""Multi-tenancy: data isolation between customer organisations (tenants).

- The "default" tenant is the platform operator (for example an MSSP). Its users see every tenant;
  an operator can narrow a request to one tenant with the `X-Tenant-ID` header, and new records then
  belong to that tenant.
- Users of any other tenant see and change only their own tenant's data.

Isolation is enforced in one place, below the routers: once the signed-in user is known, the
request's database session carries a tenant filter. Every ORM query on a tenant-owned model gets
`WHERE tenant_id = :tenant` added automatically (SQLAlchemy `with_loader_criteria`), and every new
row is stamped with the tenant. Background work (scan workers, the scheduler) scopes its session to
the tenant of the scan or schedule it handles with `scoped_to`.

Features that hold platform-wide data (endpoint agents and their inventory, monitoring, SSO and
sign-in policy, scanner nodes, plugins) stay with the operator: `tenant_gate` refuses them to other
tenants.
"""
from __future__ import annotations

import contextlib
import re
from typing import Iterator

from fastapi import HTTPException, Request
from sqlalchemy import event
from sqlalchemy.orm import Session, with_loader_criteria

DEFAULT_TENANT = "default"
_FILTER = "tenant_filter"  # session.info key: restrict reads to this tenant
_STAMP = "tenant_stamp"  # session.info key: tenant for new rows
_RESTRICTED = "tenant_restricted"  # session.info key: True for customer-tenant users (no cross-tenant writes)

_models: list | None = None


def tenant_models() -> list:
    """Models whose rows belong to one tenant."""
    global _models
    if _models is None:
        from app.models.asset import Asset
        from app.models.connector import Connector, FindingTicket
        from app.models.credential import ScanCredential, WebAuthProfile
        from app.models.finding import AuditLog, Finding
        from app.models.iam import Group
        from app.models.scan import Scan
        from app.models.schedule import ScheduledScan
        from app.models.scope import ScanScope
        from app.models.user import User

        models = [Asset, AuditLog, Connector, Finding, FindingTicket, Group, Scan, ScanCredential, ScanScope,
                  ScheduledScan, User, WebAuthProfile]
        try:
            from app.models.easm import EasmDomain, EasmHost

            models += [EasmDomain, EasmHost]
        except ImportError:  # pragma: no cover
            pass
        _models = [m for m in models if hasattr(m, "tenant_id")]
    return _models


# ---------------------------------------------------------------------------------------------
# Session scoping
# ---------------------------------------------------------------------------------------------
def current_filter(db: Session) -> str | None:
    return db.info.get(_FILTER)


def effective_tenant(db: Session) -> str:
    """The tenant new records of this session belong to."""
    return db.info.get(_STAMP) or DEFAULT_TENANT


def scope_session(db: Session, tenant_id: str | None, *, restricted: bool = False) -> None:
    """Restrict the session to one tenant (None: all tenants, new rows go to the default tenant)."""
    if tenant_id:
        db.info[_FILTER] = tenant_id
        db.info[_STAMP] = tenant_id
    else:
        db.info.pop(_FILTER, None)
        db.info.pop(_STAMP, None)
    db.info[_RESTRICTED] = bool(restricted and tenant_id)


@contextlib.contextmanager
def scoped_to(db: Session, tenant_id: str | None) -> Iterator[Session]:
    """Temporarily scope a background session to the tenant of the work item."""
    saved = {k: db.info.get(k) for k in (_FILTER, _STAMP, _RESTRICTED)}
    scope_session(db, tenant_id or DEFAULT_TENANT)
    try:
        yield db
    finally:
        for k, v in saved.items():
            if v is None:
                db.info.pop(k, None)
            else:
                db.info[k] = v


def _tenant_exists(db: Session, tenant_id: str) -> bool:
    from app.models.tenant import Tenant

    t = db.get(Tenant, tenant_id)
    return t is not None and t.status == "active"


def bind_request(db: Session, user, requested: str | None = None) -> None:
    """Called once the caller is known (get_current_user)."""
    tenant = getattr(user, "tenant_id", None) or DEFAULT_TENANT
    if tenant != DEFAULT_TENANT:
        from app.models.tenant import Tenant

        t = db.get(Tenant, tenant)
        if t is not None and t.status != "active":
            raise HTTPException(status_code=403, detail="This organisation's access is suspended.")
        scope_session(db, tenant, restricted=True)
        return
    requested = (requested or "").strip()
    if requested and requested != DEFAULT_TENANT:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", requested) or not _tenant_exists(db, requested):
            raise HTTPException(status_code=400, detail="Unknown or inactive tenant in X-Tenant-ID.")
        scope_session(db, requested)
        return
    if requested == DEFAULT_TENANT:
        scope_session(db, DEFAULT_TENANT)
        return
    scope_session(db, None)


def is_platform_user(user) -> bool:
    return (getattr(user, "tenant_id", None) or DEFAULT_TENANT) == DEFAULT_TENANT


# ---------------------------------------------------------------------------------------------
# ORM hooks
# ---------------------------------------------------------------------------------------------
def _criteria_for(tenant_id: str):
    return [with_loader_criteria(m, m.tenant_id == tenant_id, include_aliases=True) for m in tenant_models()]


@event.listens_for(Session, "do_orm_execute")
def _filter_by_tenant(state) -> None:
    tenant_id = state.session.info.get(_FILTER)
    if not tenant_id or state.execution_options.get("all_tenants"):
        return
    if state.is_select or state.is_update or state.is_delete:
        state.statement = state.statement.options(*_criteria_for(tenant_id))


@event.listens_for(Session, "before_flush")
def _stamp_tenant(session: Session, _ctx, _instances) -> None:
    stamp = session.info.get(_STAMP)
    restricted = session.info.get(_RESTRICTED)
    if not stamp:
        return
    models = tuple(tenant_models())
    for obj in session.new:
        if isinstance(obj, models):
            if getattr(obj, "tenant_id", None) in (None, "") or restricted:
                obj.tenant_id = stamp
    if restricted:
        from sqlalchemy import inspect as sa_inspect

        for obj in session.dirty:
            if isinstance(obj, models):
                hist = sa_inspect(obj).attrs.tenant_id.history
                if hist.has_changes() and obj.tenant_id != stamp:
                    raise PermissionError("Records cannot be moved to another organisation.")


# ---------------------------------------------------------------------------------------------
# Feature gate
# ---------------------------------------------------------------------------------------------
# Path prefixes (after any /api or /api/v1 prefix) that hold platform-wide data or settings.
PLATFORM_ONLY = (
    "/operations/tenants", "/operations/monitoring", "/operations/incidents", "/operations/compliance",
    "/iam/sign-in", "/iam/sso", "/iam/sso-providers", "/iam/policies",
    "/platform/plugins", "/platform/devsecops",
    "/scanners/nodes", "/connectors/forwarder", "/scope/settings",
    "/reports/branding/logo", "/reports/logo", "/reports/v1/logo",
    "/software", "/misconfig", "/posture", "/shadow-it", "/v1/shadow-it", "/alerts", "/hosts",
    "/agent/tokens", "/agent/devices",
)
_API_PREFIX = re.compile(r"^/api(/v1)?(?=/)")


def platform_only_path(path: str) -> bool:
    path = _API_PREFIX.sub("", path or "")
    return any(path == p or path.startswith(p + "/") for p in PLATFORM_ONLY)


def tenant_gate(request: Request, user) -> None:
    if not is_platform_user(user) and platform_only_path(request.url.path):
        raise HTTPException(status_code=403, detail="This part of the platform is managed by the platform operator.")
