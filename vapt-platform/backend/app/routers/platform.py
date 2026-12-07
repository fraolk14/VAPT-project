import json
import os
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.platform import DevSecOpsEvent, DevSecOpsHook, PluginRegistration, PublicApiKey
from app.models.user import User
from app.schemas.platform import (
    ApiKeyCreate,
    ApiKeyCreateResponse,
    ApiKeyResponse,
    AttackPathSummary,
    AttackSurfaceSummary,
    DevSecOpsEventResponse,
    DevSecOpsHookCreate,
    DevSecOpsHookCreateResponse,
    DevSecOpsHookResponse,
    PluginCreate,
    PluginResponse,
)
from app.services.platform import (
    create_api_key,
    create_devsecops_hook,
    record_devsecops_event,
    summarize_attack_paths,
    summarize_attack_surface,
    verify_hook_secret,
)
from app.services.security import enforce_roles, get_current_user, normalize_role

router = APIRouter(prefix="/platform", tags=["Platform"])
# CI pipelines post here with their hook secret (X-Hook-Token) instead of a user session, so this
# router is mounted without the signed-in dependency (see main.py).
ingest_router = APIRouter(prefix="/platform", tags=["Platform"])
MAX_INGEST_BYTES = int(os.getenv("DEVSECOPS_MAX_REPORT_MB", "25")) * 1024 * 1024


@router.get("/plugins", response_model=list[PluginResponse])
def list_plugins(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    return db.query(PluginRegistration).order_by(PluginRegistration.created_at.desc()).all()


def _plugin_audit(db: Session, user: User, action: str, plugin: PluginRegistration, details: dict | None = None) -> None:
    from app.models.finding import AuditLog

    db.add(AuditLog(actor=user.username, action=action, resource_type="plugin", resource_id=str(plugin.id),
                    outcome="success", details={"name": plugin.name, "type": plugin.plugin_type, **(details or {})}))


def _get_plugin(db: Session, plugin_id: str) -> PluginRegistration:
    try:
        plugin = db.get(PluginRegistration, uuid.UUID(str(plugin_id)))
    except ValueError:
        plugin = None
    if not plugin:
        raise HTTPException(status_code=404, detail="Plugin not found")
    return plugin


@router.post("/plugins", response_model=PluginResponse)
def register_plugin(
    payload: PluginCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Add a declarative HTTP check. Python plugins are installed in the plugins directory instead."""
    from app.services.plugins import PluginError, validate_http_check

    enforce_roles(current_user, "admin")
    if payload.plugin_type != "http_check":
        raise HTTPException(status_code=400, detail="Only http_check plugins can be added here. Python plugins are "
                                                    "installed in the plugins directory on the server (see docs).")
    template = payload.config.get("template") if "template" in payload.config else payload.config
    try:
        clean = validate_http_check({"name": payload.name, **(template or {})})
    except (PluginError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if db.query(PluginRegistration).filter(PluginRegistration.name == clean["name"]).first():
        raise HTTPException(status_code=400, detail="A plugin with this name already exists.")
    plugin = PluginRegistration(
        name=clean["name"],
        plugin_type="http_check",
        version=payload.version or "1.0.0",
        entrypoint="http_check",
        capabilities=["check_web"],
        config={"template": clean, "created_by": current_user.username},
        enabled=True,
    )
    db.add(plugin)
    db.flush()
    _plugin_audit(db, current_user, "plugin.create", plugin)
    db.commit()
    db.refresh(plugin)
    return plugin


@router.post("/plugins/rescan")
def rescan_plugins(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Look for new or changed Python plugins in the plugins directory."""
    from app.services.plugins import discover

    enforce_roles(current_user, "admin")
    return {"plugins": discover(db)}


@router.post("/plugins/{plugin_id}/toggle", response_model=PluginResponse)
def toggle_plugin(plugin_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    from app.services.plugins import loaded_names

    enforce_roles(current_user, "admin")
    plugin = _get_plugin(db, plugin_id)
    if not plugin.enabled and plugin.plugin_type == "python" and plugin.name not in loaded_names():
        raise HTTPException(status_code=409, detail="This plugin is not loaded (missing or failed to load). "
                                                    "Fix it in the plugins directory and rescan.")
    plugin.enabled = not plugin.enabled
    if plugin.enabled and plugin.plugin_type == "python":
        cfg = dict(plugin.config or {})
        cfg.pop("note", None)
        cfg["approved_sha256"] = cfg.get("sha256")
        cfg["approved_by"] = current_user.username
        plugin.config = cfg
    _plugin_audit(db, current_user, "plugin.enable" if plugin.enabled else "plugin.disable", plugin)
    db.commit()
    db.refresh(plugin)
    return plugin


@router.delete("/plugins/{plugin_id}")
def delete_plugin(plugin_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    plugin = _get_plugin(db, plugin_id)
    if plugin.plugin_type == "python":
        raise HTTPException(status_code=400, detail="Remove a Python plugin from the plugins directory; "
                                                    "disable it here to stop it running.")
    _plugin_audit(db, current_user, "plugin.delete", plugin)
    db.delete(plugin)
    db.commit()
    return {"deleted": True}


@router.post("/plugins/{plugin_id}/test")
def test_plugin(plugin_id: str, payload: dict, db: Session = Depends(get_db),
                current_user: User = Depends(get_current_user)):
    """Run an HTTP check once against an in-scope URL and show what it would report."""
    from app.services.plugins import PluginError, run_http_check, scoped_http
    from app.services.scope import assert_scan_allowed

    enforce_roles(current_user, "admin")
    plugin = _get_plugin(db, plugin_id)
    if plugin.plugin_type != "http_check":
        raise HTTPException(status_code=400, detail="Only HTTP checks can be tested here; Python plugins run in scans.")
    url = str((payload or {}).get("url") or "").strip()
    assert_scan_allowed(db, url, actor=current_user.username, tool="plugin")
    try:
        http = scoped_http(url)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    try:
        results = run_http_check(plugin.config["template"], url, http)
    except PluginError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _plugin_audit(db, current_user, "plugin.test", plugin, {"url": url, "matched": bool(results)})
    db.commit()
    return {"matched": bool(results), "findings": results}


def _visible_keys(db: Session, current_user: User):
    """Keys of the caller's organisation (the operator sees all). Users are tenant-filtered."""
    from app.services.tenancy import is_platform_user

    q = db.query(PublicApiKey)
    if not is_platform_user(current_user):
        owners = [u.id for u in db.query(User).all()]
        q = q.filter(PublicApiKey.owner_user_id.in_(owners or ["-"]))
    return q


@router.get("/api-keys", response_model=list[ApiKeyResponse])
def list_api_keys(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    return _visible_keys(db, current_user).order_by(PublicApiKey.created_at.desc()).all()


@router.post("/api-keys", response_model=ApiKeyCreateResponse)
def create_public_api_key(
    payload: ApiKeyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin")
    scope = normalize_role(payload.role_scope)
    if scope not in ("viewer", "analyst", "admin"):
        raise HTTPException(status_code=400, detail="role_scope must be viewer, analyst or admin")
    key, secret = create_api_key(db, payload.name, scope, owner_user_id=current_user.id)
    return ApiKeyCreateResponse.model_validate({**key.__dict__, "secret": secret})


@router.post("/api-keys/{key_id}/toggle", response_model=ApiKeyResponse)
def toggle_api_key(key_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    try:
        key_uuid = uuid.UUID(str(key_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="API key not found")
    key = _visible_keys(db, current_user).filter(PublicApiKey.id == key_uuid).first()
    if not key:
        raise HTTPException(status_code=404, detail="API key not found")
    key.enabled = not key.enabled
    db.commit()
    db.refresh(key)
    return key


@router.get("/devsecops/hooks", response_model=list[DevSecOpsHookResponse])
def list_hooks(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    return db.query(DevSecOpsHook).order_by(DevSecOpsHook.created_at.desc()).all()


@router.post("/devsecops/hooks", response_model=DevSecOpsHookCreateResponse)
def create_hook(
    payload: DevSecOpsHookCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin")
    hook, secret = create_devsecops_hook(
        db=db,
        name=payload.name,
        provider=payload.provider,
        project_name=payload.project_name,
        target_url=payload.target_url,
        metadata_json=payload.metadata_json,
    )
    return DevSecOpsHookCreateResponse.model_validate({**hook.__dict__, "secret": secret})


@router.post("/devsecops/hooks/{hook_id}/toggle", response_model=DevSecOpsHookResponse)
def toggle_hook(hook_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    hook = db.get(DevSecOpsHook, hook_id)
    if not hook:
        raise HTTPException(status_code=404, detail="Hook not found")
    hook.enabled = not hook.enabled
    db.commit()
    db.refresh(hook)
    return hook


@router.get("/devsecops/events", response_model=list[DevSecOpsEventResponse])
def list_devsecops_events(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    return db.query(DevSecOpsEvent).order_by(DevSecOpsEvent.created_at.desc()).limit(50).all()


@ingest_router.post("/devsecops/ingest/{hook_id}", response_model=DevSecOpsEventResponse)
async def ingest_devsecops_event(
    hook_id: str,
    request: Request,
    x_hook_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    try:
        hook = db.get(DevSecOpsHook, uuid.UUID(hook_id))
    except ValueError:
        hook = None
    if not hook:
        raise HTTPException(status_code=404, detail="Hook not found")
    if not verify_hook_secret(hook, x_hook_token):
        raise HTTPException(status_code=401, detail="Invalid hook token")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_INGEST_BYTES:
        raise HTTPException(status_code=413, detail="The pipeline report is too large.")
    body = await request.body()
    if len(body) > MAX_INGEST_BYTES:
        raise HTTPException(status_code=413, detail="The pipeline report is too large.")
    try:
        payload = json.loads(body or b"{}")
    except ValueError:
        raise HTTPException(status_code=400, detail="The body must be JSON (VAP findings or a SARIF log).")
    from app.services.pipeline_gate import IngestError
    from app.services.tenancy import DEFAULT_TENANT, scoped_to

    try:
        with scoped_to(db, DEFAULT_TENANT):
            return record_devsecops_event(db, hook, payload)
    except IngestError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/attack-surface/summary", response_model=AttackSurfaceSummary)
def get_attack_surface_summary(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    return summarize_attack_surface(db)


@router.get("/attack-surface/paths", response_model=AttackPathSummary)
def get_attack_paths(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    return summarize_attack_paths(db)
