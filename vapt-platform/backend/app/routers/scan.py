from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.finding import AuditLog, Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import FindingOut
from app.schemas.scan import NetworkScanRequest, ScanCreate, ScanDebugResponse, ScanResponse, WebScanRequest
from app.services.integrations import ZAPClient
from app.services.mobile_analysis import persist_mobile_upload
from app.services.orchestrator import (
    cancel_scan,
    create_scan,
    enqueue_mobsf_scan,
    enqueue_openvas_scan,
    enqueue_zap_scan,
    pause_scan,
    reprocess_scan_results,
    resume_scan,
    run_mock_scan,
)
from app.services.scope import assert_scan_allowed, scope_metadata
from app.services.security import enforce_roles, get_current_user, require_analyst

router = APIRouter(prefix="/scans", tags=["Scans"])


def _check_scan_secrets(db: Session, *, credential_ids: list[str] | None = None, auth_profile_id: str | None = None,
                        target: str | None = None) -> None:
    """The credentials / sign-in profile a scan references must exist, and a web profile must belong
    to the scanned site (so a scan can never send one site's credentials to another)."""
    import uuid as _uuid

    from app.models.credential import ScanCredential, WebAuthProfile
    from app.services.web_auth import same_origin

    for cid in credential_ids or []:
        try:
            cred = db.get(ScanCredential, _uuid.UUID(str(cid)))
        except ValueError:
            cred = None
        if not cred or not cred.enabled:
            raise HTTPException(status_code=400, detail=f"Credential {cid} does not exist or is disabled.")
    if auth_profile_id:
        try:
            profile = db.get(WebAuthProfile, _uuid.UUID(str(auth_profile_id)))
        except ValueError:
            profile = None
        if not profile:
            raise HTTPException(status_code=400, detail="The selected sign-in profile does not exist.")
        if target and not same_origin(target, profile.target_origin):
            raise HTTPException(status_code=400, detail=f"The sign-in profile '{profile.name}' is for "
                                                        f"{profile.target_origin}, not for this target.")


def _audit_launch(db: Session, scan: Scan, user: User) -> None:
    """Who launched what, against which target, under which authorization."""
    meta = scan.engine_metadata or {}
    db.add(AuditLog(actor=user.username, action="scan.create", resource_type="scan", resource_id=str(scan.id),
                    details={"tool": scan.tool, "target": scan.target, "scan_type": scan.scan_type,
                             "scope": meta.get("scope"), "user_id": user.id}))
    db.commit()


@router.post("/", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
def create_scan_record(
    scan: ScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    if scan.tool not in {"openvas", "zap", "mobsf"}:
        raise HTTPException(status_code=400, detail="Unsupported scan engine")
    normalized_target = scan.target
    if scan.tool == "zap":
        try:
            normalized_target = ZAPClient().normalize_target(scan.target)
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    scope_meta = {}
    if scan.tool != "mobsf":
        scope_meta = scope_metadata(assert_scan_allowed(db, normalized_target, actor=current_user.username, tool=scan.tool))
    options = dict(scan.options or {})
    options.pop("scope", None)  # recorded by the platform, never taken from the request
    _check_scan_secrets(db, credential_ids=options.get("credential_ids"), auth_profile_id=options.get("auth_profile_id"),
                        target=normalized_target)

    db_scan = Scan(
        scan_name=scan.scan_name,
        scan_type=scan.scan_type,
        tool=scan.tool,
        target=normalized_target,
        profile=scan.profile,
        schedule=scan.schedule,
        engine_metadata={**options, **scope_meta},
        status="queued",
        triggered_by=current_user.id,
    )
    db_scan = create_scan(db, db_scan)
    _audit_launch(db, db_scan, current_user)
    if scan.tool == "openvas":
        db_scan.status = "waiting"
        db_scan.progress = "0"
        db_scan.error_message = "Deep network assessment queued. Extended port discovery, service validation, and vulnerability correlation will begin automatically in the background."
        db.commit()
        db.refresh(db_scan)
        background_tasks.add_task(enqueue_openvas_scan, str(db_scan.id))
        return db_scan
    if scan.tool == "zap":
        db_scan.scan_type = "web"
        db_scan.profile = scan.profile or "spider-active"
        db_scan.status = "waiting"
        db_scan.progress = "0"
        db_scan.error_message = "Web engine queued. Spidering and active scanning will begin automatically in the background."
        db.commit()
        db.refresh(db_scan)
        background_tasks.add_task(enqueue_zap_scan, str(db_scan.id))
        return db_scan
    db_scan.scan_type = "mobile"
    db_scan.status = "waiting"
    db_scan.progress = "0"
    db_scan.error_message = "Mobile engine queued. Static analysis will begin automatically in the background."
    db.commit()
    db.refresh(db_scan)
    background_tasks.add_task(enqueue_mobsf_scan, str(db_scan.id))
    return db_scan


@router.post("/network", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
def create_network_scan(
    payload: NetworkScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    decision = assert_scan_allowed(db, payload.target, actor=current_user.username, tool="openvas")
    _check_scan_secrets(db, credential_ids=payload.credential_ids)
    scan = Scan(
        scan_name=payload.label or f"Network Assessment {payload.target}",
        scan_type="network",
        tool="openvas",
        target=payload.target,
        profile="Full and fast",
        schedule=None,
        engine_metadata={**scope_metadata(decision), **({"node_label": payload.node_label} if payload.node_label else {}),
                         **({"credential_ids": payload.credential_ids} if payload.credential_ids else {})},
        status="waiting",
        progress="0",
        error_message="Deep network assessment queued. Extended port discovery, service validation, and vulnerability correlation will begin automatically in the background.",
        triggered_by=current_user.id,
    )
    scan = create_scan(db, scan)
    _audit_launch(db, scan, current_user)
    background_tasks.add_task(enqueue_openvas_scan, str(scan.id))
    return scan


@router.post("/web", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
def create_web_scan(
    payload: WebScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        normalized_target = ZAPClient().normalize_target(payload.target)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    decision = assert_scan_allowed(db, normalized_target, actor=current_user.username, tool="zap")
    _check_scan_secrets(db, auth_profile_id=payload.auth_profile_id, target=normalized_target)

    scan = Scan(
        scan_name=payload.label or f"Web Assessment {normalized_target}",
        scan_type="web",
        tool="zap",
        target=normalized_target,
        profile="spider-active",
        schedule=None,
        engine_metadata={"pace": payload.pace, **scope_metadata(decision),
                         **({"node_label": payload.node_label} if payload.node_label else {}),
                         **({"auth_profile_id": payload.auth_profile_id} if payload.auth_profile_id else {})},
        status="waiting",
        progress="0",
        error_message="Web engine queued. Spidering and active scanning will begin automatically in the background.",
        triggered_by=current_user.id,
    )
    scan = create_scan(db, scan)
    _audit_launch(db, scan, current_user)
    background_tasks.add_task(enqueue_zap_scan, str(scan.id))
    return scan


MAX_MOBILE_UPLOAD_BYTES = 200 * 1024 * 1024  # keep in step with client_max_body_size in frontend/vapt-ui/nginx/vap/app.conf


@router.post("/mobile", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
async def create_mobile_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    label: str | None = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    filename = file.filename or ""
    lowered = filename.lower()
    if not lowered.endswith((".apk", ".ipa", ".aab")):
        raise HTTPException(status_code=400, detail="Mobile scans require an APK, IPA, or AAB file.")

    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")
    if len(content) > MAX_MOBILE_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"The app package is {len(content) // (1024 * 1024)} MB; the limit is {MAX_MOBILE_UPLOAD_BYTES // (1024 * 1024)} MB.")
    if not content.startswith(b"PK"):
        # APK, AAB and IPA files are all ZIP archives.
        raise HTTPException(status_code=400, detail="That file isn't a valid app package. APK, AAB and IPA files are ZIP archives; check that the upload isn't corrupted or renamed.")
    upload_metadata = persist_mobile_upload(filename, content)
    scan = Scan(
        scan_name=label or f"Mobile Assessment {filename}",
        scan_type="mobile",
        tool="mobsf",
        target=filename,
        profile="static-analysis",
        schedule=None,
        engine_metadata={"file_name": filename, "content_type": file.content_type, **upload_metadata},
        status="waiting",
        progress="0",
        error_message="Mobile engine queued. Static analysis will begin automatically in the background.",
        triggered_by=current_user.id,
    )
    scan = create_scan(db, scan)
    _audit_launch(db, scan, current_user)
    background_tasks.add_task(enqueue_mobsf_scan, str(scan.id))
    return scan


@router.get("/", response_model=list[ScanResponse])
def list_scans(db: Session = Depends(get_db)):
    return (
        db.query(Scan)
        .filter(Scan.status != "cancelled", Scan.status != "CANCELLED")
        .order_by(Scan.created_at.desc())
        .all()
    )


@router.get("/{scan_id}/debug", response_model=ScanDebugResponse)
def get_scan_debug(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = (
        db.query(Finding)
        .filter(Finding.scan_id == scan.id)
        .order_by(Finding.detected_at.desc())
        .all()
    )
    audit_logs = (
        db.query(AuditLog)
        .filter(AuditLog.resource_type == "scan", AuditLog.resource_id == str(scan.id))
        .order_by(AuditLog.created_at.desc())
        .limit(20)
        .all()
    )
    return ScanDebugResponse(
        id=scan.id,
        scan_name=scan.scan_name,
        tool=scan.tool,
        status=scan.status,
        target=scan.target,
        progress=scan.progress,
        error_message=scan.error_message,
        engine_metadata=scan.engine_metadata or {},
        result_summary=scan.result_summary or {},
        related_findings=[
            FindingOut.model_validate({**finding.__dict__, "scan_finished_at": scan.finished_at})
            for finding in findings
        ],
        audit_trail=[
            {
                "id": str(item.id),
                "action": item.action,
                "actor": item.actor,
                "outcome": item.outcome,
                "details": item.details,
                "created_at": item.created_at.isoformat() if item.created_at else None,
            }
            for item in audit_logs
        ],
    )


@router.post("/{scan_id}/pause", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
def pause_scan_record(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return pause_scan(db, scan, actor=current_user.username)


@router.post("/{scan_id}/resume", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
def resume_scan_record(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.tool != "mobsf":
        # Scope may have changed (expired, outside the window) while the scan was paused.
        assert_scan_allowed(db, scan.target, actor=current_user.username, tool=scan.tool)
    return resume_scan(db, scan, actor=current_user.username)


@router.post("/{scan_id}/cancel", dependencies=[Depends(require_analyst)])
def cancel_scan_record(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    cancel_scan(db, scan, actor=current_user.username)
    # The scan record stays (cancelled, hidden from the list) so the audit trail keeps who ran what
    # and when; its partial findings are removed as before.
    db.query(Finding).filter(Finding.scan_id == scan.id).delete(synchronize_session=False)
    db.commit()
    return {"message": "Scan cancelled."}


@router.post("/{scan_id}/reprocess", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
def reprocess_scan_record(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    try:
        return reprocess_scan_results(db, scan)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/{scan_id}/rescan", response_model=ScanResponse, dependencies=[Depends(require_analyst)])
def rescan_record(
    scan_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    scope_meta = {}
    if scan.tool != "mobsf":
        scope_meta = scope_metadata(assert_scan_allowed(db, scan.target, actor=current_user.username, tool=scan.tool))
    previous = scan.engine_metadata or {}
    carried = {k: previous[k] for k in ("pace", "node_label", "auth_profile_id", "credential_ids") if previous.get(k)}

    new_scan = Scan(
        scan_name=f"{scan.scan_name} (Rescan)" if not (scan.scan_name or "").endswith("(Rescan)") else scan.scan_name,
        scan_type=scan.scan_type,
        tool=scan.tool,
        target=scan.target,
        profile=scan.profile,
        schedule=scan.schedule,
        # Keep the speed, scanner node and credentials the original scan was launched with.
        engine_metadata={**carried, **scope_meta},
        status="waiting",
        progress="0",
        error_message=f"{scan.scan_type.capitalize()} assessment queued. Re-scanning target in the background.",
        triggered_by=current_user.id,
    )
    new_scan = create_scan(db, new_scan)
    _audit_launch(db, new_scan, current_user)
    if new_scan.tool in {"openvas", "nmap"}:
        background_tasks.add_task(enqueue_openvas_scan, str(new_scan.id))
    elif new_scan.tool == "zap":
        background_tasks.add_task(enqueue_zap_scan, str(new_scan.id))
    elif new_scan.tool == "mobsf":
        background_tasks.add_task(enqueue_mobsf_scan, str(new_scan.id))
    return new_scan


@router.delete("/{scan_id}", dependencies=[Depends(require_analyst)])
def delete_scan_record(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Disassociate or delete findings for this scan
    db.query(Finding).filter(Finding.scan_id == scan.id).delete(synchronize_session=False)
    db.delete(scan)
    db.commit()
    return {"message": "Scan deleted successfully"}
