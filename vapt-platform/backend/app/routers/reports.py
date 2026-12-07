from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from fastapi import HTTPException
from fastapi.responses import FileResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.security import decode_token, jwt, SECRET_KEY, ALGORITHM
from app.services.reporting import (
    REPORT_UPLOADS_DIR,
    build_report_preview,
    ensure_report_storage,
    export_findings_csv,
    export_findings_docx,
    export_findings_json,
    export_findings_pdf,
    load_report_branding,
    report_targets,
    save_report_branding,
    summarize_findings,
)

from app.services.security import require_analyst
from app.services import report_studio
from app.services.delta import DeltaError, compare_scans, delta_csv, delta_pdf, normalize_target, previous_scan

router = APIRouter(prefix="/reports", tags=["Reports"])


class ReportRequest(BaseModel):
    mode: str = "executive"
    format: str = "pdf"
    selected_targets: list[str] = Field(default_factory=list)
    report_title: str | None = None
    company_name: str | None = None
    author_name: str | None = None
    start_date: str | None = None
    end_date: str | None = None
    include_cves: bool = True
    include_remediation: bool = True
    include_raw_scan: bool = True
    include_compliance_map: bool = True


class ReportDownloadLinkResponse(BaseModel):
    download_url: str
    expires_in: int = 300


def _normalize_mode(mode: str | None) -> str:
    normalized_mode = (mode or "executive").strip().lower()
    if normalized_mode not in {"executive", "technical", "compliance"}:
        normalized_mode = "executive"
    return normalized_mode


def _issue_download_token(payload: ReportRequest) -> tuple[str, int]:
    expires_in = 300
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
    token = jwt.encode(
        {
            "type": "report_download",
            "mode": _normalize_mode(payload.mode),
            "selected_targets": payload.selected_targets,
            "report_title": payload.report_title,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )
    return token, expires_in


@router.get("/findings.json", response_class=PlainTextResponse)
def export_json(db: Session = Depends(get_db)):
    return export_findings_json(db.query(Finding).all())


@router.get("/findings.csv", response_class=PlainTextResponse)
def export_csv(db: Session = Depends(get_db)):
    return export_findings_csv(db.query(Finding).all())


def _scan_or_404(db: Session, scan_id: str) -> Scan:
    import uuid as _uuid

    try:
        scan = db.get(Scan, _uuid.UUID(str(scan_id)))
    except ValueError:
        scan = None
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/delta/baselines")
def delta_baselines(current: str = Query(...), db: Session = Depends(get_db)):
    """Earlier scans of the same target that the current scan can be compared with (newest first)."""
    scan = _scan_or_404(db, current)
    target = normalize_target(scan.target)
    rows = (db.query(Scan).filter(Scan.id != scan.id, Scan.created_at < scan.created_at,
                                  Scan.status.in_(["completed", "failed", "cancelled"]))
            .order_by(Scan.created_at.desc()).limit(500).all())
    return [{"id": str(s.id), "name": s.scan_name, "status": s.status, "tool": s.tool, "scan_type": s.scan_type,
             "created_at": s.created_at.isoformat() if s.created_at else None,
             "finished_at": s.finished_at.isoformat() if s.finished_at else None}
            for s in rows if normalize_target(s.target) == target][:50]


@router.get("/delta")
def delta_report(
    current: str = Query(..., description="The newer scan"),
    base: str | None = Query(default=None, description="The baseline scan; defaults to the previous completed scan"),
    format: str = Query(default="json", pattern="^(json|csv|pdf)$"),
    db: Session = Depends(get_db),
):
    """What changed between two scans of the same target: new, fixed and still-open findings."""
    current_scan = _scan_or_404(db, current)
    if base:
        base_scan = _scan_or_404(db, base)
    else:
        base_scan = previous_scan(db, current_scan)
        if base_scan is None:
            raise HTTPException(status_code=404, detail="There is no earlier completed scan of this target to "
                                                        "compare with.")
    try:
        delta = compare_scans(db, base_scan, current_scan)
    except DeltaError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    if format == "csv":
        return PlainTextResponse(delta_csv(delta), media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="delta-report-{stamp}.csv"'})
    if format == "pdf":
        company = (load_report_branding() or {}).get("company_name") or ""
        return Response(delta_pdf(delta, company_name=company), media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="delta-report-{stamp}.pdf"'})
    return delta


@router.get("/summary")
def report_summary(db: Session = Depends(get_db)):
    return summarize_findings(db.query(Finding).all())


@router.get("/targets")
def list_report_targets(db: Session = Depends(get_db)):
    return report_targets(db.query(Finding).all())


@router.get("/branding")
def get_branding():
    branding = load_report_branding()
    return {
        "company_name": branding["company_name"],
        "logo_name": branding.get("logo_name"),
        "logo_uploaded": bool(branding.get("logo_path") and Path(branding["logo_path"]).exists()),
        "updated_at": branding.get("updated_at"),
    }


@router.post("/branding/logo", dependencies=[Depends(require_analyst)])
async def upload_brand_logo(
    company_name: str | None = Form(default=None),
    file: UploadFile = File(...),
):
    ensure_report_storage()
    suffix = Path(file.filename or "logo").suffix.lower()
    if suffix not in {".png", ".jpg", ".jpeg"}:
        return Response(content='{"detail":"Only PNG and JPG logos are supported."}', media_type="application/json", status_code=400)
    destination = REPORT_UPLOADS_DIR / f"report-logo{suffix}"
    content = await file.read()
    destination.write_bytes(content)
    branding = save_report_branding(company_name=company_name, logo_path=str(destination), logo_name=file.filename or destination.name)
    return {
        "company_name": branding["company_name"],
        "logo_name": branding.get("logo_name"),
        "logo_uploaded": True,
        "updated_at": branding.get("updated_at"),
    }


@router.post("/preview")
def preview_report(payload: ReportRequest, db: Session = Depends(get_db)):
    normalized_mode = _normalize_mode(payload.mode)
    return build_report_preview(
        db.query(Finding).all(),
        mode=normalized_mode,
        selected_targets=payload.selected_targets,
        report_title=payload.report_title,
    )


@router.post("/download-link", response_model=ReportDownloadLinkResponse)
def create_download_link(payload: ReportRequest):
    token, expires_in = _issue_download_token(payload)
    return ReportDownloadLinkResponse(download_url=f"/api/reports/findings.pdf/download?token={token}", expires_in=expires_in)


@router.post("/findings.pdf")
def export_pdf_custom(payload: ReportRequest, db: Session = Depends(get_db)):
    normalized_mode = _normalize_mode(payload.mode)
    pdf_payload = export_findings_pdf(
        db.query(Finding).all(),
        mode=normalized_mode,
        selected_targets=payload.selected_targets,
        report_title=payload.report_title,
    )
    return Response(
        content=pdf_payload,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=findings-report-{normalized_mode}.pdf"},
    )


@router.post("/findings.docx")
def export_docx_custom(payload: ReportRequest, db: Session = Depends(get_db)):
    normalized_mode = _normalize_mode(payload.mode)
    docx_payload = export_findings_docx(
        db.query(Finding).all(),
        mode=normalized_mode,
        selected_targets=payload.selected_targets,
        report_title=payload.report_title,
    )
    return Response(
        content=docx_payload,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f"attachment; filename=findings-report-{normalized_mode}.docx"},
    )


@router.get("/findings.pdf/download")
def export_pdf_from_token(token: str = Query(...), db: Session = Depends(get_db)):
    try:
        payload = decode_token(token)
    except Exception as exc:
        return Response(content='{"detail":"Invalid or expired report download token."}', media_type="application/json", status_code=400)
    if payload.get("type") != "report_download":
        return Response(content='{"detail":"Invalid report download token."}', media_type="application/json", status_code=400)
    normalized_mode = _normalize_mode(payload.get("mode"))
    pdf_payload = export_findings_pdf(
        db.query(Finding).all(),
        mode=normalized_mode,
        selected_targets=payload.get("selected_targets") or [],
        report_title=payload.get("report_title"),
    )
    return Response(
        content=pdf_payload,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=findings-report-{normalized_mode}.pdf"},
    )


@router.get("/findings.pdf")
def export_pdf(mode: str = Query(default="executive"), db: Session = Depends(get_db)):
    normalized_mode = _normalize_mode(mode)
    payload = export_findings_pdf(db.query(Finding).all(), mode=normalized_mode)
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=findings-report-{normalized_mode}.pdf"},
    )


@router.get("/data/{scan_job_id}")
@router.get("/v1/data/{scan_job_id}")
def get_report_data(scan_job_id: str, db: Session = Depends(get_db)):
    from app.models.misconfiguration import MisconfigAsset, Misconfiguration, ScanJob

    job = None
    if scan_job_id not in {"latest", "null", "undefined"}:
        try:
            job_id_int = int(scan_job_id)
            job = db.get(ScanJob, job_id_int)
        except ValueError:
            pass

    if not job:
        job = db.query(ScanJob).order_by(ScanJob.id.desc()).first()

    if not job:
        return {
            "scan_job_id": None,
            "scope": None,
            "scope_type": None,
            "status": "COMPLETED",
            "summary": {
                "total_assets": 0,
                "total_findings": 0,
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
                "compliance_score": 100,
            },
            "assets": [],
            "misconfigurations": [],
            "compliance_map": []
        }

    assets = db.query(MisconfigAsset).filter(MisconfigAsset.scan_job_id == job.id).all()
    asset_ids = [a.id for a in assets]
    misconfigs = db.query(Misconfiguration).filter(Misconfiguration.asset_id.in_(asset_ids)).all() if asset_ids else []

    findings = db.query(Finding).all()

    crit_cnt = len([m for m in misconfigs if m.severity.upper() == "CRITICAL"]) + len([f for f in findings if (f.severity or "").lower() == "critical"])
    high_cnt = len([m for m in misconfigs if m.severity.upper() == "HIGH"]) + len([f for f in findings if (f.severity or "").lower() == "high"])
    med_cnt = len([m for m in misconfigs if m.severity.upper() == "MEDIUM"]) + len([f for f in findings if (f.severity or "").lower() == "medium"])
    low_cnt = len([m for m in misconfigs if m.severity.upper() == "LOW"]) + len([f for f in findings if (f.severity or "").lower() == "low"])

    total_assets_cnt = max(1, len(assets) or len(set(m.hostname for m in assets if m.hostname)))
    penalty = (crit_cnt * 25 + high_cnt * 12 + med_cnt * 5 + low_cnt * 1) / (total_assets_cnt * 2)
    comp_score = min(100, max(20, round(100 - penalty)))

    asset_list = [
        {
            "id": a.id,
            "ip": a.ip,
            "hostname": a.hostname,
            "asset_type": a.asset_type,
            "os_type": a.os_type,
            "discovered_at": a.discovered_at.isoformat() if a.discovered_at else None,
        }
        for a in assets
    ]

    misconfig_list = [
        {
            "id": f"m_{m.id}",
            "asset_id": m.asset_id,
            "ip": db.get(MisconfigAsset, m.asset_id).ip if db.get(MisconfigAsset, m.asset_id) else "127.0.0.1",
            "hostname": db.get(MisconfigAsset, m.asset_id).hostname if db.get(MisconfigAsset, m.asset_id) else job.scope,
            "asset_type": db.get(MisconfigAsset, m.asset_id).asset_type if db.get(MisconfigAsset, m.asset_id) else "OS",
            "port": 443 if "Web" in m.issue or "HTTP" in m.issue else 22,
            "issue": m.issue,
            "severity": m.severity.upper(),
            "cve": m.cve,
            "detected_by": m.detected_by,
            "remediation": m.remediation,
            "status": m.status,
            "discovered_at": m.discovered_at.isoformat() if m.discovered_at else None,
        }
        for m in misconfigs
    ]

    for f in findings:
        metadata = f.finding_metadata or {}
        misconfig_list.append({
            "id": f"f_{f.id}",
            "asset_id": 0,
            "ip": metadata.get("host") or metadata.get("ip_address") or "127.0.0.1",
            "hostname": metadata.get("url") or metadata.get("host") or f.source,
            "asset_type": "Website" if f.source in {"zap", "web", "nuclei", "testssl"} else "OS",
            "port": metadata.get("port", 443),
            "issue": f.title,
            "severity": (f.severity or "MEDIUM").upper(),
            "cve": f.cve_id,
            "detected_by": f.source,
            "remediation": f.remediation or "Apply security updates and review configuration.",
            "status": f.status or "OPEN",
            "discovered_at": f.detected_at.isoformat() if f.detected_at else datetime.now(timezone.utc).isoformat(),
        })

    compliance_map = [
        {
            "finding_id": item["id"],
            "issue": item["issue"],
            "severity": item["severity"],
            "cis": True if "SSH" in item["issue"] or "CIS" in item.get("detected_by", "") else False,
            "nist": True if item["severity"] in {"CRITICAL", "HIGH"} else False,
            "gdpr": True if "Exposed" in item["issue"] or "Password" in item["issue"] else False,
            "hipaa": True if item["severity"] == "CRITICAL" else False,
            "soc2": True if "CORS" in item["issue"] or "Credentials" in item["issue"] else False,
            "iso27001": True,
        }
        for item in misconfig_list
    ]

    return {
        "scan_job_id": job.id,
        "scope": job.scope,
        "scope_type": job.scope_type,
        "status": job.status,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "summary": {
            "total_assets": len(asset_list) or len(set(m["hostname"] for m in misconfig_list)),
            "total_findings": len(misconfig_list),
            "critical_count": crit_cnt,
            "high_count": high_cnt,
            "medium_count": med_cnt,
            "low_count": low_cnt,
            "compliance_score": comp_score,
        },
        "assets": asset_list,
        "misconfigurations": misconfig_list,
        "compliance_map": compliance_map,
    }


@router.post("/logo", dependencies=[Depends(require_analyst)])
@router.post("/v1/logo", dependencies=[Depends(require_analyst)])
async def upload_logo_v1(
    company_name: str | None = Form(default=None),
    file: UploadFile = File(...),
):
    ensure_report_storage()
    suffix = Path(file.filename or "logo").suffix.lower()
    if suffix not in {".png", ".jpg", ".jpeg"}:
        return Response(content='{"detail":"Use a PNG or JPG logo (SVG cannot be embedded in PDF reports)."}', media_type="application/json", status_code=400)
    for stale in REPORT_UPLOADS_DIR.glob("report-logo.*"):
        stale.unlink(missing_ok=True)
    destination = REPORT_UPLOADS_DIR / f"report-logo{suffix}"
    content = await file.read()
    destination.write_bytes(content)
    branding = save_report_branding(company_name=company_name, logo_path=str(destination), logo_name=file.filename or destination.name)
    return {
        "company_name": branding["company_name"],
        "logo_name": branding.get("logo_name"),
        "logo_uploaded": True,
        "logo_url": f"/api/reports/uploads/{destination.name}",
        "updated_at": branding.get("updated_at"),
    }


@router.post("/download/{scan_job_id}")
@router.post("/v1/download/{scan_job_id}")
def download_report_file_post(
    scan_job_id: str,
    payload: ReportRequest,
    db: Session = Depends(get_db),
):
    normalized_mode = _normalize_mode(payload.mode)
    fmt = (payload.format or "pdf").strip().lower()
    findings = db.query(Finding).all()

    if fmt == "csv":
        csv_data = export_findings_csv(findings)
        return Response(
            content=csv_data,
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=VAPT_{(payload.company_name or 'Platform').replace(' ', '_')}_{normalized_mode}_Report.csv"},
        )
    if fmt == "json":
        data_json = export_findings_json(findings)
        return Response(
            content=data_json,
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=VAPT_{(payload.company_name or 'Platform').replace(' ', '_')}_{normalized_mode}_Report.json"},
        )
    if fmt == "docx":
        docx_bytes = export_findings_docx(
            findings,
            mode=normalized_mode,
            report_title=payload.report_title,
            company_name=payload.company_name,
        )
        return Response(
            content=docx_bytes,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f"attachment; filename=VAPT_{(payload.company_name or 'Platform').replace(' ', '_')}_{normalized_mode}_Report.docx"},
        )

    # Default to PDF
    pdf_bytes = export_findings_pdf(
        findings,
        mode=normalized_mode,
        report_title=payload.report_title,
        company_name=payload.company_name,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=VAPT_{(payload.company_name or 'Platform').replace(' ', '_')}_{normalized_mode}_Report.pdf"},
    )


@router.get("/download/{scan_job_id}")
@router.get("/v1/download/{scan_job_id}")
def download_report_file_get(
    scan_job_id: str,
    type: str = Query(default="executive"),
    format: str = Query(default="pdf"),
    company_name: str | None = Query(default=None),
    report_title: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Per-scan report (used by the Scans page). Rendered by the Report Studio engine."""
    payload = StudioRequest(
        mode=type,
        format=format,
        scan_id=None if scan_job_id in {"all", "latest", "default"} else scan_job_id,
        company_name=company_name,
        report_title=report_title,
        include_details=True,
    )
    return studio_export(payload, db)


# ---------------------------------------------------------------------------
# Report Studio: one model drives the live preview and every export format.
# ---------------------------------------------------------------------------

class StudioRequest(BaseModel):
    mode: str = "executive"
    format: str = "pdf"
    scan_id: str | None = None
    targets: list[str] = Field(default_factory=list)
    start_date: str | None = None
    end_date: str | None = None
    include_resolved: bool = False
    include_info: bool = False
    include_cves: bool = True
    include_remediation: bool = True
    include_evidence: bool = True
    include_compliance: bool = True
    include_details: bool = False
    report_title: str | None = Field(default=None, max_length=160)
    prepared_for: str | None = Field(default=None, max_length=120)
    author_name: str | None = Field(default=None, max_length=120)
    company_name: str | None = Field(default=None, max_length=120)
    classification: str | None = "Confidential"
    version: str | None = Field(default="1.0", max_length=20)


class BrandingUpdate(BaseModel):
    company_name: str = Field(min_length=1, max_length=120)


def _logo_path() -> str | None:
    branding = load_report_branding()
    path = branding.get("logo_path")
    return path if path and Path(path).exists() else None


def _safe_filename(value: str) -> str:
    import re
    return re.sub(r"[^A-Za-z0-9_-]+", "_", value).strip("_")[:60] or "Report"


@router.post("/studio/preview")
def studio_preview(payload: StudioRequest, db: Session = Depends(get_db)):
    return report_studio.build_report_model(db, payload.model_dump())


@router.post("/studio/export")
def studio_export(payload: StudioRequest, db: Session = Depends(get_db)):
    model = report_studio.build_report_model(db, payload.model_dump())
    fmt = (payload.format or "pdf").lower()
    base = f"{_safe_filename(model['meta']['prepared_for'] or model['meta']['organization'])}_{model['mode'].title()}_Report_{datetime.now(timezone.utc).strftime('%Y%m%d')}"
    if fmt == "csv":
        return Response(report_studio.render_csv(model), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{base}.csv"'})
    if fmt == "json":
        return Response(report_studio.render_json(model), media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{base}.json"'})
    if fmt == "docx":
        return Response(
            report_studio.render_docx(model, _logo_path()),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="{base}.docx"'},
        )
    return Response(report_studio.render_pdf(model, _logo_path()), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{base}.pdf"'})


@router.get("/branding/logo")
def get_branding_logo():
    path = _logo_path()
    if not path:
        raise HTTPException(status_code=404, detail="No logo uploaded.")
    return FileResponse(path)


@router.delete("/branding/logo", dependencies=[Depends(require_analyst)])
def delete_branding_logo():
    path = _logo_path()
    if path:
        Path(path).unlink(missing_ok=True)
    save_report_branding(logo_path="", logo_name="")
    return {"logo_uploaded": False}


@router.put("/branding", dependencies=[Depends(require_analyst)])
def update_branding(payload: BrandingUpdate):
    branding = save_report_branding(company_name=payload.company_name.strip())
    return {"company_name": branding["company_name"], "logo_uploaded": bool(_logo_path()), "updated_at": branding.get("updated_at")}
