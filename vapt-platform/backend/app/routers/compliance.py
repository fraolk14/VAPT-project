"""Compliance packs: framework reports built from scan results (PCI DSS, ISO 27001, NIST, CIS, OWASP)."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.services import compliance_packs as packs
from app.services.security import enforce_roles, get_current_user

router = APIRouter(prefix="/compliance", tags=["Compliance"])


@router.get("/packs")
def list_packs(current_user: User = Depends(get_current_user)):
    return packs.list_packs()


@router.get("/packs/{pack_id}/report")
def pack_report(
    pack_id: str,
    days: int = Query(default=90, ge=1, le=730),
    targets: str | None = Query(default=None, description="Comma-separated hosts, IPs or URLs"),
    format: str = Query(default="json", pattern="^(json|csv|pdf)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    if pack_id not in packs.PACKS:
        raise HTTPException(status_code=404, detail="Unknown compliance pack")
    report = packs.evaluate(db, pack_id, days=days, targets=(targets or "").split(","))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    if format == "csv":
        return PlainTextResponse(packs.report_csv(report), media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="{pack_id}-{stamp}.csv"'})
    if format == "pdf":
        from app.services.reporting import load_report_branding

        company = (load_report_branding() or {}).get("company_name") or ""
        return Response(packs.report_pdf(report, company_name=company), media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="{pack_id}-{stamp}.pdf"'})
    return report
