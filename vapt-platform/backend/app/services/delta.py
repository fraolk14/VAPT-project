"""Delta reports: what changed between two scans of the same target.

A finding is matched across scans by host + title + port + protocol + URL/path, the same identity the
finding workflow uses to carry triage forward. False positives are left out on both sides.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.scan import Scan
from app.services.finding_workflow import deletion_key

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(reversed(SEVERITY_ORDER))}


class DeltaError(Exception):
    pass


def _sev(value: str | None) -> str:
    v = (value or "info").strip().lower()
    return v if v in _RANK else "info"


def normalize_target(target: str | None) -> str:
    return (target or "").strip().lower().rstrip("/")


def finding_identity(f: Finding) -> str:
    from app.services.reporting import _finding_target

    return f"{_finding_target(f).strip().lower()}|{deletion_key(f.title, f.port, f.protocol, f.finding_metadata)}"


def _item(f: Finding) -> dict[str, Any]:
    from app.services.reporting import _finding_target

    meta = f.finding_metadata or {}
    return {"id": str(f.id), "title": f.title, "severity": _sev(f.severity), "status": f.status,
            "target": _finding_target(f), "port": f.port, "protocol": f.protocol, "service": f.service,
            "cve": f.cve_id, "cvss": f.cvss_score, "url": meta.get("url") or meta.get("affected_url"),
            "source": f.source}


def _scan_info(scan: Scan, count: int) -> dict[str, Any]:
    def iso(v: datetime | None):
        return v.isoformat() if v else None

    return {"id": str(scan.id), "name": scan.scan_name, "target": scan.target, "tool": scan.tool,
            "scan_type": scan.scan_type, "status": scan.status, "started_at": iso(scan.started_at),
            "finished_at": iso(scan.finished_at), "created_at": iso(scan.created_at), "findings": count}


def previous_scan(db: Session, scan: Scan) -> Scan | None:
    """The most recent completed scan of the same target and type that ran before this one."""
    target = normalize_target(scan.target)
    candidates = (db.query(Scan).filter(Scan.id != scan.id, Scan.scan_type == scan.scan_type,
                                        Scan.status == "completed", Scan.created_at < scan.created_at)
                  .order_by(Scan.created_at.desc()).limit(200).all())
    return next((s for s in candidates if normalize_target(s.target) == target), None)


def _by_identity(rows: list[Finding]) -> dict[str, Finding]:
    out: dict[str, Finding] = {}
    for f in rows:
        if f.status == "false_positive":
            continue
        key = finding_identity(f)
        current = out.get(key)
        if current is None or _RANK[_sev(f.severity)] > _RANK[_sev(current.severity)]:
            out[key] = f
    return out


def compare_scans(db: Session, base: Scan, current: Scan, *, allow_different_targets: bool = False) -> dict[str, Any]:
    if base.id == current.id:
        raise DeltaError("Pick two different scans.")
    if not allow_different_targets and normalize_target(base.target) != normalize_target(current.target):
        raise DeltaError(f"The scans cover different targets ({base.target} and {current.target}); "
                         "a delta only makes sense for the same target.")
    if (base.created_at and current.created_at and base.created_at > current.created_at):
        base, current = current, base  # always compare older -> newer
    before = _by_identity(db.query(Finding).filter(Finding.scan_id == base.id).all())
    after = _by_identity(db.query(Finding).filter(Finding.scan_id == current.id).all())

    new = [after[k] for k in after.keys() - before.keys()]
    fixed = [before[k] for k in before.keys() - after.keys()]
    unchanged, changed = [], []
    for key in after.keys() & before.keys():
        item = _item(after[key])
        old_sev = _sev(before[key].severity)
        if old_sev != item["severity"]:
            item["previous_severity"] = old_sev
            changed.append(item)
        unchanged.append(item)

    def order(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(items, key=lambda i: (-_RANK[i["severity"]], i["target"] or "", i["title"] or ""))

    def counts(items: list[dict[str, Any]]) -> dict[str, int]:
        return {s: sum(1 for i in items if i["severity"] == s) for s in SEVERITY_ORDER}

    new_items, fixed_items = order([_item(f) for f in new]), order([_item(f) for f in fixed])
    weight = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
    score = sum(weight[i["severity"]] for i in new_items) - sum(weight[i["severity"]] for i in fixed_items)
    trend = "worse" if score > 0 else "better" if score < 0 else "unchanged"
    warnings = []
    for label, scan in (("baseline", base), ("current", current)):
        if scan.status != "completed":
            warnings.append(f"The {label} scan is {scan.status}; its results may be incomplete.")
    return {
        "base": _scan_info(base, len(before)), "current": _scan_info(current, len(after)),
        "summary": {"new": len(new_items), "fixed": len(fixed_items), "unchanged": len(unchanged),
                    "severity_changed": len(changed), "new_by_severity": counts(new_items),
                    "fixed_by_severity": counts(fixed_items), "trend": trend},
        "new": new_items, "fixed": fixed_items, "unchanged": order(unchanged), "warnings": warnings,
    }


def delta_csv(delta: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["change", "severity", "previous_severity", "title", "target", "port", "protocol", "cve", "cvss", "url",
                "status"])
    for change in ("new", "fixed", "unchanged"):
        for i in delta[change]:
            row = [change, i["severity"], i.get("previous_severity", ""), i["title"], i["target"], i["port"],
                   i["protocol"], i.get("cve") or "", i.get("cvss") if i.get("cvss") is not None else "",
                   i.get("url") or "", i.get("status") or ""]
            # Spreadsheet formula injection: scanner text must never start a formula.
            w.writerow([f"'{v}" if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for v in row])
    return buf.getvalue()


def delta_pdf(delta: dict[str, Any], *, company_name: str = "") -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    from app.services.reporting import _styles, _table, pdf_text

    styles = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title="Delta report")
    base, cur, s = delta["base"], delta["current"], delta["summary"]
    story = [Paragraph(pdf_text(f"{company_name} Delta report".strip()), styles["cover_title"]),
             Paragraph(pdf_text(f"Target: {cur['target']}"), styles["body"]),
             Paragraph(pdf_text(f"Baseline: {base['name']} ({base['finished_at'] or base['created_at'] or '-'})"),
                       styles["body"]),
             Paragraph(pdf_text(f"Current: {cur['name']} ({cur['finished_at'] or cur['created_at'] or '-'})"),
                       styles["body"]), Spacer(1, 8)]
    for w in delta.get("warnings") or []:
        story.append(Paragraph(pdf_text(f"Note: {w}"), styles["body"]))
    trend = {"worse": "Risk increased", "better": "Risk decreased", "unchanged": "No net change"}[s["trend"]]
    story += [Spacer(1, 6), _table([["New", "Fixed", "Still open", "Severity changed", "Trend"],
                                    [s["new"], s["fixed"], s["unchanged"], s["severity_changed"], trend]],
                                   [30 * mm, 30 * mm, 30 * mm, 36 * mm, 50 * mm]), Spacer(1, 6)]
    sev_rows = [["Severity", "New", "Fixed"]] + [[sv.capitalize(), s["new_by_severity"][sv], s["fixed_by_severity"][sv]]
                                                 for sv in SEVERITY_ORDER]
    story += [_table(sev_rows, [40 * mm, 30 * mm, 30 * mm]), Spacer(1, 10)]
    for change, heading in (("new", "New findings"), ("fixed", "Fixed (no longer detected)"),
                            ("unchanged", "Still open")):
        items = delta[change]
        story.append(Paragraph(pdf_text(f"{heading} ({len(items)})"), styles["section"]))
        if not items:
            story += [Paragraph("None.", styles["body"]), Spacer(1, 6)]
            continue
        rows = [["Severity", "Finding", "Target", "Port"]]
        for i in items[:500]:
            sev = i["severity"].capitalize() + (f" (was {i['previous_severity']})" if i.get("previous_severity") else "")
            rows.append([sev, i["title"], i["target"], f"{i['port']}/{i['protocol']}"])
        story += [_table(rows, [30 * mm, 80 * mm, 50 * mm, 18 * mm]), Spacer(1, 8)]
        if len(items) > 500:
            story.append(Paragraph(f"... and {len(items) - 500} more (see the CSV export).", styles["body"]))
    doc.build(story)
    return buf.getvalue()
