"""DevSecOps pipeline ingest and quality gate.

A CI job posts its security results to `/platform/devsecops/ingest/{hook_id}`, either in VAP's own
format (`{"findings": [...]}`) or as SARIF 2.1.0 (`{"runs": [...]}`, or `{"sarif": {...}}`).

- Severities are normalised to critical/high/medium/low/info (SARIF levels, common aliases and CVSS
  scores are mapped); anything else is treated as medium and reported in the warnings.
- Results are de-duplicated: within a run by fingerprint, and across runs per hook and tool. A
  finding that is still reported keeps its record (assignment, comments, tickets, risk acceptance)
  and moves to the latest run; one that is no longer reported by the same tool is resolved; a
  resolved one that comes back is reopened.
- The response carries a pass/fail gate: the run fails when an open finding is at or above
  `fail_on` (default "high"), optionally counting only new or reopened findings (`new_only`).
  Accepted risks and false positives never fail the gate.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.platform import DevSecOpsEvent, DevSecOpsHook
from app.models.scan import Scan

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_ALIASES = {
    "crit": "critical", "blocker": "critical", "severe": "high", "error": "high", "major": "high",
    "moderate": "medium", "warning": "medium", "warn": "medium", "minor": "low", "note": "low",
    "informational": "info", "information": "info", "none": "info", "negligible": "info", "unknown": "info",
}
_SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
_NEVER = {"none", "never", "off", "false"}
MAX_FINDINGS = 5000
REOPEN_WINDOW = timedelta(days=180)


class IngestError(ValueError):
    pass


def _from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def normalize_severity(value: Any, cvss: Any = None) -> tuple[str, bool]:
    """(severity, recognised). Unrecognised values become "medium"."""
    text = str(value).strip().lower() if value is not None else ""
    if text in RANK:
        return text, True
    if text in _ALIASES:
        return _ALIASES[text], True
    for candidate in (text, cvss):
        try:
            score = float(candidate)
        except (TypeError, ValueError):
            continue
        if 0 <= score <= 10:
            return _from_cvss(score), True
    return "medium", not text


def _float(value: Any) -> float | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= 10 else None


def _str(value: Any, limit: int) -> str | None:
    return str(value)[:limit] if value not in (None, "") else None


def _text(obj: Any) -> str:
    if isinstance(obj, dict):
        return str(obj.get("text") or obj.get("markdown") or "")
    return ""


def items_from_sarif(doc: dict) -> tuple[list[dict], list[str]]:
    """(items, tool names) from a SARIF 2.1.0 log."""
    items: list[dict] = []
    tools: list[str] = []
    for run in doc.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
        tool = str(driver.get("name") or "sarif")[:80]
        tools.append(tool)
        rules_list = [r for r in driver.get("rules") or [] if isinstance(r, dict)]
        rules = {r.get("id"): r for r in rules_list if r.get("id")}
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            if any(isinstance(s, dict) and s.get("status", "accepted") == "accepted" for s in res.get("suppressions") or []):
                continue
            rule = rules.get(res.get("ruleId"))
            index = res.get("ruleIndex")
            if rule is None and isinstance(index, int) and 0 <= index < len(rules_list):
                rule = rules_list[index]
            rule = rule or {}
            security = (rule.get("properties") or {}).get("security-severity")
            if security is None:
                security = (res.get("properties") or {}).get("security-severity")
            level = str(res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning").lower()
            locations = res.get("locations") or [{}]
            physical = (locations[0] or {}).get("physicalLocation") or {} if isinstance(locations[0], dict) else {}
            uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
            line = (physical.get("region") or {}).get("startLine")
            message = _text(res.get("message"))
            prints = res.get("partialFingerprints") or res.get("fingerprints") or {}
            items.append({
                "tool": tool,
                "title": (_text(rule.get("shortDescription")) or rule.get("name") or res.get("ruleId")
                          or message[:120] or "SARIF result")[:300],
                "rule_id": res.get("ruleId") or rule.get("id"),
                "severity": security if security is not None else _SARIF_LEVEL.get(level, level),
                "location": f"{uri}:{line}" if uri and line else uri,
                "evidence": message,
                "remediation": _text(rule.get("help")) or _text(rule.get("fullDescription")) or None,
                "help_uri": rule.get("helpUri"),
                "category": "sast",
                "fingerprint": next(iter(prints.values()), None) if isinstance(prints, dict) else None,
            })
    return items, tools


def _location(item: dict) -> str:
    where = item.get("location") or item.get("file") or item.get("path") or item.get("url") \
        or item.get("component") or item.get("package") or ""
    line = item.get("line")
    where = str(where)
    return f"{where}:{line}" if where and line and f":{line}" not in where else where


def fingerprint(item: dict) -> str:
    basis = [str(item.get("tool") or "").lower(), str(item.get("rule_id") or item.get("title") or "").strip().lower()]
    given = item.get("fingerprint")
    if given:
        basis.append(f"fp:{given}")
    else:
        basis += [str(item.get("location") or "").strip().lower(), str(item.get("cve_id") or "").upper(),
                  str(item.get("port") or 0)]
    return hashlib.sha256("|".join(basis).encode("utf-8")).hexdigest()[:40]


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _suppressed(f: Finding, now: datetime) -> bool:
    if f.status == "false_positive":
        return True
    if f.status == "risk_accepted":
        return f.risk_expires_at is None or _aware(f.risk_expires_at) > now
    return False


def _previous(db: Session, hook: DevSecOpsHook, tools: list[str], now: datetime) -> dict[str, Finding]:
    """This hook's earlier findings from these tools, by fingerprint (open ones win over resolved)."""
    rows = (db.query(Finding).join(Scan, Finding.scan_id == Scan.id)
            .filter(Scan.scan_type == "pipeline", Scan.target == hook.target_url, Finding.source.in_(tools))
            .filter(or_(Finding.status != "resolved", Finding.resolved_at.is_(None),
                        Finding.resolved_at >= now - REOPEN_WINDOW))
            .order_by(Finding.detected_at.asc())
            .all())
    out: dict[str, Finding] = {}
    for f in rows:
        meta = f.finding_metadata or {}
        fp = meta.get("fingerprint")
        if meta.get("hook_id") != str(hook.id) or not fp:
            continue
        held = out.get(fp)
        if held is not None and held.status != "resolved" and f.status == "resolved":
            continue
        out[fp] = f
    return out


def _gate_config(hook: DevSecOpsHook, payload: dict) -> tuple[str, bool]:
    asked = payload.get("gate") if isinstance(payload.get("gate"), dict) else {}
    meta = hook.metadata_json or {}
    fail_on = str(asked.get("fail_on") or meta.get("fail_on") or "high").strip().lower()
    if fail_on not in _NEVER:
        fail_on, ok = normalize_severity(fail_on)
        if not ok:
            raise IngestError("gate.fail_on must be critical, high, medium, low, info or none.")
    else:
        fail_on = "none"
    new_only = bool(asked.get("new_only", meta.get("gate_new_only", False)))
    return fail_on, new_only


def ingest(db: Session, hook: DevSecOpsHook, payload: dict) -> DevSecOpsEvent:
    if not isinstance(payload, dict):
        raise IngestError("The body must be a JSON object.")
    now = datetime.now(timezone.utc)
    warnings: list[str] = []
    fail_on, new_only = _gate_config(hook, payload)

    sarif = payload.get("sarif") if isinstance(payload.get("sarif"), dict) else payload
    if isinstance(sarif.get("runs"), list):
        fmt = "sarif"
        try:
            raw_items, tools = items_from_sarif(sarif)
        except (AttributeError, TypeError, KeyError, IndexError) as exc:
            raise IngestError(f"The SARIF log is malformed ({type(exc).__name__}).") from exc
    else:
        fmt = "vap"
        raw = payload.get("findings", [])
        if not isinstance(raw, list):
            raise IngestError("'findings' must be a list (or send a SARIF log).")
        default_tool = str(payload.get("tool") or hook.provider)[:80]
        raw_items = [dict(i, tool=str(i.get("tool") or default_tool)[:80]) for i in raw if isinstance(i, dict)]
        if len(raw_items) != len(raw):
            warnings.append(f"{len(raw) - len(raw_items)} entr(ies) in 'findings' were not objects and were skipped.")
        tools = [default_tool]
    if len(raw_items) > MAX_FINDINGS:
        warnings.append(f"Only the first {MAX_FINDINGS} of {len(raw_items)} results were processed.")
        raw_items = raw_items[:MAX_FINDINGS]
    tools = sorted(set(tools) | {i["tool"] for i in raw_items})

    current: dict[str, dict] = {}
    unknown = 0
    for item in raw_items:
        sev, ok = normalize_severity(item.get("severity"), item.get("cvss_score"))
        unknown += 0 if ok else 1
        item["severity"] = sev
        item["location"] = _location(item)
        fp = fingerprint(item)
        held = current.get(fp)
        if held is None:
            item["occurrences"] = 1
            current[fp] = item
        else:
            held["occurrences"] += 1
            if RANK[sev] > RANK[held["severity"]]:
                held["severity"] = sev
    if unknown:
        warnings.append(f"{unknown} result(s) had an unrecognised severity and were treated as medium.")
    merged = len(raw_items) - len(current)

    pipeline = payload.get("pipeline") if isinstance(payload.get("pipeline"), dict) else {}
    scan = Scan(
        scan_name=f"{hook.project_name} Pipeline Gate",
        scan_type="pipeline",
        tool=", ".join(tools)[:200] or hook.provider,
        status="completed",
        target=hook.target_url,
        profile="ci",
        progress="100",
        started_at=now,
        finished_at=now,
        result_summary={},
        engine_metadata={"ingestion": "devsecops-hook", "hook_id": str(hook.id), "project_name": hook.project_name,
                         "format": fmt, "tools": tools, "pipeline": pipeline},
    )
    db.add(scan)
    db.flush()

    previous = _previous(db, hook, tools, now)
    seen: list[tuple[Finding, bool]] = []  # (finding, new or reopened)
    new = existing = reopened = fixed = 0
    for fp, item in current.items():
        meta = {"hook_id": str(hook.id), "fingerprint": fp, "tool": item["tool"], "rule_id": item.get("rule_id"),
                "location": item.get("location") or None, "path": item.get("location") or None,
                "help_uri": item.get("help_uri"), "occurrences": item["occurrences"], "pipeline": pipeline,
                "last_pipeline_scan": str(scan.id)}
        meta = {k: v for k, v in meta.items() if v not in (None, "", {})}
        evidence = (str(item.get("evidence"))[:20000] if item.get("evidence") else None)
        f = previous.pop(fp, None)
        if f is not None:
            f.scan_id = scan.id
            f.last_seen = now
            f.severity = item["severity"]
            f.cvss_score = _float(item.get("cvss_score")) if _float(item.get("cvss_score")) is not None else f.cvss_score
            f.evidence = evidence or f.evidence
            f.remediation = _str(item.get("remediation"), 20000) or f.remediation
            f.finding_metadata = {**(f.finding_metadata or {}), **meta}
            if f.status == "resolved":
                f.status = "open"
                f.resolved_at = None
                f.verification_state = "failed"
                reopened += 1
                seen.append((f, True))
            else:
                existing += 1
                seen.append((f, False))
            continue
        try:
            port = int(item.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        f = Finding(
            scan_id=scan.id,
            title=str(item.get("title") or "Pipeline security finding")[:300],
            category=str(item.get("category") or "pipeline")[:80],
            source=item["tool"],
            status="open",
            port=port,
            protocol=str(item.get("protocol") or "pipeline")[:40],
            service=str(item.get("service") or "ci")[:80],
            state="open",
            cve_id=_str(item.get("cve_id"), 40),
            cvss_score=_float(item.get("cvss_score")),
            severity=item["severity"],
            confidence=0.75,
            evidence=evidence,
            remediation=_str(item.get("remediation"), 20000),
            compliance_map=item.get("compliance_map") if isinstance(item.get("compliance_map"), list) else ["OWASP ASVS"],
            finding_metadata=meta,
            last_seen=now,
        )
        db.add(f)
        new += 1
        seen.append((f, True))
    for f in previous.values():
        if f.status != "resolved":
            f.status = "resolved"
            f.resolved_at = now
            f.verification_state = "verified"
            f.finding_metadata = {**(f.finding_metadata or {}), "resolved_by_pipeline_scan": str(scan.id)}
            fixed += 1

    active = [(f, fresh) for f, fresh in seen if not _suppressed(f, now)]
    blocking = [] if fail_on == "none" else [
        f for f, fresh in active if RANK.get(f.severity or "medium", 2) >= RANK[fail_on] and (fresh or not new_only)]
    blocking.sort(key=lambda f: -RANK.get(f.severity or "medium", 2))
    by_severity = {s: 0 for s in SEVERITIES}
    for f, _fresh in active:
        by_severity[f.severity if f.severity in by_severity else "medium"] += 1
    gate = {
        "passed": not blocking,
        "fail_on": fail_on,
        "new_only": new_only,
        "blocking": len(blocking),
        "open_by_severity": by_severity,
        "new": new,
        "reopened": reopened,
        "still_open": existing,
        "fixed": fixed,
        "suppressed": len(seen) - len(active),
        "duplicates_merged": merged,
        "warnings": warnings,
        "blocking_findings": [
            {"title": f.title, "severity": f.severity, "tool": f.source,
             "location": (f.finding_metadata or {}).get("location")} for f in blocking[:25]],
    }
    scan.result_summary = {"ingested_findings": len(current), "provider": hook.provider,
                           **{k: v for k, v in gate.items() if k != "blocking_findings"}}
    verdict = "passed" if gate["passed"] else f"FAILED ({len(blocking)} at or above {fail_on})"
    event = DevSecOpsEvent(
        hook_id=hook.id,
        event_type=str(payload.get("event_type") or "pipeline_scan")[:80],
        provider=hook.provider,
        status="passed" if gate["passed"] else "failed",
        summary=(f"{hook.project_name}: gate {verdict}. {new} new, {reopened} reopened, {existing} still open, "
                 f"{fixed} fixed."),
        payload={"format": fmt, "tools": tools, "received": len(raw_items), "pipeline": pipeline,
                 "scan_id": str(scan.id), "gate": gate},
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event
