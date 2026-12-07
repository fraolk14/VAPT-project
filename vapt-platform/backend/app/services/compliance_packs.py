"""Compliance packs: evaluate scan results against the technical controls of a framework.

Each control is
- fail:          open findings (low severity or above) map to it;
- accepted_risk: only findings with an approved, unexpired risk acceptance map to it;
- pass:          the kind of scan that tests it ran in the period and found nothing;
- not_tested:    no scan of that kind ran in the period;
- manual:        a process or design control that a scanner cannot judge (evidence must be attached
                 by hand).

Mappings are keyword, port and CVE based. They are a starting point for an assessor, not a
certification; every control lists the findings and scans used as evidence.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.scan import Scan

# ---------------------------------------------------------------------------------------------
# Matchers
# ---------------------------------------------------------------------------------------------
EXPOSED_PORTS = {21, 23, 69, 111, 135, 137, 139, 161, 445, 512, 513, 514, 1433, 1521, 2049, 2375, 3306, 3389, 5432,
                 5900, 5984, 6379, 9200, 11211, 27017}
CLEARTEXT_MGMT_PORTS = {21, 23, 69, 161, 512, 513, 514}

MATCHERS: dict[str, dict[str, Any]] = {
    "crypto": {"words": ["tls", "ssl", "cipher", "certificate", "hsts", "strict-transport", "cleartext", "unencrypted",
                         "plaintext", "weak hash", "md5", "sha1", "self-signed", "heartbleed", "poodle", "sweet32",
                         "logjam", "freak", "diffie-hellman", "insecure transport", "http instead of https"]},
    "patch": {"words": ["cve-", "outdated", "vulnerable version", "end of life", "end-of-life", "unsupported version",
                        "vulnerable package", "known vulnerab", "obsolete", "missing patch", "security update"],
              "cve": True},
    "injection": {"words": ["sql injection", "sqli", "xss", "cross-site scripting", "cross site scripting",
                            "command injection", "code injection", "os command", "ldap injection", "xpath injection",
                            "template injection", "ssti", "xxe", "xml external", "nosql injection", "crlf injection",
                            "header injection", "path traversal", "directory traversal", "file inclusion",
                            "open redirect", "deserializ", "remote code execution", "rce"]},
    "access": {"words": ["access control", "authorization", "authorisation", "idor", "insecure direct object",
                         "privilege escalation", "directory listing", "directory browsing", "bypass", "cors",
                         "unauthenticated access", "anonymous access", "admin interface", "exposed admin",
                         "exposed panel", "forced browsing"]},
    "auth": {"words": ["default credential", "default password", "weak password", "password", "brute force",
                       "brute-force", "authentication", "account lockout", "session", "cookie", "jwt", "mfa",
                       "root login", "anonymous login", "credential"]},
    "default_creds": {"words": ["default credential", "default password", "default account", "default login",
                                "anonymous login", "anonymous ftp", "root login", "permitrootlogin", "blank password"]},
    "misconfig": {"words": ["misconfig", "security header", "x-frame-options", "content-security-policy",
                            "x-content-type-options", "clickjacking", "debug", "stack trace", "verbose error",
                            "server banner", "version disclosure", "default page", "world-readable",
                            "permission", "insecure configuration", "hardening", "cis benchmark"]},
    "disclosure": {"words": ["information disclosure", "information leak", ".git", ".env", "backup file",
                             "source code", "internal ip", "private ip address", "sensitive data", "exposed file",
                             "phpinfo", "server-status", "directory listing", "leak"]},
    "exposed_services": {"ports": EXPOSED_PORTS,
                         "words": ["telnet", "ftp", "smb", "netbios", "rdp", "remote desktop", "vnc", "snmp", "rpcbind",
                                   "exposed database", "redis", "mongodb", "elasticsearch", "memcached", "docker api",
                                   "open port", "exposed service"]},
    "cleartext_mgmt": {"ports": CLEARTEXT_MGMT_PORTS,
                       "words": ["telnet", "ftp", "snmp", "rsh", "rlogin", "cleartext", "unencrypted",
                                 "basic authentication over http"]},
    "ssrf": {"words": ["ssrf", "server-side request forgery", "server side request forgery"]},
    "integrity": {"words": ["deserializ", "subresource integrity", "integrity check", "unsigned"]},
    "errors": {"words": ["stack trace", "verbose error", "debug mode", "error message", "exception"]},
}


def _text(f: Finding) -> str:
    meta = f.finding_metadata or {}
    parts = [f.title, f.category, f.service, f.cve_id, str(meta.get("cwe") or meta.get("cwe_id") or ""),
             (f.evidence or "")[:2000]]
    return " ".join(p for p in parts if p).lower()


def matches(matcher: str, f: Finding, text: str | None = None) -> bool:
    m = MATCHERS[matcher]
    text = text if text is not None else _text(f)
    if m.get("cve") and f.cve_id:
        return True
    if f.port in m.get("ports", ()) and (f.state or "open") == "open":
        return True
    return any(w in text for w in m.get("words", ()))


# ---------------------------------------------------------------------------------------------
# Packs
# ---------------------------------------------------------------------------------------------
@dataclass
class Control:
    id: str
    title: str
    matchers: tuple[str, ...] = ()
    tested_by: tuple[str, ...] = ("network", "web")  # scan kinds that test it; ("manual",) = not testable
    note: str = ""


@dataclass
class Pack:
    id: str
    name: str
    version: str
    description: str
    controls: list[Control] = field(default_factory=list)


NW, WEB, ANY = ("network",), ("web",), ("network", "web")
MANUAL = ("manual",)
PROCESS = ("process",)

PACKS: dict[str, Pack] = {p.id: p for p in [
    Pack("pci-dss-4.0", "PCI DSS", "4.0.1", "Technical requirements a vulnerability assessment can evidence.", [
        Control("1.3.1", "Inbound traffic to the CDE is restricted", ("exposed_services",), NW),
        Control("1.4.2", "Inbound traffic from untrusted networks is restricted", ("exposed_services",), NW),
        Control("2.2.2", "Vendor default accounts are removed or disabled", ("default_creds",), ANY),
        Control("2.2.4", "Only necessary services, protocols and functions are enabled", ("exposed_services",), NW),
        Control("2.2.7", "Non-console administrative access is encrypted", ("cleartext_mgmt",), NW),
        Control("4.2.1", "Strong cryptography protects data in transit over open networks", ("crypto",), ANY),
        Control("6.2.4", "Software is protected against common attacks (injection, XSS, ...)", ("injection", "ssrf"), WEB),
        Control("6.3.3", "Known security vulnerabilities are patched", ("patch",), ANY),
        Control("6.4.1", "Public-facing web applications are protected against known attacks",
                ("injection", "access", "misconfig"), WEB),
        Control("8.3.1", "User access is authenticated", ("auth",), ANY),
        Control("8.4.2", "MFA for all access into the CDE", (), MANUAL, "Check the MFA configuration of CDE systems."),
        Control("10.2.1", "Audit logs are enabled and active", (), MANUAL, "Provide log configuration evidence."),
        Control("11.3.1", "Internal vulnerability scans at least every three months", (), PROCESS + NW),
        Control("11.3.2", "External vulnerability scans at least every three months", (), PROCESS + WEB),
        Control("11.4.1", "Penetration testing methodology is defined and performed", (), MANUAL),
    ]),
    Pack("iso-27001-2022", "ISO/IEC 27001", "2022", "Annex A technological controls.", [
        Control("A.5.17", "Authentication information", ("default_creds", "auth"), ANY),
        Control("A.8.5", "Secure authentication", ("auth",), ANY),
        Control("A.8.8", "Management of technical vulnerabilities", ("patch",), ANY),
        Control("A.8.9", "Configuration management", ("misconfig", "default_creds"), ANY),
        Control("A.8.12", "Data leakage prevention", ("disclosure",), WEB),
        Control("A.8.15", "Logging", (), MANUAL),
        Control("A.8.16", "Monitoring activities", (), MANUAL),
        Control("A.8.20", "Networks security", ("exposed_services",), NW),
        Control("A.8.21", "Security of network services", ("exposed_services", "cleartext_mgmt"), NW),
        Control("A.8.24", "Use of cryptography", ("crypto",), ANY),
        Control("A.8.26", "Application security requirements", ("injection", "access"), WEB),
        Control("A.8.28", "Secure coding", ("injection", "ssrf", "errors"), WEB),
    ]),
    Pack("nist-800-53-r5", "NIST SP 800-53", "Rev. 5", "Controls that scan results can evidence.", [
        Control("AC-3", "Access enforcement", ("access",), ANY),
        Control("CM-6", "Configuration settings", ("misconfig",), ANY),
        Control("CM-7", "Least functionality", ("exposed_services",), NW),
        Control("IA-2", "Identification and authentication", ("auth",), ANY),
        Control("IA-5", "Authenticator management", ("default_creds",), ANY),
        Control("RA-5", "Vulnerability monitoring and scanning", (), PROCESS + ANY),
        Control("SC-7", "Boundary protection", ("exposed_services",), NW),
        Control("SC-8", "Transmission confidentiality and integrity", ("crypto", "cleartext_mgmt"), ANY),
        Control("SC-13", "Cryptographic protection", ("crypto",), ANY),
        Control("SI-2", "Flaw remediation", ("patch",), ANY),
        Control("SI-10", "Information input validation", ("injection",), WEB),
        Control("SI-11", "Error handling", ("errors",), WEB),
        Control("AU-2", "Event logging", (), MANUAL),
    ]),
    Pack("cis-controls-v8", "CIS Critical Security Controls", "8.1", "Safeguards that scan results can evidence.", [
        Control("3.10", "Encrypt sensitive data in transit", ("crypto",), ANY),
        Control("4.1", "Establish and maintain a secure configuration process", ("misconfig",), ANY),
        Control("4.7", "Manage default accounts on enterprise assets and software", ("default_creds",), ANY),
        Control("4.8", "Uninstall or disable unnecessary services", ("exposed_services",), NW),
        Control("5.2", "Use unique passwords", ("default_creds",), ANY),
        Control("7.1", "Establish and maintain a vulnerability management process", (), MANUAL),
        Control("7.5", "Perform automated vulnerability scans of internal assets", (), PROCESS + NW),
        Control("7.6", "Perform automated vulnerability scans of externally exposed assets", (), PROCESS + WEB),
        Control("7.7", "Remediate detected vulnerabilities", ("patch",), ANY),
        Control("12.3", "Securely manage network infrastructure", ("cleartext_mgmt",), NW),
        Control("16.12", "Implement code-level security checks", ("injection", "ssrf"), WEB),
    ]),
    Pack("owasp-top10-2021", "OWASP Top 10", "2021", "Web application risks.", [
        Control("A01", "Broken access control", ("access",), WEB),
        Control("A02", "Cryptographic failures", ("crypto",), WEB),
        Control("A03", "Injection", ("injection",), WEB),
        Control("A04", "Insecure design", (), MANUAL, "Requires threat modelling and design review."),
        Control("A05", "Security misconfiguration", ("misconfig", "disclosure"), WEB),
        Control("A06", "Vulnerable and outdated components", ("patch",), WEB),
        Control("A07", "Identification and authentication failures", ("auth",), WEB),
        Control("A08", "Software and data integrity failures", ("integrity",), WEB),
        Control("A09", "Security logging and monitoring failures", (), MANUAL),
        Control("A10", "Server-side request forgery", ("ssrf",), WEB),
    ]),
]}

PACK_IDS = tuple(PACKS)
FAILING_STATUSES = {"open", "in_progress"}
SEV_ORDER = ("critical", "high", "medium", "low", "info")


def list_packs() -> list[dict[str, Any]]:
    return [{"id": p.id, "name": p.name, "version": p.version, "description": p.description,
             "controls": len(p.controls)} for p in PACKS.values()]


def _sev(v: str | None) -> str:
    v = (v or "info").lower()
    return v if v in SEV_ORDER else "info"


def _scan_kinds(scan: Scan) -> set[str]:
    kinds = set()
    t = (scan.scan_type or "").lower()
    if t in {"network", "web", "mobile"}:
        kinds.add(t)
    elif scan.tool == "openvas":
        kinds.add("network")
    elif scan.tool == "zap":
        kinds.add("web")
    meta = scan.engine_metadata or {}
    if meta.get("credential_ids") or meta.get("auth_profile_id"):
        kinds.add("authenticated")
    return kinds


def _target_key(value: str) -> str:
    """A URL filter matches by host, so https://shop.example.com also covers findings on shop.example.com."""
    v = value.strip().lower().rstrip("/")
    if "://" in v:
        from urllib.parse import urlparse

        v = urlparse(v).hostname or v
    return v


def _target_ok(value: str | None, targets: set[str]) -> bool:
    if not targets:
        return True
    v = (value or "").strip().lower().rstrip("/")
    return any(t in v for t in targets)


def evaluate(db: Session, pack_id: str, *, days: int = 90, targets: Iterable[str] | None = None,
             now: datetime | None = None) -> dict[str, Any]:
    pack = PACKS.get(pack_id)
    if pack is None:
        raise KeyError(pack_id)
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    wanted = {_target_key(t) for t in (targets or []) if t and t.strip()}
    scans = [s for s in db.query(Scan).filter(Scan.status == "completed").all()
             if _aware(s.finished_at or s.created_at) and _aware(s.finished_at or s.created_at) >= since
             and _target_ok(s.target, wanted)]
    kinds_run: dict[str, list[Scan]] = {}
    for s in scans:
        for k in _scan_kinds(s):
            kinds_run.setdefault(k, []).append(s)

    from app.services.reporting import _finding_target

    # Open findings count wherever they came from: an issue stays open until a later scan clears it.
    findings = [f for f in db.query(Finding).filter(Finding.status.in_(FAILING_STATUSES | {"risk_accepted"})).all()
                if _target_ok(_finding_target(f), wanted)]
    texts = {f.id: _text(f) for f in findings}

    controls_out = []
    counts = {"pass": 0, "fail": 0, "accepted_risk": 0, "not_tested": 0, "manual": 0}
    for c in pack.controls:
        kinds = [k for k in c.tested_by if k not in {"process", "manual"}]
        if "manual" in c.tested_by:
            status, mapped, evidence = "manual", [], []
        else:
            evidence = [s for k in kinds for s in kinds_run.get(k, [])]
            mapped = [f for f in findings if c.matchers and any(matches(m, f, texts[f.id]) for m in c.matchers)
                      and _sev(f.severity) != "info"]
            if "process" in c.tested_by:
                # Scan-cadence control: met when such scans ran and no critical/high finding is still open.
                mapped = [f for f in findings if f.status in FAILING_STATUSES and _sev(f.severity) in {"critical", "high"}
                          and (not kinds or any(k in _finding_kinds(f) for k in kinds))]
            open_ = [f for f in mapped if f.status in FAILING_STATUSES]
            if open_:
                status = "fail"
            elif mapped:
                status = "accepted_risk"
            elif evidence:
                status = "pass"
            else:
                status = "not_tested"
        counts[status] += 1
        controls_out.append({
            "id": c.id, "title": c.title, "status": status, "note": c.note or None,
            "tested_by": [k for k in c.tested_by],
            "findings": [_finding_ref(f) for f in sorted(mapped, key=lambda f: SEV_ORDER.index(_sev(f.severity)))[:200]],
            "finding_count": len(mapped), "evidence_scans": len(evidence),
            "last_evidence_at": max((_aware(s.finished_at or s.created_at) for s in evidence), default=None),
        })
    for c in controls_out:
        c["last_evidence_at"] = c["last_evidence_at"].isoformat() if c["last_evidence_at"] else None
    testable = counts["pass"] + counts["fail"] + counts["accepted_risk"]
    score = round(100 * (counts["pass"] + counts["accepted_risk"]) / testable) if testable else None
    return {
        "pack": {"id": pack.id, "name": pack.name, "version": pack.version, "description": pack.description},
        "generated_at": now.isoformat(), "window_days": days, "targets": sorted(wanted),
        "scans": [{"id": str(s.id), "name": s.scan_name, "target": s.target, "kinds": sorted(_scan_kinds(s)),
                   "finished_at": (s.finished_at or s.created_at).isoformat() if (s.finished_at or s.created_at) else None}
                  for s in sorted(scans, key=lambda s: _aware(s.finished_at or s.created_at), reverse=True)[:200]],
        "summary": {**counts, "controls": len(pack.controls), "score": score},
        "controls": controls_out,
        "disclaimer": "Automated mapping from scan results. It supports, and does not replace, an assessor's judgement.",
    }


def _finding_kinds(f: Finding) -> set[str]:
    cat = (f.category or "").lower()
    if cat in {"web", "application"} or (f.source or "").lower() in {"zap", "nuclei", "web"}:
        return {"web"}
    return {"network"}


def _finding_ref(f: Finding) -> dict[str, Any]:
    from app.services.reporting import _finding_target

    return {"id": str(f.id), "title": f.title, "severity": _sev(f.severity), "status": f.status,
            "target": _finding_target(f), "port": f.port, "cve": f.cve_id,
            "risk_expires_at": f.risk_expires_at.isoformat() if f.risk_expires_at else None}


def _aware(v: datetime | None) -> datetime | None:
    if v is not None and v.tzinfo is None:
        return v.replace(tzinfo=timezone.utc)
    return v


def report_csv(report: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["framework", "control", "title", "status", "findings", "evidence_scans", "last_evidence_at",
                "finding_titles"])
    p = report["pack"]
    for c in report["controls"]:
        titles = "; ".join(f"[{f['severity']}] {f['title']} ({f['target']})" for f in c["findings"][:20])
        row = [f"{p['name']} {p['version']}", c["id"], c["title"], c["status"], c["finding_count"], c["evidence_scans"],
               c["last_evidence_at"] or "", titles]
        w.writerow([f"'{v}" if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v for v in row])
    return buf.getvalue()


def report_pdf(report: dict[str, Any], *, company_name: str = "") -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    from app.services.reporting import _styles, _table, pdf_text

    styles = _styles()
    p, s = report["pack"], report["summary"]
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title=f"{p['name']} {p['version']}")
    story = [Paragraph(pdf_text(f"{company_name} {p['name']} {p['version']} assessment".strip()), styles["cover_title"]),
             Paragraph(pdf_text(f"Generated {report['generated_at'][:16].replace('T', ' ')} UTC from scans of the last "
                                f"{report['window_days']} days" + (f", targets: {', '.join(report['targets'])}"
                                                                   if report["targets"] else ".")), styles["body"]),
             Spacer(1, 8),
             _table([["Score", "Pass", "Fail", "Accepted risk", "Not tested", "Manual"],
                     [f"{s['score']}%" if s["score"] is not None else "-", s["pass"], s["fail"], s["accepted_risk"],
                      s["not_tested"], s["manual"]]], [25 * mm, 25 * mm, 25 * mm, 32 * mm, 30 * mm, 25 * mm]),
             Spacer(1, 10)]
    label = {"pass": "Pass", "fail": "Fail", "accepted_risk": "Accepted risk", "not_tested": "Not tested",
             "manual": "Manual"}
    rows = [["Control", "Title", "Status", "Evidence"]]
    for c in report["controls"]:
        if c["status"] == "fail":
            ev = f"{c['finding_count']} open finding(s)"
        elif c["status"] == "pass":
            ev = f"{c['evidence_scans']} scan(s), nothing found"
        elif c["status"] == "manual":
            ev = c.get("note") or "Manual evidence required"
        else:
            ev = "-"
        rows.append([c["id"], c["title"], label[c["status"]], ev])
    story += [_table(rows, [20 * mm, 85 * mm, 28 * mm, 45 * mm]), Spacer(1, 10)]
    for c in report["controls"]:
        if not c["findings"]:
            continue
        story.append(Paragraph(pdf_text(f"{c['id']} {c['title']}"), styles["subsection"]))
        frows = [["Severity", "Finding", "Target", "Status"]]
        for f in c["findings"][:50]:
            frows.append([f["severity"].capitalize(), f["title"], f["target"], f["status"]])
        story += [_table(frows, [22 * mm, 85 * mm, 48 * mm, 25 * mm]), Spacer(1, 6)]
    story.append(Paragraph(pdf_text(report["disclaimer"]), styles["small"]))
    doc.build(story)
    return buf.getvalue()
