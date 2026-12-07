"""Outbound connectors.

Ticketing
- jira:        creates an issue per finding (REST API v2: Jira Cloud with e-mail + API token, or
               Jira Server/Data Center with a personal access token) and follows its status.
- servicenow:  creates a record in a table (incident by default) through the Table API.

SIEM forwarding
- splunk_hec:  HTTP Event Collector, one JSON event per platform event.
- syslog:      RFC 5424 over UDP, TCP or TLS, with a CEF or JSON payload.

Platform events (new findings, finding status changes, finished scans and audit log entries) are
collected from committed database transactions, so every code path that creates a finding is
covered. They are delivered by one background thread; when a SIEM is unreachable they wait in a
bounded per-connector backlog and are retried with backoff. Older history can be re-sent with
`backfill`.
"""
from __future__ import annotations

import collections
import json
import logging
import os
import queue
import re
import socket
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlparse

import requests
from sqlalchemy import event as sa_event
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.orm import Session

from app.models.connector import Connector, FindingTicket
from app.models.finding import AuditLog, Finding
from app.models.scan import Scan
from app.services.crypto import decrypt_secret

logger = logging.getLogger(__name__)

TICKETING = ("jira", "servicenow")
SIEM = ("splunk_hec", "syslog")
KINDS = TICKETING + SIEM
SIEM_EVENTS = ("finding.new", "finding.status", "scan.finished", "audit")
DEFAULT_SIEM_EVENTS = ["finding.new", "finding.status", "scan.finished"]
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
TERMINAL_SCAN_STATES = {"completed", "failed", "cancelled"}
HTTP_TIMEOUT = 20
FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "").strip().rstrip("/")
PRODUCT_VERSION = os.getenv("APP_VERSION", "1.0")
SYSLOG_FACILITIES = {"user": 1, "daemon": 3, "auth": 4, "authpriv": 10, **{f"local{i}": 16 + i for i in range(8)}}


class ConnectorError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def norm_severity(value: str | None) -> str:
    v = (value or "info").strip().lower()
    if v in {"informational", "none", ""}:
        return "info"
    return v if v in SEVERITY_RANK else "info"


# ---------------------------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------------------------
def _url(value: Any, label: str) -> str:
    value = str(value or "").strip().rstrip("/")
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConnectorError(f"{label} must be a full http:// or https:// address.")
    if parsed.username or parsed.password:
        raise ConnectorError(f"Put credentials in the secret field, not in the {label.lower()}.")
    return value


def _bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _events(value: Any) -> list[str]:
    items = value if isinstance(value, list) else DEFAULT_SIEM_EVENTS
    chosen = [e for e in SIEM_EVENTS if e in items]
    if not chosen:
        raise ConnectorError(f"Choose at least one event type: {', '.join(SIEM_EVENTS)}.")
    return chosen


def validate_config(kind: str, config: dict[str, Any] | None, *, has_secret: bool) -> dict[str, Any]:
    """Normalise a connector's settings. Raises ConnectorError with a message for the user."""
    c = dict(config or {})
    if kind not in KINDS:
        raise ConnectorError(f"Unknown connector type '{kind}'.")
    out: dict[str, Any] = {}
    if kind == "jira":
        out["base_url"] = _url(c.get("base_url"), "Jira address")
        key = str(c.get("project_key") or "").strip().upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,19}", key):
            raise ConnectorError("Enter the Jira project key (for example SEC).")
        out["project_key"] = key
        out["issue_type"] = str(c.get("issue_type") or "Bug").strip()[:60]
        out["username"] = str(c.get("username") or "").strip()[:200] or None  # empty = bearer (PAT)
        out["labels"] = [re.sub(r"\s+", "-", str(x).strip())[:50] for x in (c.get("labels") or []) if str(x).strip()][:10]
        pmap = c.get("priority_map") or {}
        out["priority_map"] = {norm_severity(k): str(v).strip()[:40] for k, v in pmap.items() if str(v).strip()} \
            if isinstance(pmap, dict) else {}
        out["done_resolves"] = _bool(c.get("done_resolves"), False)
        out["verify_tls"] = _bool(c.get("verify_tls"), True)
    elif kind == "servicenow":
        out["instance_url"] = _url(c.get("instance_url"), "ServiceNow address")
        table = str(c.get("table") or "incident").strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", table):
            raise ConnectorError("The table name may only contain letters, digits and underscores.")
        out["table"] = table
        out["username"] = str(c.get("username") or "").strip()[:200]
        if not out["username"]:
            raise ConnectorError("Enter the ServiceNow user name.")
        out["assignment_group"] = str(c.get("assignment_group") or "").strip()[:120] or None
        out["category"] = str(c.get("category") or "").strip()[:80] or None
        out["done_resolves"] = _bool(c.get("done_resolves"), False)
        out["verify_tls"] = _bool(c.get("verify_tls"), True)
    elif kind == "splunk_hec":
        out["url"] = _url(c.get("url"), "HEC address")
        out["index"] = str(c.get("index") or "").strip()[:80] or None
        out["sourcetype"] = str(c.get("sourcetype") or "vapt:event").strip()[:80]
        out["verify_tls"] = _bool(c.get("verify_tls"), True)
        out["events"] = _events(c.get("events"))
        out["min_severity"] = norm_severity(c.get("min_severity") or "low")
    elif kind == "syslog":
        host = str(c.get("host") or "").strip()
        if not host or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,253}", host):
            raise ConnectorError("Enter the syslog server's host name or IP address.")
        out["host"] = host.strip("[]")
        protocol = str(c.get("protocol") or "udp").strip().lower()
        if protocol not in {"udp", "tcp", "tls"}:
            raise ConnectorError("Protocol must be udp, tcp or tls.")
        out["protocol"] = protocol
        try:
            port = int(c.get("port") or (6514 if protocol == "tls" else 514))
        except (TypeError, ValueError) as exc:
            raise ConnectorError("The port must be a number.") from exc
        if not 1 <= port <= 65535:
            raise ConnectorError("The port must be between 1 and 65535.")
        out["port"] = port
        fmt = str(c.get("format") or "cef").strip().lower()
        if fmt not in {"cef", "json"}:
            raise ConnectorError("Format must be cef or json.")
        out["format"] = fmt
        framing = str(c.get("framing") or "lf").strip().lower()
        out["framing"] = framing if framing in {"lf", "octet"} else "lf"
        facility = str(c.get("facility") or "local0").strip().lower()
        if facility not in SYSLOG_FACILITIES:
            raise ConnectorError(f"Facility must be one of {', '.join(SYSLOG_FACILITIES)}.")
        out["facility"] = facility
        out["verify_tls"] = _bool(c.get("verify_tls"), True)
        ca_pem = str(c.get("ca_pem") or "").strip()
        if ca_pem and "BEGIN CERTIFICATE" not in ca_pem:
            raise ConnectorError("The CA certificate must be in PEM format.")
        out["ca_pem"] = ca_pem or None
        out["events"] = _events(c.get("events"))
        out["min_severity"] = norm_severity(c.get("min_severity") or "low")
    if kind in {"jira", "servicenow", "splunk_hec"} and not has_secret:
        label = {"jira": "API token", "servicenow": "password", "splunk_hec": "HEC token"}[kind]
        raise ConnectorError(f"Enter the {label}.")
    return out


def public_view(connector: Connector) -> dict[str, Any]:
    return {
        "id": str(connector.id), "name": connector.name, "kind": connector.kind, "enabled": connector.enabled,
        "config": dict(connector.config or {}), "has_secret": bool(connector.secret),
        "category": "ticketing" if connector.kind in TICKETING else "siem",
        "created_by": connector.created_by,
        "created_at": connector.created_at.isoformat() if connector.created_at else None,
        "last_status": connector.last_status, "last_message": connector.last_message,
        "last_activity_at": connector.last_activity_at.isoformat() if connector.last_activity_at else None,
    }


def _record(connector: Connector, ok: bool, message: str) -> None:
    connector.last_status = "ok" if ok else "error"
    connector.last_message = (message or "")[:1000]
    connector.last_activity_at = _now()


# ---------------------------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------------------------
def _http(method: str, url: str, *, verify: bool, **kwargs) -> requests.Response:
    if not verify:
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        return requests.request(method, url, timeout=HTTP_TIMEOUT, verify=verify, allow_redirects=False, **kwargs)
    except requests.exceptions.SSLError as exc:
        raise ConnectorError(f"TLS error talking to {urlparse(url).hostname}: check the certificate "
                             f"(or turn off certificate checks for a private CA). {exc}") from exc
    except requests.RequestException as exc:
        raise ConnectorError(f"Could not reach {urlparse(url).hostname}: {exc}") from exc


def _fail(resp: requests.Response, what: str) -> ConnectorError:
    detail = ""
    try:
        body = resp.json()
        if isinstance(body, dict):
            msgs = body.get("errorMessages") or []
            errs = body.get("errors") or {}
            if isinstance(errs, dict):
                msgs += [f"{k}: {v}" for k, v in errs.items()]
            err = body.get("error")
            if isinstance(err, dict):
                msgs.append(str(err.get("message") or err.get("detail") or ""))
            elif err:
                msgs.append(str(err))
            if body.get("text"):
                msgs.append(str(body["text"]))
            detail = "; ".join(m for m in msgs if m)
    except ValueError:
        detail = (resp.text or "")[:200]
    hint = {401: " (check the user name and token)", 403: " (the account lacks permission)",
            404: " (check the address, project or table)"}.get(resp.status_code, "")
    if 300 <= resp.status_code < 400:
        hint = f" (redirected to {resp.headers.get('Location', '?')}: use the final address)"
    return ConnectorError(f"{what} failed: HTTP {resp.status_code}{hint}" + (f" - {detail[:300]}" if detail else ""))


def _jira_kwargs(connector: Connector) -> dict[str, Any]:
    cfg = connector.config or {}
    token = decrypt_secret(connector.secret) or ""
    headers = {"Accept": "application/json"}
    if cfg.get("username"):
        return {"auth": (cfg["username"], token), "headers": headers}
    headers["Authorization"] = f"Bearer {token}"
    return {"headers": headers}


def _snow_kwargs(connector: Connector) -> dict[str, Any]:
    cfg = connector.config or {}
    return {"auth": (cfg.get("username") or "", decrypt_secret(connector.secret) or ""),
            "headers": {"Accept": "application/json"}}


# ---------------------------------------------------------------------------------------------
# Ticketing
# ---------------------------------------------------------------------------------------------
def finding_brief(finding: Finding) -> dict[str, Any]:
    from app.services.reporting import _finding_target

    meta = finding.finding_metadata or {}
    link = f"{FRONTEND_BASE_URL}/findings?id={finding.id}" if FRONTEND_BASE_URL else None
    return {
        "id": str(finding.id), "title": (finding.title or "Finding").strip(), "severity": norm_severity(finding.severity),
        "status": finding.status, "cvss": finding.cvss_score, "cve": finding.cve_id, "target": _finding_target(finding),
        "port": finding.port, "protocol": finding.protocol, "service": finding.service, "source": finding.source,
        "url": meta.get("url") or meta.get("affected_url"),
        "evidence": (finding.evidence or "")[:4000], "remediation": (finding.remediation or "")[:4000],
        "detected_at": finding.detected_at.isoformat() if finding.detected_at else None, "link": link,
    }


def _one_line(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _jira_text(text: str) -> str:
    # Scanner text goes inside {noformat}; strip anything that could close the block early.
    return (text or "").replace("{noformat}", "{ noformat }")


def _jira_description(b: dict[str, Any]) -> str:
    sev = b["severity"].capitalize() + (f" (CVSS {b['cvss']})" if b.get("cvss") is not None else "")
    lines = [f"*Severity:* {sev}", f"*Target:* {_one_line(b['target'])}",
             f"*Port:* {b['port']}/{b['protocol']}" + (f" ({_one_line(b['service'])})" if b.get("service") else "")]
    if b.get("url"):
        lines.append(f"*URL:* {{noformat}}{_jira_text(_one_line(b['url']))}{{noformat}}")
    if b.get("cve"):
        lines.append(f"*CVE:* {_one_line(b['cve'])}")
    lines.append(f"*Detected:* {b.get('detected_at') or '-'} by {b.get('source') or 'scanner'}")
    if b.get("evidence"):
        lines += ["", "h4. Evidence", "{noformat}", _jira_text(b["evidence"]), "{noformat}"]
    if b.get("remediation"):
        lines += ["", "h4. Remediation", "{noformat}", _jira_text(b["remediation"]), "{noformat}"]
    if b.get("link"):
        lines += ["", f"[Open the finding in the VAPT platform|{b['link']}]"]
    lines += ["", f"_VAPT finding id: {b['id']}_"]
    return "\n".join(lines)


def _plain_description(b: dict[str, Any]) -> str:
    sev = b["severity"].capitalize() + (f" (CVSS {b['cvss']})" if b.get("cvss") is not None else "")
    lines = [f"Severity: {sev}", f"Target: {_one_line(b['target'])}", f"Port: {b['port']}/{b['protocol']}"]
    if b.get("url"):
        lines.append(f"URL: {_one_line(b['url'])}")
    if b.get("cve"):
        lines.append(f"CVE: {b['cve']}")
    lines.append(f"Detected: {b.get('detected_at') or '-'} by {b.get('source') or 'scanner'}")
    if b.get("evidence"):
        lines += ["", "Evidence:", b["evidence"]]
    if b.get("remediation"):
        lines += ["", "Remediation:", b["remediation"]]
    if b.get("link"):
        lines += ["", f"Open in the VAPT platform: {b['link']}"]
    lines += ["", f"VAPT finding id: {b['id']}"]
    return "\n".join(lines)


def ticket_summary(b: dict[str, Any]) -> str:
    return _one_line(f"[{b['severity'].upper()}] {b['title']} on {b['target']}")[:250]


SNOW_IMPACT_URGENCY = {"critical": ("1", "1"), "high": ("1", "2"), "medium": ("2", "2"), "low": ("2", "3"),
                       "info": ("3", "3")}
SNOW_DONE_STATES = {"6", "7", "8", "resolved", "closed", "canceled", "cancelled", "closed complete",
                    "closed incomplete", "closed skipped"}


def create_ticket(db: Session, connector: Connector, finding: Finding, *, actor: str) -> tuple[FindingTicket, bool]:
    """Open a ticket for the finding. Returns (ticket, created); an existing ticket is returned as is."""
    if connector.kind not in TICKETING:
        raise ConnectorError("This connector does not create tickets.")
    if not connector.enabled:
        raise ConnectorError("This connector is turned off.")
    existing = db.query(FindingTicket).filter(FindingTicket.finding_id == finding.id,
                                              FindingTicket.connector_id == connector.id).first()
    if existing:
        return existing, False
    cfg = connector.config or {}
    b = finding_brief(finding)
    try:
        if connector.kind == "jira":
            base = cfg["base_url"]
            fields: dict[str, Any] = {
                "project": {"key": cfg["project_key"]}, "summary": ticket_summary(b),
                "issuetype": {"name": cfg.get("issue_type") or "Bug"}, "description": _jira_description(b),
                "labels": list(dict.fromkeys(["vapt", f"severity-{b['severity']}", *(cfg.get("labels") or [])])),
            }
            priority = (cfg.get("priority_map") or {}).get(b["severity"])
            if priority:
                fields["priority"] = {"name": priority}
            resp = _http("POST", f"{base}/rest/api/2/issue", verify=cfg.get("verify_tls", True),
                         json={"fields": fields}, **_jira_kwargs(connector))
            if resp.status_code not in (200, 201):
                raise _fail(resp, "Creating the Jira issue")
            data = resp.json()
            ticket = FindingTicket(finding_id=finding.id, connector_id=connector.id, system="jira",
                                   external_id=str(data.get("id") or data.get("key")), external_key=str(data["key"]),
                                   external_url=f"{base}/browse/{data['key']}", external_status="Open")
        else:
            base, table = cfg["instance_url"], cfg.get("table") or "incident"
            impact, urgency = SNOW_IMPACT_URGENCY[b["severity"]]
            body: dict[str, Any] = {
                "short_description": ticket_summary(b), "description": _plain_description(b),
                "impact": impact, "urgency": urgency, "correlation_id": f"vapt:{finding.id}",
                "correlation_display": "VAPT Platform",
            }
            if cfg.get("assignment_group"):
                body["assignment_group"] = cfg["assignment_group"]
            if cfg.get("category"):
                body["category"] = cfg["category"]
            resp = _http("POST", f"{base}/api/now/table/{table}", verify=cfg.get("verify_tls", True), json=body,
                         **_snow_kwargs(connector))
            if resp.status_code not in (200, 201):
                raise _fail(resp, "Creating the ServiceNow record")
            result = (resp.json() or {}).get("result") or {}
            sys_id = str(result.get("sys_id") or "")
            if not sys_id:
                raise ConnectorError("ServiceNow did not return the new record's sys_id.")
            number = str(result.get("number") or sys_id)
            ticket = FindingTicket(finding_id=finding.id, connector_id=connector.id, system="servicenow",
                                   external_id=sys_id, external_key=number,
                                   external_url=f"{base}/nav_to.do?uri={quote(f'{table}.do?sys_id={sys_id}', safe='')}",
                                   external_status="New")
    except (ConnectorError, KeyError, ValueError) as exc:
        message = str(exc) if isinstance(exc, ConnectorError) else f"Unexpected response: {exc}"
        _record(connector, False, message)
        db.add(AuditLog(actor=actor, action="ticket.create", resource_type="finding", resource_id=str(finding.id),
                        outcome="failure", details={"connector": connector.name, "error": message[:500]}))
        db.commit()
        raise ConnectorError(message) from exc
    ticket.tenant_id = finding.tenant_id or "default"
    ticket.created_by = actor
    ticket.last_synced_at = _now()
    db.add(ticket)
    _record(connector, True, f"Created {ticket.external_key}")
    db.add(AuditLog(actor=actor, action="ticket.create", resource_type="finding", resource_id=str(finding.id),
                    details={"connector": connector.name, "system": ticket.system, "key": ticket.external_key}))
    db.commit()
    return ticket, True


def _fetch_status(connector: Connector, ticket: FindingTicket) -> tuple[str, bool]:
    cfg = connector.config or {}
    if connector.kind == "jira":
        resp = _http("GET", f"{cfg['base_url']}/rest/api/2/issue/{quote(ticket.external_id, safe='')}",
                     verify=cfg.get("verify_tls", True), params={"fields": "status"}, **_jira_kwargs(connector))
        if resp.status_code != 200:
            raise _fail(resp, f"Reading {ticket.external_key}")
        status = ((resp.json().get("fields") or {}).get("status") or {})
        category = (status.get("statusCategory") or {}).get("key")
        return str(status.get("name") or "?"), category == "done"
    table = cfg.get("table") or "incident"
    resp = _http("GET", f"{cfg['instance_url']}/api/now/table/{table}/{quote(ticket.external_id, safe='')}",
                 verify=cfg.get("verify_tls", True), params={"sysparm_fields": "state,number",
                                                             "sysparm_display_value": "all"},
                 **_snow_kwargs(connector))
    if resp.status_code != 200:
        raise _fail(resp, f"Reading {ticket.external_key}")
    state = ((resp.json() or {}).get("result") or {}).get("state") or {}
    value = str(state.get("value") if isinstance(state, dict) else state or "")
    label = str(state.get("display_value") if isinstance(state, dict) else state or value)
    return label or value or "?", value.lower() in SNOW_DONE_STATES or label.lower() in SNOW_DONE_STATES


def sync_ticket(db: Session, connector: Connector, ticket: FindingTicket) -> FindingTicket:
    """Refresh the ticket's status. With done_resolves on, a finished ticket resolves its open finding
    (verification stays 'pending' so the next scan confirms the fix)."""
    try:
        label, done = _fetch_status(connector, ticket)
    except ConnectorError as exc:
        ticket.sync_error = str(exc)[:500]
        ticket.last_synced_at = _now()
        return ticket
    ticket.sync_error = None
    ticket.last_synced_at = _now()
    became_done = done and not ticket.external_done
    ticket.external_status, ticket.external_done = label[:80], done
    if became_done and (connector.config or {}).get("done_resolves"):
        finding = db.get(Finding, ticket.finding_id)
        if finding is not None and finding.status in {"open", "in_progress"}:
            finding.status = "resolved"
            finding.resolved_at = _now()
            finding.verification_state = "pending"
            db.add(AuditLog(actor=f"ticket-sync:{connector.name}", action="finding.update", resource_type="finding",
                            resource_id=str(finding.id),
                            details={"status": "resolved", "reason": f"{ticket.external_key} is {label}"}))
    return ticket


def sync_open_tickets(db: Session, *, limit: int = 200) -> int:
    """Refresh tickets that are not finished yet. Returns how many were checked."""
    tickets = (db.query(FindingTicket).join(Connector, Connector.id == FindingTicket.connector_id)
               .filter(FindingTicket.external_done.is_(False), Connector.enabled.is_(True))
               .order_by(FindingTicket.last_synced_at.asc().nullsfirst()).limit(limit).all())
    connectors: dict[Any, Connector] = {}
    for t in tickets:
        c = connectors.get(t.connector_id) or db.get(Connector, t.connector_id)
        connectors[t.connector_id] = c
        sync_ticket(db, c, t)
    db.commit()
    return len(tickets)


def ticket_view(t: FindingTicket, connector_name: str | None = None) -> dict[str, Any]:
    return {"id": str(t.id), "finding_id": str(t.finding_id), "connector_id": str(t.connector_id) if t.connector_id else None,
            "connector": connector_name, "system": t.system, "key": t.external_key, "url": t.external_url,
            "status": t.external_status, "done": t.external_done, "created_by": t.created_by,
            "created_at": t.created_at.isoformat() if t.created_at else None,
            "last_synced_at": t.last_synced_at.isoformat() if t.last_synced_at else None, "sync_error": t.sync_error}


# ---------------------------------------------------------------------------------------------
# SIEM formats and transports
# ---------------------------------------------------------------------------------------------
CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}
SYSLOG_SEVERITY = {"info": 6, "low": 5, "medium": 4, "high": 3, "critical": 2}
_HOSTNAME = (socket.gethostname() or "vapt-platform").split(".")[0][:255]


def _cef_header(value: Any) -> str:
    return re.sub(r"[\r\n]+", " ", str(value if value is not None else "")).replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext(value: Any) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n"))


def format_cef(e: dict[str, Any]) -> str:
    etype = e.get("type", "event")
    sev = norm_severity(e.get("severity"))
    if etype.startswith("finding"):
        name = e.get("title") or "Finding"
    elif etype == "scan.finished":
        name = f"Scan {e.get('status', 'finished')}: {e.get('scan_name') or e.get('target') or ''}"
    elif etype == "audit":
        name = e.get("action") or "audit"
    else:
        name = e.get("message") or etype
    ext: list[tuple[str, Any]] = [("rt", int(float(e.get("epoch") or time.time()) * 1000)), ("cat", etype)]
    mapping = [("dhost", "target"), ("dpt", "port"), ("proto", "protocol"), ("app", "service"), ("request", "url"),
               ("suser", "actor"), ("act", "action"), ("outcome", "outcome"), ("externalId", "finding_id"),
               ("msg", "message")]
    for key, field in mapping:
        value = e.get(field)
        if value in (None, "") or (field == "port" and not value):
            continue
        ext.append((key, value))
    custom = [("cs1", "cve", e.get("cve")), ("cs2", "status", e.get("status")),
              ("cs3", "previousStatus", e.get("previous_status")), ("cs4", "scanId", e.get("scan_id")),
              ("cs5", "resource", f"{e.get('resource_type')}:{e.get('resource_id')}" if e.get("resource_type") else None),
              ("cs6", "tenant", e.get("tenant"))]
    for key, label, value in custom:
        if value:
            ext += [(f"{key}Label", label), (key, value)]
    if e.get("cvss") is not None:
        ext += [("cn1Label", "cvss"), ("cn1", e["cvss"])]
    header = "|".join(_cef_header(x) for x in ("CEF:0", "VAPT", "VAPT Platform", PRODUCT_VERSION, etype, name[:512],
                                                 CEF_SEVERITY[sev]))
    return header + "|" + " ".join(f"{k}={_cef_ext(v)}" for k, v in ext)


def format_syslog(e: dict[str, Any], cfg: dict[str, Any]) -> bytes:
    sev = norm_severity(e.get("severity"))
    pri = SYSLOG_FACILITIES.get(cfg.get("facility") or "local0", 16) * 8 + SYSLOG_SEVERITY[sev]
    ts = datetime.fromtimestamp(float(e.get("epoch") or time.time()), timezone.utc).isoformat(timespec="milliseconds")
    ts = ts.replace("+00:00", "Z")
    body = format_cef(e) if cfg.get("format", "cef") == "cef" else json.dumps(_public_event(e), default=str,
                                                                            separators=(",", ":"))
    msgid = re.sub(r"[^\x21-\x7e]", "", e.get("type", "event"))[:32] or "-"
    return f"<{pri}>1 {ts} {_HOSTNAME} vapt-platform - {msgid} - {body}".encode("utf-8", "replace")


def _public_event(e: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in e.items() if not k.startswith("_")}


def _send_syslog(cfg: dict[str, Any], events: list[dict[str, Any]]) -> None:
    messages = [format_syslog(e, cfg) for e in events]
    host, port, protocol = cfg["host"], int(cfg["port"]), cfg.get("protocol", "udp")
    try:
        if protocol == "udp":
            family = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
            with socket.socket(family[0], socket.SOCK_DGRAM) as sock:
                for m in messages:
                    sock.sendto(m[:65000], family[4])
            return
        raw = socket.create_connection((host, port), timeout=HTTP_TIMEOUT)
        if protocol == "tls":
            ctx = ssl.create_default_context()
            if cfg.get("ca_pem"):
                ctx.load_verify_locations(cadata=cfg["ca_pem"])
            if not cfg.get("verify_tls", True):
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)
        with raw:
            for m in messages:
                raw.sendall(f"{len(m)} ".encode() + m if cfg.get("framing") == "octet" else m + b"\n")
    except (OSError, ssl.SSLError) as exc:
        raise ConnectorError(f"Syslog delivery to {host}:{port}/{protocol} failed: {exc}") from exc


def _send_splunk(cfg: dict[str, Any], token: str, events: list[dict[str, Any]]) -> None:
    url = cfg["url"]
    if not re.search(r"/services/collector(/event)?$", urlparse(url).path):
        url = url + "/services/collector/event"
    lines = []
    for e in events:
        item: dict[str, Any] = {"time": round(float(e.get("epoch") or time.time()), 3), "host": _HOSTNAME,
                                "source": "vapt-platform", "sourcetype": cfg.get("sourcetype") or "vapt:event",
                                "event": _public_event(e)}
        if cfg.get("index"):
            item["index"] = cfg["index"]
        lines.append(json.dumps(item, default=str, separators=(",", ":")))
    resp = _http("POST", url, verify=cfg.get("verify_tls", True), data="\n".join(lines).encode(),
                 headers={"Authorization": f"Splunk {token}", "Content-Type": "application/json"})
    if resp.status_code >= 300:
        raise _fail(resp, "Sending to Splunk HEC")


def deliver(kind: str, cfg: dict[str, Any], secret: str | None, events: list[dict[str, Any]]) -> None:
    if not events:
        return
    if kind == "splunk_hec":
        for i in range(0, len(events), 200):
            _send_splunk(cfg, secret or "", events[i:i + 200])
    elif kind == "syslog":
        _send_syslog(cfg, events)
    else:
        raise ConnectorError(f"{kind} does not receive events.")


def wants(cfg: dict[str, Any], e: dict[str, Any], connector_id: str, tenant: str = "default") -> bool:
    only = e.get("_only")
    if only:
        return only == connector_id
    # A customer tenant's SIEM receives only that tenant's events; the operator's receives all.
    if tenant != "default" and (e.get("tenant") or "default") != tenant:
        return False
    if e.get("type") not in (cfg.get("events") or DEFAULT_SIEM_EVENTS):
        return False
    if str(e.get("type", "")).startswith("finding"):
        return SEVERITY_RANK[norm_severity(e.get("severity"))] >= SEVERITY_RANK[norm_severity(cfg.get("min_severity"))]
    return True


# ---------------------------------------------------------------------------------------------
# Event construction (also used for tests and backfill)
# ---------------------------------------------------------------------------------------------
def _stamp(e: dict[str, Any], when: datetime | None = None) -> dict[str, Any]:
    when = when or _now()
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    e["time"] = when.isoformat()
    e["epoch"] = when.timestamp()
    return e


def finding_event(finding: Finding, etype: str = "finding.new", previous_status: str | None = None,
                  when: datetime | None = None) -> dict[str, Any]:
    from app.services.reporting import _finding_target

    meta = finding.finding_metadata or {}
    e = {"type": etype, "severity": norm_severity(finding.severity), "finding_id": str(finding.id),
         "scan_id": str(finding.scan_id) if finding.scan_id else None, "title": finding.title,
         "target": _finding_target(finding), "port": finding.port, "protocol": finding.protocol,
         "service": finding.service, "url": meta.get("url") or meta.get("affected_url"), "cve": finding.cve_id,
         "cvss": finding.cvss_score, "status": finding.status, "source": finding.source,
         "category": finding.category, "assigned_to": finding.assigned_to, "tenant": finding.tenant_id}
    if previous_status is not None:
        e["previous_status"] = previous_status
    return _stamp({k: v for k, v in e.items() if v is not None}, when)


def audit_event(row: AuditLog) -> dict[str, Any]:
    details = row.details or {}
    try:
        if len(json.dumps(details, default=str)) > 4000:
            details = {"note": "details omitted (too large)"}
    except (TypeError, ValueError):
        details = {}
    return _stamp({"type": "audit", "severity": "info", "actor": row.actor, "action": row.action,
                   "resource_type": row.resource_type, "resource_id": row.resource_id, "outcome": row.outcome,
                   "details": details, "tenant": getattr(row, "tenant_id", None) or "default"})


def scan_event(scan: Scan) -> dict[str, Any]:
    summary = scan.result_summary or {}
    counts = {k: summary.get(k) for k in ("critical", "high", "medium", "low", "info", "total_findings", "findings")
              if isinstance(summary.get(k), (int, float))}
    worst = next((s for s in ("critical", "high", "medium", "low") if counts.get(s)), "info")
    return _stamp({"type": "scan.finished", "severity": worst, "scan_id": str(scan.id), "scan_name": scan.scan_name,
                   "target": scan.target, "tool": scan.tool, "scan_type": scan.scan_type, "status": scan.status,
                   "counts": counts, "message": (scan.error_message or "")[:500] or None, "tenant": scan.tenant_id})


# ---------------------------------------------------------------------------------------------
# Forwarder: transaction hooks + background delivery
# ---------------------------------------------------------------------------------------------
MAX_QUEUE = 20000
MAX_BACKLOG = 5000
_queue: "queue.Queue[dict[str, Any]]" = queue.Queue(maxsize=MAX_QUEUE)
_state_lock = threading.Lock()
_running = False
_dropped = 0
_cache: dict[str, Any] = {"at": 0.0, "connectors": []}
_backlog: dict[str, collections.deque] = {}
_retry_at: dict[str, float] = {}
_failures: dict[str, int] = {}
_last_recorded: dict[str, tuple[bool, str, float]] = {}


def _after_flush(session: Session, _ctx) -> None:
    if not _running:
        return
    pending = session.info.setdefault("siem_events", [])
    try:
        for obj in session.new:
            if isinstance(obj, Finding):
                pending.append(finding_event(obj))
            elif isinstance(obj, AuditLog):
                pending.append(audit_event(obj))
        for obj in session.dirty:
            if isinstance(obj, Finding):
                hist = sa_inspect(obj).attrs.status.history
                if hist.has_changes() and hist.deleted and hist.deleted[0] != obj.status:
                    pending.append(finding_event(obj, "finding.status", previous_status=hist.deleted[0]))
            elif isinstance(obj, Scan):
                hist = sa_inspect(obj).attrs.status.history
                if hist.has_changes() and obj.status in TERMINAL_SCAN_STATES and \
                        (not hist.deleted or hist.deleted[0] not in TERMINAL_SCAN_STATES):
                    pending.append(scan_event(obj))
    except Exception as exc:  # never break the caller's transaction for a SIEM event
        logger.debug("Could not capture SIEM event: %s", exc)


def _after_commit(session: Session) -> None:
    global _dropped
    events = session.info.pop("siem_events", None)
    if not events or not _running:
        return
    for e in events:
        try:
            _queue.put_nowait(e)
        except queue.Full:
            _dropped += 1


def _after_rollback(session: Session, *_args) -> None:
    session.info.pop("siem_events", None)


def enqueue(events: Iterable[dict[str, Any]]) -> int:
    global _dropped
    n = 0
    for e in events:
        try:
            _queue.put_nowait(e)
            n += 1
        except queue.Full:
            _dropped += 1
    return n


def invalidate_cache() -> None:
    _cache["at"] = 0.0


def _siem_targets() -> list[dict[str, Any]]:
    if time.monotonic() - _cache["at"] < 30:
        return _cache["connectors"]
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        rows = db.query(Connector).filter(Connector.kind.in_(SIEM), Connector.enabled.is_(True)).all()
        _cache["connectors"] = [{"id": str(c.id), "kind": c.kind, "name": c.name, "config": dict(c.config or {}),
                                 "tenant": c.tenant_id or "default",
                                 "secret": decrypt_secret(c.secret) if c.secret else None} for c in rows]
        _cache["at"] = time.monotonic()
    finally:
        db.close()
    return _cache["connectors"]


def _note(connector_id: str, ok: bool, message: str) -> None:
    """Write the delivery outcome to the connector, at most once a minute unless it changed."""
    prev = _last_recorded.get(connector_id)
    if prev and prev[0] == ok and time.monotonic() - prev[2] < 60:
        return
    _last_recorded[connector_id] = (ok, message, time.monotonic())
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        c = db.get(Connector, uuid.UUID(connector_id))
        if c is not None:
            _record(c, ok, message)
            db.commit()
    except Exception as exc:
        logger.debug("Could not record connector status: %s", exc)
    finally:
        db.close()


def _dispatch(batch: list[dict[str, Any]]) -> None:
    try:
        targets = _siem_targets()
    except Exception as exc:
        logger.warning("SIEM forwarder could not load connectors: %s", exc)
        return
    now = time.monotonic()
    for t in targets:
        cid = t["id"]
        backlog = _backlog.setdefault(cid, collections.deque(maxlen=MAX_BACKLOG))
        backlog.extend(e for e in batch if wants(t["config"], e, cid, t.get("tenant", "default")))
        if not backlog or now < _retry_at.get(cid, 0):
            continue
        events = list(backlog)
        try:
            deliver(t["kind"], t["config"], t["secret"], events)
        except Exception as exc:
            fails = _failures.get(cid, 0) + 1
            _failures[cid] = fails
            _retry_at[cid] = now + min(300, 5 * 2 ** min(fails, 6))
            logger.warning("SIEM connector %s: %s (%d events waiting)", t["name"], exc, len(backlog))
            _note(cid, False, f"{exc} ({len(backlog)} events waiting to be retried)")
            continue
        for _ in range(len(events)):
            backlog.popleft()
        _failures.pop(cid, None)
        _retry_at.pop(cid, None)
        _note(cid, True, f"Delivered {len(events)} event(s)")
    known = {t["id"] for t in targets}
    for cid in list(_backlog):
        if cid not in known:
            _backlog.pop(cid, None)


def _worker() -> None:
    while True:
        try:
            batch = [_queue.get(timeout=15)]
        except queue.Empty:
            batch = []
        deadline = time.monotonic() + 1.5
        while batch and len(batch) < 500:
            try:
                batch.append(_queue.get(timeout=max(0.0, deadline - time.monotonic())))
            except queue.Empty:
                break
        if batch or any(_backlog.values()):
            try:
                _dispatch(batch)
            except Exception:
                logger.exception("SIEM forwarder failed")


def start_forwarder() -> None:
    """Hook the ORM session events and start the delivery thread (idempotent)."""
    global _running
    with _state_lock:
        if _running:
            return
        sa_event.listen(Session, "after_flush", _after_flush)
        sa_event.listen(Session, "after_commit", _after_commit)
        sa_event.listen(Session, "after_soft_rollback", _after_rollback)
        _running = True
    threading.Thread(target=_worker, name="siem-forwarder", daemon=True).start()


def forwarder_status() -> dict[str, Any]:
    return {"running": _running, "queued": _queue.qsize(), "dropped": _dropped,
            "waiting": {cid: len(q) for cid, q in _backlog.items() if q}}


def backfill(db: Session, connector: Connector, since: datetime, *, limit: int = 5000) -> int:
    """Queue findings detected since `since` for this connector only (e.g. after a SIEM outage)."""
    rows = (db.query(Finding).filter(Finding.detected_at >= since).order_by(Finding.detected_at.asc())
            .limit(limit).all())
    cfg = connector.config or {}
    events = []
    for f in rows:
        e = finding_event(f, "finding.new", when=f.detected_at)
        if SEVERITY_RANK[e["severity"]] < SEVERITY_RANK[norm_severity(cfg.get("min_severity"))]:
            continue
        e["backfill"] = True
        e["_only"] = str(connector.id)
        events.append(e)
    return enqueue(events) if _running else 0


# ---------------------------------------------------------------------------------------------
# Connection tests
# ---------------------------------------------------------------------------------------------
def test_connector(connector: Connector) -> str:
    cfg = connector.config or {}
    if connector.kind == "jira":
        kw = _jira_kwargs(connector)
        me = _http("GET", f"{cfg['base_url']}/rest/api/2/myself", verify=cfg.get("verify_tls", True), **kw)
        if me.status_code != 200:
            raise _fail(me, "Signing in to Jira")
        who = me.json().get("displayName") or me.json().get("emailAddress") or me.json().get("name") or "?"
        proj = _http("GET", f"{cfg['base_url']}/rest/api/2/project/{quote(cfg['project_key'], safe='')}",
                     verify=cfg.get("verify_tls", True), **kw)
        if proj.status_code != 200:
            raise _fail(proj, f"Opening project {cfg['project_key']}")
        types = [t.get("name") for t in proj.json().get("issueTypes") or []]
        if types and cfg.get("issue_type") not in types:
            raise ConnectorError(f"Project {cfg['project_key']} has no issue type '{cfg.get('issue_type')}'. "
                                 f"Available: {', '.join(t for t in types if t)}.")
        return f"Signed in as {who}; project {cfg['project_key']} ({proj.json().get('name')}) is reachable."
    if connector.kind == "servicenow":
        table = cfg.get("table") or "incident"
        resp = _http("GET", f"{cfg['instance_url']}/api/now/table/{table}", verify=cfg.get("verify_tls", True),
                     params={"sysparm_limit": "1", "sysparm_fields": "sys_id"}, **_snow_kwargs(connector))
        if resp.status_code != 200:
            raise _fail(resp, f"Reading the {table} table")
        return f"Signed in as {cfg.get('username')}; the {table} table is readable."
    e = _stamp({"type": "test", "severity": "info", "message": "VAPT platform connector test",
                "actor": connector.created_by})
    deliver(connector.kind, cfg, decrypt_secret(connector.secret) if connector.secret else None, [e])
    return f"Sent a test event to {connector.name}."
