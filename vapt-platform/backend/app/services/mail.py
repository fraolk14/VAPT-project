from __future__ import annotations

import os
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from app.services.email_format import EmailDoc, Section, readable, render_html, render_text, split_finding_text


SMTP_HOST = os.getenv("SMTP_HOST", "mailpit")
SMTP_PORT = int(os.getenv("SMTP_PORT", "1025"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "false").lower() == "true"
EMAIL_FROM = os.getenv("EMAIL_FROM", "noreply@vap.local")
PLATFORM_NAME = os.getenv("PLATFORM_NAME", "VAP")
EMAIL_FROM_NAME = os.getenv("EMAIL_FROM_NAME", f"{PLATFORM_NAME} Notifications").strip()
# Used for "open the finding" links in e-mails.
FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "").strip().rstrip("/")


def email_config_status() -> dict[str, str | bool | int]:
    return {
        "host": SMTP_HOST,
        "port": SMTP_PORT,
        "from_address": EMAIL_FROM,
        "tls": SMTP_USE_TLS,
        "configured": bool(SMTP_HOST and EMAIL_FROM),
    }



def send_email(*, to_address: str, subject: str, body: str, html_body: str | None = None) -> None:
    """Send one message. With `html_body`, it goes as multipart/alternative (text + HTML)."""
    if not to_address:
        return
    message = EmailMessage()
    # A display name makes platform mail recognisable even when EMAIL_FROM is a personal mailbox.
    message["From"] = formataddr((EMAIL_FROM_NAME, EMAIL_FROM)) if EMAIL_FROM_NAME else EMAIL_FROM
    message["To"] = to_address
    # Our own Message-ID, so replies and threading never tie unrelated notifications together.
    message["Message-ID"] = make_msgid(domain=EMAIL_FROM.rpartition("@")[2] or None)
    message["Subject"] = subject
    message.set_content(body)
    if html_body:
        message.add_alternative(html_body, subtype="html")

    # Verify the server certificate and hostname; smtplib's starttls() does not by default.
    tls_context = ssl.create_default_context()
    if SMTP_PORT == 465:
        # Implicit TLS (SMTPS).
        smtp = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20, context=tls_context)
    else:
        smtp = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20)
    with smtp as server:
        if SMTP_USE_TLS and SMTP_PORT != 465:
            server.starttls(context=tls_context)
        if SMTP_USERNAME:
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(message)


def send_doc(*, to_address: str, subject: str, doc: EmailDoc) -> None:
    """Send an EmailDoc as a readable plain-text part plus a formatted HTML part."""
    send_email(to_address=to_address, subject=subject, body=render_text(doc), html_body=render_html(doc, PLATFORM_NAME))


def finding_url(finding_id: str | None) -> str | None:
    return f"{FRONTEND_BASE_URL}/findings/{finding_id}" if finding_id and FRONTEND_BASE_URL else None


def _footer() -> str:
    return f"Sent automatically by {PLATFORM_NAME}. Please don't reply to this e-mail."


def password_setup_url(ticket: str) -> str | None:
    return f"{FRONTEND_BASE_URL}/login?setup={ticket}" if FRONTEND_BASE_URL else None


def send_welcome_email(*, email: str, username: str, role: str, setup_ticket: str | None = None, hours: int = 48) -> None:
    """Account-created e-mail. It never contains a password: the user sets their own with a one-time link."""
    link = password_setup_url(setup_ticket) if setup_ticket else None
    if link:
        next_step = f"Choose your password with the button below. The link works once and expires in {hours} hours."
    else:
        next_step = "Your administrator will give you a temporary password. You will be asked to change it when you first sign in."
    doc = EmailDoc(
        title=f"Your {PLATFORM_NAME} account is ready",
        greeting=f"Hello {username},",
        intro=f"An account has been created for you on {PLATFORM_NAME}.",
        fields=[("Username", username), ("Role", role)],
        sections=[Section("Next step", next_step)],
        action=("Set your password", link) if link else (("Sign in", FRONTEND_BASE_URL) if FRONTEND_BASE_URL else None),
        footer=_footer(),
    )
    send_doc(to_address=email, subject=f"{PLATFORM_NAME} account created", doc=doc)


def _duration(minutes: int) -> str:
    return f"{minutes // 60} hours" if minutes >= 120 else f"{minutes} minutes"


def send_password_reset_email(*, email: str, username: str, setup_ticket: str, minutes: int, by_admin: bool = False) -> None:
    link = password_setup_url(setup_ticket)
    who = "An administrator reset" if by_admin else "Someone asked to reset"
    doc = EmailDoc(
        title="Reset your password",
        greeting=f"Hello {username},",
        intro=f"{who} the password of your {PLATFORM_NAME} account. "
              f"Choose a new one with the link below. It works once and expires in {_duration(minutes)}.",
        sections=[Section("Didn't ask for this?", "Ignore this e-mail. Your password stays the same.")],
        action=("Choose a new password", link) if link else None,
        footer=_footer(),
    )
    send_doc(to_address=email, subject=f"{PLATFORM_NAME} password reset", doc=doc)


# Priority shown to the assignee, derived from severity. Days match the default remediation
# SLA in services/analytics.py (SLA_DAYS) so the e-mail and the dashboards agree.
FINDING_PRIORITY = {
    "critical": ("P1 - Urgent", 7, "Fix immediately; this should take precedence over other work."),
    "high": ("P2 - High", 30, "Plan the fix into current work."),
    "medium": ("P3 - Medium", 90, "Fix in the normal maintenance cycle."),
    "low": ("P4 - Low", 180, "Fix when convenient."),
    "info": ("P5 - Informational", None, "Review it; no fix deadline applies."),
}
_MAX_SECTION_CHARS = 1500
_MAX_EVIDENCE_CHARS = 600
_MAX_EVIDENCE_LINES = 8


def finding_fix_by(severity: str | None, sla_due_at: datetime | None, detected_at: datetime | None) -> datetime | None:
    """Explicit SLA date if set, else detection date + the severity's default SLA."""
    if sla_due_at:
        return sla_due_at
    days = FINDING_PRIORITY.get((severity or "info").lower(), FINDING_PRIORITY["info"])[1]
    if days is None:
        return None
    start = detected_at or datetime.now(timezone.utc)
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    return start + timedelta(days=days)


def _as_list(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        value = value.split("\n")
    return [str(v).strip() for v in value if str(v).strip()]


def build_finding_assignment_email(
    *,
    username: str,
    finding_title: str,
    severity: str,
    target: str,
    details: str,
    finding_id: str | None = None,
    assigned_by: str | None = None,
    team_name: str | None = None,
    service: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    cve_id: str | None = None,
    cvss_score: float | None = None,
    remediation: str | None = None,
    description: str | None = None,
    affected_urls=None,
    references=None,
    sla_due_at: datetime | None = None,
    detected_at: datetime | None = None,
    now: datetime | None = None,
) -> tuple[str, EmailDoc]:
    """Return (subject, document) for the e-mail sent to a finding's new assignee."""
    sev = (severity or "info").lower()
    label, _days, guidance = FINDING_PRIORITY.get(sev, FINDING_PRIORITY["info"])
    now = now or datetime.now(timezone.utc)
    fix_by = finding_fix_by(sev, sla_due_at, detected_at)
    if fix_by is not None and fix_by.tzinfo is None:
        fix_by = fix_by.replace(tzinfo=timezone.utc)

    if fix_by is None:
        deadline = "No deadline (informational)"
    elif fix_by < now:
        deadline = f"{fix_by:%Y-%m-%d} - OVERDUE by {(now - fix_by).days} day(s)"
    else:
        deadline = f"{fix_by:%Y-%m-%d} ({(fix_by - now).days} day(s) left)"

    where = readable(target) or "n/a"
    if port:
        where += f" - port {port}/{protocol or 'tcp'}"
    if service:
        where += f" ({readable(service)})"
    reference = ""
    if cve_id:
        reference = cve_id + (f" (CVSS {cvss_score:.1f})" if cvss_score is not None else "")
    elif cvss_score is not None:
        reference = f"CVSS {cvss_score:.1f}"

    about, evidence, notes = split_finding_text(details, description)
    fields = [
        ("Priority", f"{label}\n{guidance}"),
        ("Fix by", deadline),
        ("Severity", sev.capitalize()),
        ("Affected", where),
    ]
    if reference:
        fields.append(("Reference", reference))
    if team_name:
        fields.append(("Team", readable(team_name)))
    if assigned_by:
        fields.append(("Assigned by", assigned_by))

    sections = [Section("What was found", readable(about, limit=_MAX_SECTION_CHARS) or "See the finding in the platform.")]
    if notes:
        sections.append(Section("Details", items=[readable(n, limit=300) for n in notes[:5]]))
    urls = [readable(u, limit=300) for u in _as_list(affected_urls)][:5]
    if urls:
        sections.append(Section("Affected URLs", items=urls))
    if evidence:
        sections.append(Section("Evidence (excerpt)", readable(evidence, limit=_MAX_EVIDENCE_CHARS, max_lines=_MAX_EVIDENCE_LINES), mono=True))
    sections.append(Section("How to fix", readable(remediation, limit=_MAX_SECTION_CHARS) or "No remediation guidance was recorded; see the finding for evidence."))
    refs = [readable(r, limit=300) for r in _as_list(references)][:3]
    if refs:
        sections.append(Section("Learn more", items=refs))
    sections.append(
        Section(
            "Next steps",
            items=[
                "Open the finding and set its status to In progress when you start.",
                "Apply the fix on the affected system.",
                "Use Validate fix (re-test) in the platform, then mark it Resolved.",
                "If it is a false positive or can't be fixed by the deadline, say so on the finding so it can be re-prioritised.",
            ],
            numbered=True,
        )
    )
    url = finding_url(finding_id)
    doc = EmailDoc(
        title=readable(finding_title, limit=200),
        greeting=f"Hello {username},",
        intro=(
            f"{'An' if sev[:1] in 'aeiou' else 'A'} {sev} security finding has been assigned to you"
            f"{f' by {assigned_by}' if assigned_by else ''}."
        ),
        badge=(f"{label} · {sev.capitalize()}", sev),
        fields=fields,
        sections=sections,
        action=("Open the finding", url) if url else None,
        footer=_footer(),
    )

    subject = f"[{label.split(' ')[0]} {sev.capitalize()}] Assigned to {username}: {readable(finding_title, limit=150)}"
    if fix_by is not None:
        subject += f" - fix by {fix_by:%Y-%m-%d}"
    if finding_id:
        # Unique per finding, so mail clients (including the sender's Sent view) don't merge
        # separate assignments that share a title into one conversation.
        subject += f" [#{str(finding_id)[:8]}]"
    return subject, doc


def send_finding_assignment_email(*, email: str, **fields) -> None:
    subject, doc = build_finding_assignment_email(**fields)
    send_doc(to_address=email, subject=subject, doc=doc)


def build_alert_email(*, payload: dict, rule_name: str, finding_id: str | None = None) -> tuple[str, EmailDoc]:
    """Subject and document for an alert-rule e-mail."""
    payload = payload or {}
    sev = (payload.get("severity") or "info").lower()
    title = readable(payload.get("finding_title"), limit=200) or rule_name
    fields = [
        ("Severity", sev.capitalize()),
        ("Alert rule", readable(rule_name)),
        ("Source", readable(payload.get("source")) or "n/a"),
        ("Assigned to", readable(payload.get("assigned_to")) or "Unassigned"),
    ]
    for key, name in (("target", "Affected"), ("cve_id", "Reference")):
        if payload.get(key):
            fields.insert(1, (name, readable(payload[key], limit=300)))
    sections = []
    about = readable(payload.get("description") or payload.get("details"), limit=_MAX_SECTION_CHARS)
    if about:
        sections.append(Section("What was found", about))
    if payload.get("remediation"):
        sections.append(Section("How to fix", readable(payload["remediation"], limit=_MAX_SECTION_CHARS)))
    url = finding_url(finding_id)
    doc = EmailDoc(
        title=title,
        intro=(
            readable(payload.get("message"))
            if payload.get("test")
            else f"A new {sev} finding was reported by {readable(payload.get('source')) or 'a scanner'}."
        ),
        badge=("Test" if payload.get("test") else sev.capitalize(), sev),
        fields=fields,
        sections=sections,
        action=("Open the finding", url) if url else None,
        footer=f"You receive this because the alert rule \"{readable(rule_name)}\" matched. {_footer()}",
    )
    return f"{PLATFORM_NAME} alert [{sev.capitalize()}]: {title}", doc


def send_email_mfa_code(*, email: str, username: str, code: str) -> None:
    doc = EmailDoc(
        title="Your sign-in verification code",
        greeting=f"Hello {username},",
        intro=f"Use this code to finish signing in to {PLATFORM_NAME}. It expires in 10 minutes.",
        fields=[("Code", code)],
        sections=[Section("Didn't try to sign in?", "Ignore this e-mail; nobody can sign in without the code.")],
        footer=_footer(),
    )
    send_doc(to_address=email, subject=f"{PLATFORM_NAME} sign-in verification code", doc=doc)
