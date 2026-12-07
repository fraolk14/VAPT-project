from __future__ import annotations

import os
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr, make_msgid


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


def send_email(*, to_address: str, subject: str, body: str) -> None:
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


def send_welcome_email(*, email: str, username: str, role: str, temporary_password: str) -> None:
    send_email(
        to_address=email,
        subject=f"{PLATFORM_NAME} account created",
        body=(
            f"Hello {username},\n\n"
            f"Your {PLATFORM_NAME} account has been created.\n"
            f"Role: {role}\n"
            f"Temporary password: {temporary_password}\n\n"
            "Sign in and rotate your password as soon as possible.\n"
        ),
    )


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


def _clip(text: str | None, limit: int = _MAX_SECTION_CHARS) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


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
    sla_due_at: datetime | None = None,
    detected_at: datetime | None = None,
    now: datetime | None = None,
) -> tuple[str, str]:
    """Return (subject, body) for the e-mail sent to a finding's new assignee."""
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

    where = target or "n/a"
    if port:
        where += f" - port {port}/{protocol or 'tcp'}"
    if service:
        where += f" ({service})"
    reference = ""
    if cve_id:
        reference = cve_id + (f" (CVSS {cvss_score:.1f})" if cvss_score is not None else "")
    elif cvss_score is not None:
        reference = f"CVSS {cvss_score:.1f}"

    lines = [
        f"Hello {username},",
        "",
        f"A {sev} security finding has been assigned to you{f' by {assigned_by}' if assigned_by else ''}.",
        "",
        f"Priority:   {label}",
        f"Fix by:     {deadline}",
        f"            {guidance}",
        "",
        f"Finding:    {finding_title}",
        f"Severity:   {sev.capitalize()}",
        f"Affected:   {where}",
    ]
    if reference:
        lines.append(f"Reference:  {reference}")
    if team_name:
        lines.append(f"Team:       {team_name}")
    lines += ["", "WHAT WAS FOUND", _clip(details) or "See the finding in the platform.", ""]
    lines += ["HOW TO FIX", _clip(remediation) or "No remediation guidance was recorded; see the finding for evidence.", ""]
    lines += [
        "NEXT STEPS",
        "1. Open the finding and set its status to In progress when you start.",
        "2. Apply the fix on the affected system.",
        "3. Use Validate fix (re-test) in the platform, then mark it Resolved.",
        "If this is a false positive or cannot be fixed by the deadline, say so on the finding so it can be re-prioritised.",
    ]
    if finding_id and FRONTEND_BASE_URL:
        lines += ["", f"Open the finding: {FRONTEND_BASE_URL}/findings/{finding_id}"]
    lines += ["", f"- {PLATFORM_NAME}"]

    subject = f"[{label.split(' ')[0]} {sev.capitalize()}] Assigned to {username}: {finding_title}"
    if fix_by is not None:
        subject += f" - fix by {fix_by:%Y-%m-%d}"
    if finding_id:
        # Unique per finding, so mail clients (including the sender's Sent view) don't merge
        # separate assignments that share a title into one conversation.
        subject += f" [#{str(finding_id)[:8]}]"
    return subject, "\n".join(lines) + "\n"


def send_finding_assignment_email(*, email: str, **fields) -> None:
    subject, body = build_finding_assignment_email(**fields)
    send_email(to_address=email, subject=subject, body=body)


def send_email_mfa_code(*, email: str, username: str, code: str) -> None:
    send_email(
        to_address=email,
        subject=f"{PLATFORM_NAME} sign-in verification code",
        body=(
            f"Hello {username},\n\n"
            f"Your {PLATFORM_NAME} email verification code is: {code}\n\n"
            "This code expires in 10 minutes.\n"
            "If you did not attempt to sign in, ignore this message.\n"
        ),
    )
