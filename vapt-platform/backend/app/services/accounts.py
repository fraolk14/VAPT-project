"""Account onboarding: how a new user gets their first password."""
from __future__ import annotations

import logging
import secrets

from app.models.user import User
from app.services.login_security import issue_step_ticket
from app.services.security import hash_password

logger = logging.getLogger(__name__)

SETUP_LINK_HOURS = 48


def unusable_password_hash() -> str:
    """A bcrypt hash of a random secret nobody knows: the account cannot sign in until set up."""
    return hash_password(secrets.token_urlsafe(32))


def prepare_new_user(user: User, password: str | None) -> None:
    """Set the initial credential on a new local user.

    With a password chosen by the administrator, the user must change it at first sign-in.
    Without one, the account gets an unusable password and the user sets their own from a link.
    """
    user.auth_source = user.auth_source or "local"
    if password:
        user.password_hash = hash_password(password)
        user.must_change_password = True
    else:
        user.password_hash = unusable_password_hash()
        user.must_change_password = False


def setup_link_for(user: User) -> tuple[str, str | None]:
    from app.services.mail import password_setup_url

    ticket, _ = issue_step_ticket(user, "password_setup", minutes=SETUP_LINK_HOURS * 60)
    return ticket, password_setup_url(ticket)


def send_onboarding(user: User, *, password_was_set: bool, reset: bool = False) -> dict:
    """E-mail the new user. Returns what the administrator needs to know (e.g. a link to pass on
    when e-mail is not configured)."""
    from app.services.mail import email_config_status, send_password_reset_email, send_welcome_email

    result: dict = {"email_sent": False}
    ticket = link = None
    if not password_was_set:
        ticket, link = setup_link_for(user)
        result["setup_link_hours"] = SETUP_LINK_HOURS
    configured = bool(email_config_status().get("configured"))
    if configured:
        try:
            if reset and ticket:
                send_password_reset_email(email=user.email, username=user.username, setup_ticket=ticket,
                                          minutes=SETUP_LINK_HOURS * 60, by_admin=True)
            else:
                send_welcome_email(email=user.email, username=user.username, role=user.role,
                                   setup_ticket=ticket, hours=SETUP_LINK_HOURS)
            result["email_sent"] = True
        except Exception as exc:  # delivery problems must not fail user creation
            logger.warning("Welcome e-mail to %s failed: %s", user.email, exc)
    if not result["email_sent"] and link:
        # Shown once to the administrator so they can deliver it another way.
        result["setup_link"] = link
    return result
