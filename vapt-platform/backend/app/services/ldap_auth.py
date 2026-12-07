"""Authenticate users against LDAP / Active Directory.

Every sign-in of a directory user binds to the directory with the password the user typed; the
platform never stores or trusts a directory password itself.
"""
from __future__ import annotations

import re
import ssl

from app.config import ldap as cfg

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")


def ldap_enabled() -> bool:
    return cfg.LDAP_ENABLED


def _role_from_groups(groups: list[str]) -> str:
    lowered = {g.lower() for g in groups}
    if cfg.LDAP_ADMIN_GROUP and cfg.LDAP_ADMIN_GROUP.lower() in lowered:
        return "admin"
    if cfg.LDAP_ANALYST_GROUP and cfg.LDAP_ANALYST_GROUP.lower() in lowered:
        return "analyst"
    return "viewer"


def authenticate_ldap(username: str, password: str) -> dict | None:
    """Bind as the user and read their groups.

    Returns {"username", "role", "email"} on success, None on any failure (bad password, unknown
    user, directory unreachable, LDAP disabled). Never raises.
    """
    if not cfg.LDAP_ENABLED:
        return None
    username = (username or "").strip()
    # An empty password makes many directories accept an *unauthenticated* bind: always reject it.
    if not password or not _USERNAME_RE.match(username):
        return None
    try:
        from ldap3 import ALL, Connection, Server, Tls
        from ldap3.core.exceptions import LDAPException
        from ldap3.utils.conv import escape_filter_chars
    except Exception:
        return None

    sam = username.split("@", 1)[0]
    principal = username if "@" in username else (f"{sam}@{cfg.LDAP_UPN_SUFFIX}" if cfg.LDAP_UPN_SUFFIX else sam)
    try:
        tls = Tls(validate=ssl.CERT_REQUIRED if cfg.LDAP_VERIFY_CERT else ssl.CERT_NONE)
        server = Server(cfg.LDAP_SERVER, get_info=ALL, tls=tls, connect_timeout=cfg.LDAP_TIMEOUT_SECONDS)
        conn = Connection(server, user=principal, password=password, receive_timeout=cfg.LDAP_TIMEOUT_SECONDS,
                          auto_bind=False, raise_exceptions=False)
        if cfg.LDAP_START_TLS and not cfg.LDAP_SERVER.lower().startswith("ldaps://"):
            conn.open()
            conn.start_tls()
        if not conn.bind():
            return None
        try:
            conn.search(
                search_base=cfg.LDAP_BASE_DN,
                search_filter=f"(sAMAccountName={escape_filter_chars(sam)})",
                attributes=["memberOf", "mail", "sAMAccountName", "userAccountControl"],
                size_limit=2,
            )
            if len(conn.entries) != 1:
                return None
            entry = conn.entries[0]
            uac = int(entry.userAccountControl.value or 0) if "userAccountControl" in entry else 0
            if uac & 0x2:  # ACCOUNTDISABLE
                return None
            groups = [str(g) for g in (entry.memberOf.values if "memberOf" in entry else [])]
            email = str(entry.mail.value) if "mail" in entry and entry.mail.value else None
            account = str(entry.sAMAccountName.value) if "sAMAccountName" in entry and entry.sAMAccountName.value else sam
        finally:
            conn.unbind()
    except (LDAPException, OSError, ValueError):
        return None
    except Exception:
        return None
    return {"username": account, "role": _role_from_groups(groups), "email": email}
