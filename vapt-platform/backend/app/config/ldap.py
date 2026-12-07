"""Directory (LDAP / Active Directory) sign-in settings, read from the environment.

LDAP sign-in is off unless LDAP_ENABLED=true and LDAP_SERVER is set. Example:

    LDAP_ENABLED=true
    LDAP_SERVER=ldaps://dc01.corp.example:636
    LDAP_BASE_DN=DC=corp,DC=example
    LDAP_UPN_SUFFIX=corp.example
    LDAP_ADMIN_GROUP=CN=VAP-Admins,OU=Groups,DC=corp,DC=example
    LDAP_ANALYST_GROUP=CN=VAP-Analysts,OU=Groups,DC=corp,DC=example
"""
import os


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


LDAP_SERVER = os.getenv("LDAP_SERVER", "").strip()
LDAP_ENABLED = _flag("LDAP_ENABLED") and bool(LDAP_SERVER)
LDAP_BASE_DN = os.getenv("LDAP_BASE_DN", "").strip()
LDAP_UPN_SUFFIX = os.getenv("LDAP_UPN_SUFFIX", "").strip().lstrip("@")
LDAP_START_TLS = _flag("LDAP_START_TLS")
LDAP_VERIFY_CERT = _flag("LDAP_VERIFY_CERT", "true")
LDAP_TIMEOUT_SECONDS = int(os.getenv("LDAP_TIMEOUT_SECONDS", "8"))
LDAP_ADMIN_GROUP = os.getenv("LDAP_ADMIN_GROUP", "").strip()
LDAP_ANALYST_GROUP = os.getenv("LDAP_ANALYST_GROUP", "").strip()
