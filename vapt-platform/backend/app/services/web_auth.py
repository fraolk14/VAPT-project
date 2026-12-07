"""Authenticated web scanning: turn a WebAuthProfile into request headers for the scanners.

Methods
- header: fixed headers (e.g. "Authorization: Bearer ..." or "Cookie: session=...")
- basic:  HTTP Basic authentication
- form:   POST a login form (hidden inputs such as CSRF tokens are picked up from the login page);
          the session cookies are sent with every scanner request
- json:   POST JSON credentials and send the returned token as "Authorization: Bearer <token>"

Credentials are only ever sent to the profile's own origin, which must be the scanned site.
Session headers live in memory for the scan only; they are never written to the database.
"""
from __future__ import annotations

import base64
import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from sqlalchemy.orm import Session

from app.models.credential import WebAuthProfile
from app.services.crypto import decrypt_secret

AUTH_METHODS = ("header", "basic", "form", "json")
USER_AGENT = "Mozilla/5.0 (compatible; VAPT-Platform)"


class WebAuthError(Exception):
    pass


@dataclass
class AuthContext:
    profile_id: str
    profile_name: str
    origin: str
    headers: list[str] = field(default_factory=list)  # "Name: value"
    exclude_regex: list[str] = field(default_factory=list)

    def header_names(self) -> list[str]:
        return [h.split(":", 1)[0] for h in self.headers]


def origin_of(url: str) -> str:
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise WebAuthError("Enter a full http:// or https:// address.")
    port = parsed.port
    default = 443 if parsed.scheme == "https" else 80
    host = parsed.hostname.lower()
    return f"{parsed.scheme}://{host}" + (f":{port}" if port and port != default else "")


def same_origin(url: str, origin: str) -> bool:
    try:
        return origin_of(url) == origin_of(origin)
    except WebAuthError:
        return False


class _FormInputs(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hidden: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        if a.get("type", "").lower() == "hidden" and a.get("name"):
            self.hidden[a["name"]] = a.get("value", "")


def _dig(data: Any, path: str) -> Any:
    for part in [p for p in (path or "").split(".") if p]:
        if isinstance(data, dict):
            data = data.get(part)
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return None
    return data


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    s.verify = False  # scanned sites often use internal or self-signed certificates
    s.max_redirects = 10
    return s


def _check_logged_in(profile: WebAuthProfile, text: str) -> None:
    if profile.logged_in_regex:
        try:
            if not re.search(profile.logged_in_regex, text or "", re.I | re.S):
                raise WebAuthError("Signed in, but the page did not match the 'logged in' pattern: check the "
                                   "credentials or the pattern.")
        except re.error as exc:
            raise WebAuthError(f"The 'logged in' pattern is not a valid regular expression: {exc}") from exc


def build_context(profile: WebAuthProfile, target: str | None = None) -> AuthContext:
    """Sign in (for form/json) and return the headers to send. Raises WebAuthError."""
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    origin = origin_of(profile.target_origin)
    if target and not same_origin(target, origin):
        raise WebAuthError(f"The sign-in profile '{profile.name}' belongs to {origin}, not to {origin_of(target)}.")
    ctx = AuthContext(profile_id=str(profile.id), profile_name=profile.name, origin=origin,
                      exclude_regex=list(profile.exclude_regex or []))
    secret = decrypt_secret(profile.secret) or ""
    method = (profile.method or "").lower()

    if method == "header":
        try:
            headers = json.loads(secret or "{}")
        except ValueError as exc:
            raise WebAuthError("Stored headers are not valid.") from exc
        ctx.headers = [f"{k}: {v}" for k, v in headers.items() if k and v]
        if not ctx.headers:
            raise WebAuthError("The profile has no headers.")
        return ctx
    if method == "basic":
        token = base64.b64encode(f"{profile.username or ''}:{secret}".encode()).decode()
        ctx.headers = [f"Authorization: Basic {token}"]
        return ctx

    login_url = urljoin(origin + "/", profile.login_url or "")
    if not same_origin(login_url, origin):
        raise WebAuthError("The login URL must be on the scanned site itself.")
    session = _session()
    try:
        if method == "form":
            page = session.get(login_url, timeout=20)
            parser = _FormInputs()
            parser.feed(page.text or "")
            data = {**parser.hidden, **(profile.extra_fields or {}),
                    (profile.username_field or "username"): profile.username or "",
                    (profile.password_field or "password"): secret}
            resp = session.post(login_url, data=data, timeout=30, allow_redirects=True)
            if not same_origin(resp.url, origin):
                raise WebAuthError(f"The login redirected off-site to {origin_of(resp.url)}; refusing to use it.")
            if resp.status_code >= 400:
                raise WebAuthError(f"The login form answered HTTP {resp.status_code}.")
            _check_logged_in(profile, resp.text)
            cookies = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
            if not cookies:
                raise WebAuthError("The login set no session cookie: check the field names and credentials.")
            ctx.headers = [f"Cookie: {cookies}"]
            return ctx
        if method == "json":
            body = {**(profile.extra_fields or {}), (profile.username_field or "username"): profile.username or "",
                    (profile.password_field or "password"): secret}
            resp = session.post(login_url, json=body, timeout=30, allow_redirects=False)
            if resp.status_code >= 400:
                raise WebAuthError(f"The login API answered HTTP {resp.status_code}.")
            try:
                token = _dig(resp.json(), profile.token_path or "access_token")
            except ValueError as exc:
                raise WebAuthError("The login API did not return JSON.") from exc
            if not token or not isinstance(token, str):
                raise WebAuthError(f"No token at '{profile.token_path or 'access_token'}' in the login response.")
            ctx.headers = [f"Authorization: Bearer {token}"]
            return ctx
    except requests.RequestException as exc:
        raise WebAuthError(f"Could not reach the login page: {exc}") from exc
    raise WebAuthError(f"Unknown sign-in method '{profile.method}'.")


# Per-scan contexts, in memory only (session cookies/tokens are never stored).
_contexts: dict[str, AuthContext] = {}
_lock = threading.Lock()


def context_for_scan(db: Session, scan) -> AuthContext | None:
    """The scan's sign-in context, signing in on first use. None when the scan has no profile."""
    profile_id = (scan.engine_metadata or {}).get("auth_profile_id")
    if not profile_id:
        return None
    key = str(scan.id)
    with _lock:
        if key in _contexts:
            return _contexts[key]
    try:
        profile = db.get(WebAuthProfile, uuid.UUID(str(profile_id)))
    except ValueError:
        profile = None
    if profile is None:
        raise WebAuthError("The scan's sign-in profile no longer exists.")
    ctx = build_context(profile, scan.target)
    profile.last_used_at = datetime.now(timezone.utc)
    db.commit()
    with _lock:
        _contexts[key] = ctx
    return ctx


def forget_scan(scan_id: str) -> None:
    with _lock:
        _contexts.pop(str(scan_id), None)


def origin_regex(origin: str) -> str:
    return "^" + re.escape(origin) + "(/.*)?$"
