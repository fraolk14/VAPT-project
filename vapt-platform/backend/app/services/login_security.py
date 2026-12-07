"""Sign-in hardening: client IP resolution, login throttling, one-purpose step tickets,
one-time-code hashing, TOTP replay protection and the password policy."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import pyotp
from fastapi import HTTPException, Request, status
from jose import JWTError, jwt

from app.services.security import ALGORITHM, SECRET_KEY, pwd_context

# ---------------------------------------------------------------------------
# Client IP (only trust X-Forwarded-For from our own reverse proxy)
# ---------------------------------------------------------------------------

_TRUSTED_PROXIES = [
    ipaddress.ip_network(n.strip(), strict=False)
    for n in os.getenv("TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16").split(",")
    if n.strip()
]


def _is_trusted_proxy(host: str | None) -> bool:
    try:
        addr = ipaddress.ip_address(host or "")
    except ValueError:
        return False
    return any(addr in net for net in _TRUSTED_PROXIES)


def client_ip(request: Request | None) -> str | None:
    if request is None:
        return None
    peer = request.client.host if request.client else None
    if _is_trusted_proxy(peer):
        real = (request.headers.get("x-real-ip") or "").strip()
        if real:
            return real
        forwarded = (request.headers.get("x-forwarded-for") or "").split(",")
        if forwarded and forwarded[-1].strip():
            return forwarded[-1].strip()
    return peer


# ---------------------------------------------------------------------------
# Login throttling (per source IP and per account name), in addition to account lockout
# ---------------------------------------------------------------------------

LOGIN_IP_LIMIT = int(os.getenv("LOGIN_RATE_LIMIT_PER_IP", "30"))  # attempts per window per IP
LOGIN_USER_LIMIT = int(os.getenv("LOGIN_RATE_LIMIT_PER_ACCOUNT", "10"))  # attempts per window per name
LOGIN_WINDOW_SECONDS = int(os.getenv("LOGIN_RATE_WINDOW_SECONDS", "300"))

_lock = threading.Lock()
_windows: dict[str, deque] = defaultdict(deque)


def _hit(key: str, limit: int, now: float) -> int | None:
    """Record an attempt; return seconds to wait when over the limit."""
    window = _windows[key]
    while window and now - window[0] >= LOGIN_WINDOW_SECONDS:
        window.popleft()
    if len(window) >= limit:
        return max(1, int(LOGIN_WINDOW_SECONDS - (now - window[0])) + 1)
    window.append(now)
    return None


def throttle_login(ip: str | None, account: str | None, *, scope: str = "login", now: float | None = None) -> None:
    """Raise 429 when this IP or account name made too many attempts recently."""
    now = time.monotonic() if now is None else now
    keys = []
    if ip and LOGIN_IP_LIMIT > 0:
        keys.append((f"{scope}:ip:{ip}", LOGIN_IP_LIMIT))
    if account and LOGIN_USER_LIMIT > 0:
        keys.append((f"{scope}:acct:{account.strip().lower()}", LOGIN_USER_LIMIT))
    with _lock:
        for key, limit in keys:
            wait = _hit(key, limit, now)
            if wait:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many sign-in attempts. Wait a few minutes and try again.",
                    headers={"Retry-After": str(wait)},
                )


def reset_throttle() -> None:
    with _lock:
        _windows.clear()


# ---------------------------------------------------------------------------
# Step tickets: short-lived, single-purpose tokens for the steps between password and session
# (forced password change, MFA enrollment) and for e-mailed password set-up links.
# ---------------------------------------------------------------------------

STEP_PURPOSES = {"password_change", "mfa_enroll", "password_setup"}


def password_fingerprint(password_hash: str | None) -> str:
    """Changes whenever the password changes, so set-up links work once."""
    return hmac.new(SECRET_KEY.encode(), (password_hash or "").encode(), hashlib.sha256).hexdigest()[:16]


def issue_step_ticket(user, purpose: str, minutes: int = 10) -> tuple[str, int]:
    if purpose not in STEP_PURPOSES:
        raise ValueError(purpose)
    expires = timedelta(minutes=minutes)
    payload = {
        "type": "step",
        "purpose": purpose,
        "sub": user.username,
        "uid": str(user.id),
        "pfp": password_fingerprint(user.password_hash),
        "exp": datetime.now(timezone.utc) + expires,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM), int(expires.total_seconds())


def read_step_ticket(db, ticket: str, purpose: str):
    """Return the active user a ticket was issued to, or raise 400."""
    from app.models.user import User

    invalid = HTTPException(status_code=400, detail="This link or sign-in step has expired. Start again.")
    try:
        payload = jwt.decode(ticket or "", SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError as exc:
        raise invalid from exc
    if payload.get("type") != "step" or payload.get("purpose") != purpose:
        raise invalid
    user = db.get(User, payload.get("uid"))
    if not user or not user.is_active or user.username != payload.get("sub"):
        raise invalid
    if not hmac.compare_digest(payload.get("pfp", ""), password_fingerprint(user.password_hash)):
        raise invalid
    return user


# ---------------------------------------------------------------------------
# One-time codes and TOTP
# ---------------------------------------------------------------------------


def hash_code(code: str) -> str:
    return hmac.new(SECRET_KEY.encode(), f"otp:{code.strip()}".encode(), hashlib.sha256).hexdigest()


def email_code_matches(user, code: str | None) -> bool:
    stored = user.email_mfa_code
    expires = user.email_mfa_expires_at
    if not stored or not code or not expires:
        return False
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        return False
    return hmac.compare_digest(stored, hash_code(code))


def verify_totp_once(user, code: str | None, secret: str | None = None, *, now: float | None = None) -> bool:
    """Check a TOTP code and refuse to accept the same time step twice (replay protection).

    `secret` is given when confirming a newly enrolled authenticator; the replay guard then starts
    fresh for it, since the last used step belonged to the previous secret."""
    enrolling = secret is not None
    secret = secret if secret is not None else user.mfa_secret
    code = (code or "").strip().replace(" ", "")
    if not secret or not code.isdigit():
        return False
    totp = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    current = int(now // totp.interval)
    last = 0 if enrolling else int(getattr(user, "mfa_last_totp_step", 0) or 0)
    for step in (current - 1, current, current + 1):
        if step <= last:
            continue
        if hmac.compare_digest(totp.at(step * totp.interval), code):
            user.mfa_last_totp_step = step
            return True
    return False


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------

MIN_PASSWORD_LENGTH = int(os.getenv("MIN_PASSWORD_LENGTH", "12"))
_COMMON = {
    "password1234", "123456789012", "qwertyuiop12", "administrator", "changeme1234", "welcome12345",
    "letmein12345", "passw0rd1234", "p@ssw0rd1234", "password123!", "admin1234567",
}

# A real bcrypt hash, verified against for unknown accounts so response time does not reveal
# which usernames exist.
_DUMMY_HASH = pwd_context.hash("dummy-password-for-timing")


def burn_password_check(password: str) -> None:
    try:
        pwd_context.verify(password or "", _DUMMY_HASH)
    except Exception:
        pass


def is_local_password_hash(password_hash: str | None) -> bool:
    return bool(password_hash) and password_hash.startswith("$")


def check_password_policy(password: str, *, username: str | None = None, email: str | None = None) -> None:
    pw = password or ""
    if len(pw) < MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=400, detail=f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if len(pw) > 256:
        raise HTTPException(status_code=400, detail="Password is too long.")
    lowered = pw.lower()
    if lowered in _COMMON or len(set(pw)) < 5:
        raise HTTPException(status_code=400, detail="That password is too easy to guess. Use a longer passphrase.")
    for ident in (username, (email or "").split("@")[0]):
        if ident and len(ident) >= 4 and ident.lower() in lowered:
            raise HTTPException(status_code=400, detail="The password must not contain your username or e-mail name.")
