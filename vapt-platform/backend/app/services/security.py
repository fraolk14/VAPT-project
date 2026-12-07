import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session
import pyotp

from app.database import get_db
from app.models.auth import AuthPolicy, AuthSession
from app.models.finding import AuditLog
from app.models.platform import PublicApiKey
from app.models.user import User


ENV = os.getenv("ENV", "development")
_JWT_SECRET = os.getenv("JWT_SECRET")
if not _JWT_SECRET:
    if ENV == "development":
        _JWT_SECRET = "development-secret-change-me"
    else:
        raise RuntimeError(
            "JWT_SECRET must be set when ENV is not 'development'. "
            "Refusing to start with a default signing key."
        )
if _JWT_SECRET == "development-secret-change-me" and ENV != "development":
    raise RuntimeError("JWT_SECRET must not use the development default outside local development")
SECRET_KEY = _JWT_SECRET
ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
MAX_LOGIN_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
LOCKOUT_MINUTES = int(os.getenv("LOCKOUT_MINUTES", "15"))
LOGIN_CAPTCHA_ENABLED = os.getenv("LOGIN_CAPTCHA_ENABLED", "false").lower() == "true"
CAPTCHA_BYPASS_TOKEN = os.getenv("CAPTCHA_BYPASS_TOKEN", "vapt-human")
SSO_STATE_EXPIRE_MINUTES = int(os.getenv("SSO_STATE_EXPIRE_MINUTES", "10"))
API_KEY_RATE_LIMIT_PER_MINUTE = int(os.getenv("API_KEY_RATE_LIMIT_PER_MINUTE", "120"))
# last_used_at writes and audit rows for read requests are throttled to one per key per interval.
API_KEY_TOUCH_INTERVAL_SECONDS = int(os.getenv("API_KEY_TOUCH_INTERVAL_SECONDS", "60"))
API_KEY_PREFIX = "vapt_"
API_KEY_PREFIX_LEN = 12

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
# auto_error=False so a request carrying only `X-API-Key` still reaches get_current_user.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_access_token(data: dict) -> tuple[str, int]:
    expires_delta = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    expires_at = datetime.now(timezone.utc) + expires_delta
    to_encode = data.copy()
    to_encode.update({"exp": expires_at})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return token, int(expires_delta.total_seconds())


def issue_mfa_ticket(username: str) -> tuple[str, int]:
    expires_delta = timedelta(minutes=10)
    expires_at = datetime.now(timezone.utc) + expires_delta
    payload = {
        "sub": username,
        "type": "mfa",
        "nonce": secrets.token_hex(8),
        "exp": expires_at,
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token, int(expires_delta.total_seconds())


def issue_sso_state(provider_id: str) -> tuple[str, int]:
    expires_delta = timedelta(minutes=SSO_STATE_EXPIRE_MINUTES)
    expires_at = datetime.now(timezone.utc) + expires_delta
    payload = {
        "provider_id": provider_id,
        "type": "sso_state",
        "nonce": secrets.token_hex(12),
        "exp": expires_at,
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token, int(expires_delta.total_seconds())


def decode_token(token: str) -> dict:
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])


def verify_captcha_token(captcha_token: str | None) -> None:
    if LOGIN_CAPTCHA_ENABLED and (captcha_token or "").strip() != CAPTCHA_BYPASS_TOKEN:
        raise HTTPException(status_code=400, detail="Captcha validation failed")


# The "captcha" is a shared sign-in access code (CAPTCHA_BYPASS_TOKEN). The built-in default is
# public knowledge, so the policy switch only takes effect once a private code is configured.
_DEFAULT_ACCESS_CODE = "vapt-human"


def access_code_configured() -> bool:
    return bool(CAPTCHA_BYPASS_TOKEN.strip()) and CAPTCHA_BYPASS_TOKEN != _DEFAULT_ACCESS_CODE


def access_code_required(policy: "AuthPolicy | None") -> bool:
    """True when sign-in must present the shared access code."""
    return LOGIN_CAPTCHA_ENABLED or bool(policy and policy.captcha_enabled and access_code_configured())


def verify_access_code(policy: "AuthPolicy | None", code: str | None) -> None:
    import hmac

    if access_code_required(policy) and not hmac.compare_digest((code or "").strip(), CAPTCHA_BYPASS_TOKEN):
        raise HTTPException(status_code=400, detail="The access code is missing or incorrect.")


def get_auth_policy(db: Session) -> AuthPolicy | None:
    return db.query(AuthPolicy).filter(AuthPolicy.policy_name == "default").first()


def ensure_account_not_locked(user: User) -> None:
    locked_until = user.locked_until
    if locked_until is not None and locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    if locked_until and locked_until > datetime.now(timezone.utc):
        raise HTTPException(status_code=423, detail="Account temporarily locked due to repeated failed sign-in attempts")


def record_login_failure(db: Session, user: User | None) -> None:
    if not user:
        return
    user.failed_login_attempts = int(user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= MAX_LOGIN_ATTEMPTS:
        user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)
    db.commit()


def reset_login_failures(db: Session, user: User) -> None:
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_otpauth_uri(username: str, secret: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="VAPT Command Center")


def verify_totp_code(secret: str | None, code: str) -> bool:
    if not secret:
        return False
    return bool(pyotp.TOTP(secret).verify(code, valid_window=1))


def generate_email_code() -> str:
    return f"{secrets.randbelow(1000000):06d}"


def create_auth_session(
    db: Session,
    user: User,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
    device_name: str | None = None,
) -> AuthSession:
    session = AuthSession(
        user_id=user.id,
        session_token=secrets.token_urlsafe(24),
        device_name=device_name,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


def touch_auth_session(db: Session, session_token: str | None) -> bool:
    """Refresh last-seen on an active session. Returns False when the session was revoked."""
    if not session_token:
        return True
    session = db.query(AuthSession).filter(AuthSession.session_token == session_token).first()
    if not session:
        return True
    if not session.is_active:
        return False
    session.last_seen_at = datetime.now(timezone.utc)
    db.commit()
    return True


def deactivate_session(db: Session, user: User, session_id: str) -> None:
    session = db.query(AuthSession).filter(AuthSession.id == session_id, AuthSession.user_id == user.id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    session.is_active = False
    db.commit()


def _credentials_exception(detail: str = "Could not validate credentials") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request,
    token: str | None = Depends(oauth2_scheme),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the caller from a JWT access token or a platform API key, then scope the request's
    database session to the caller's tenant (services/tenancy.py).

    API keys are accepted as `Authorization: Bearer vapt_...` or `X-API-Key: vapt_...`.
    """
    from app.services import tenancy

    user = _resolve_user(request, token, x_api_key, db)
    tenancy.bind_request(db, user, request.headers.get("X-Tenant-ID"))
    tenancy.tenant_gate(request, user)
    return user


def _resolve_user(request: Request, token: str | None, x_api_key: str | None, db: Session) -> User:
    api_key = None
    if isinstance(x_api_key, str) and x_api_key.strip():
        api_key = x_api_key.strip()
    elif isinstance(token, str) and token.startswith(API_KEY_PREFIX):
        api_key = token
    if api_key:
        return authenticate_api_key(db, api_key, request)

    if not token:
        raise _credentials_exception("Not authenticated")
    credentials_exception = _credentials_exception()
    try:
        payload = decode_token(token)
        username = payload.get("sub")
        if not username:
            raise credentials_exception
    except JWTError as exc:
        raise credentials_exception from exc

    # Only regular access tokens may be used as bearer credentials (not MFA tickets or SSO state).
    if payload.get("type") not in (None, "access"):
        raise credentials_exception

    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise credentials_exception
    if not touch_auth_session(db, payload.get("sid")):
        raise credentials_exception
    return user


# ---------------------------------------------------------------------------
# Platform API keys
# ---------------------------------------------------------------------------

_api_key_lock = threading.Lock()
_rate_windows: dict[str, deque] = defaultdict(deque)
_last_touch: dict[str, float] = {}

# Account/session self-service and key management stay interactive-only, so a leaked key
# cannot change the owner's password or MFA, revoke sessions, or mint further keys.
_API_KEY_BLOCKED_PATHS = ("/auth/", "/platform/api-keys")
_API_KEY_ALLOWED_PATHS = ("/auth/me", "/auth/status")


def hash_api_key_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def check_api_key_rate_limit(key_id: str, now: float | None = None) -> None:
    """Sliding one-minute window per key (per API process)."""
    limit = API_KEY_RATE_LIMIT_PER_MINUTE
    if limit <= 0:
        return
    now = time.monotonic() if now is None else now
    with _api_key_lock:
        window = _rate_windows[key_id]
        while window and now - window[0] >= 60:
            window.popleft()
        if len(window) >= limit:
            retry_after = max(1, int(60 - (now - window[0])) + 1)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="API key rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )
        window.append(now)


def _should_record_use(key_id: str, now: float) -> bool:
    with _api_key_lock:
        last = _last_touch.get(key_id)
        if last is not None and now - last < API_KEY_TOUCH_INTERVAL_SECONDS:
            return False
        _last_touch[key_id] = now
        return True


def api_key_path_blocked(path: str) -> bool:
    for prefix in ("/api/v1", "/api"):
        if path.startswith(prefix + "/"):
            path = path[len(prefix):]
            break
    if path.rstrip("/") in _API_KEY_ALLOWED_PATHS:
        return False
    return any(path.startswith(blocked) for blocked in _API_KEY_BLOCKED_PATHS)


def cap_role(owner_role: str | None, scope: str | None) -> str:
    """The key's scope, but never more privileged than its owner."""
    owner = normalize_role(owner_role)
    scoped = normalize_role(scope)
    return scoped if ROLE_RANK[scoped] <= ROLE_RANK[owner] else owner


def authenticate_api_key(db: Session, secret: str, request: Request | None = None) -> User:
    """Authenticate a `vapt_...` key; return its owner with the role capped at the key scope."""
    invalid = _credentials_exception("Invalid or disabled API key")
    if not secret.startswith(API_KEY_PREFIX) or len(secret) <= API_KEY_PREFIX_LEN:
        raise invalid
    key = db.query(PublicApiKey).filter(PublicApiKey.key_prefix == secret[:API_KEY_PREFIX_LEN]).first()
    # Always run the constant-time comparison, whether or not the prefix matched a key.
    expected = key.key_hash if key is not None else "0" * 64
    matches = hmac.compare_digest(expected, hash_api_key_secret(secret))
    if key is None or not matches:
        raise invalid
    if not key.enabled or not key.owner_user_id:
        raise invalid
    owner = db.query(User).filter(User.id == key.owner_user_id).first()
    if owner is None or not owner.is_active:
        raise invalid

    method = (request.method if request is not None else "GET").upper()
    path = request.url.path if request is not None else ""
    if path and api_key_path_blocked(path):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API keys cannot manage accounts, sessions or API keys",
        )

    key_id = str(key.id)
    check_api_key_rate_limit(key_id)

    effective = cap_role(owner.role, key.role_scope)
    # Plain (non-mapped) attributes: never flushed to the DB and they survive session expiry,
    # so every later enforce_roles() in this request sees the capped role.
    owner.api_key_role = effective
    owner.api_key_id = key_id
    owner.api_key_name = key.name

    mutating = method not in ("GET", "HEAD", "OPTIONS")
    if mutating or _should_record_use(key_id, time.monotonic()):
        key.last_used_at = datetime.now(timezone.utc)
        db.add(
            AuditLog(
                actor=f"apikey:{key.name}",
                action="api_key.request",
                resource_type="api_key",
                resource_id=key_id,
                details={
                    "method": method,
                    "path": path,
                    "owner": owner.username,
                    "effective_role": effective,
                    "ip": request.client.host if request is not None and request.client else None,
                },
            )
        )
        db.commit()
    return owner


# Canonical platform roles. IAM role names and legacy spellings are mapped onto these.
ROLE_ALIASES = {
    "admin": "admin",
    "administrator": "admin",
    "analyst": "analyst",
    "securityengineer": "analyst",
    "security_engineer": "analyst",
    "engineer": "analyst",
    "auditor": "auditor",
    "viewer": "viewer",
}
CANONICAL_ROLES = ("admin", "analyst", "auditor", "viewer")
# Privilege order used to cap API-key principals. Auditors are read-only, like viewers.
ROLE_RANK = {"viewer": 0, "auditor": 0, "analyst": 1, "admin": 2}


def normalize_role(role: str | None) -> str:
    key = (role or "").strip().lower().replace(" ", "").replace("-", "_")
    return ROLE_ALIASES.get(key, ROLE_ALIASES.get(key.replace("_", ""), "viewer"))


def effective_role(current_user) -> str:
    """Role used for authorization: an API key's capped role, else the user's own role."""
    capped = getattr(current_user, "api_key_role", None)
    return capped if capped else normalize_role(getattr(current_user, "role", None))


def enforce_roles(current_user: User, *roles: str) -> None:
    if not roles:
        return
    allowed = {normalize_role(role) for role in roles}
    # Auditors are read-only users: anything open to viewers is open to auditors.
    if "viewer" in allowed:
        allowed.add("auditor")
    role = effective_role(current_user)
    if role not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{role}' is not permitted for this action",
        )


def require_roles(*roles: str):
    """FastAPI dependency: the caller must be signed in and hold one of `roles`."""

    def checker(current_user: User = Depends(get_current_user)) -> User:
        enforce_roles(current_user, *roles)
        return current_user

    return checker


require_admin = require_roles("admin")
require_analyst = require_roles("admin", "analyst")
