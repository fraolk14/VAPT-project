from datetime import datetime, timedelta, timezone

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
from urllib.parse import urlencode

import requests
from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Query, Request, status
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.auth import AuthPolicy, AuthSession, SSOIdentity, SSOProvider
from app.models.finding import AuditLog
from app.models.user import User, UserGroup
from app.schemas.auth import (
    AuthPolicyResponse,
    AuthPolicyUpdate,
    AuthSessionResponse,
    AuthStatusResponse,
    EmailGatewayStatusResponse,
    MFADisableRequest,
    MFAEmailSetupResponse,
    MFASetupRequest,
    MFATotpSetupResponse,
    MFAVerifyRequest,
    PasswordChangeRequest,
    PasswordForgotRequest,
    SSOProviderCreate,
    SSOProviderResponse,
    StepMFAEnrollFinish,
    StepPasswordRequest,
    StepTicketRequest,
    TokenResponse,
    UserCreate,
    UserGroupCreate,
    UserGroupResponse,
    UserResponse,
    UserUpdate,
)
from app.services.accounts import prepare_new_user, send_onboarding
from app.services.crypto import decrypt_secret, encrypt_secret
from app.services.ldap_auth import authenticate_ldap, ldap_enabled
from app.services.login_security import (
    burn_password_check,
    check_password_policy,
    client_ip,
    email_code_matches,
    hash_code,
    is_local_password_hash,
    issue_step_ticket,
    read_step_ticket,
    throttle_login,
    verify_totp_once,
)
from app.services.mail import email_config_status, send_email_mfa_code, send_password_reset_email
from app.services.security import (
    ALGORITHM,
    SECRET_KEY,
    access_code_required,
    build_otpauth_uri,
    create_access_token,
    create_auth_session,
    deactivate_session,
    decode_token,
    enforce_roles,
    ensure_account_not_locked,
    generate_email_code,
    generate_totp_secret,
    get_auth_policy,
    get_current_user,
    hash_password,
    issue_mfa_ticket,
    normalize_role,
    record_login_failure,
    reset_login_failures,
    verify_access_code,
    verify_password,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Auth"])
FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "http://localhost:18080").rstrip("/")
SSO_STATE_MINUTES = int(os.getenv("SSO_STATE_EXPIRE_MINUTES", "10"))
# E-mail domains whose addresses an IdP vouches for even without an `email_verified` claim
# (e.g. Microsoft Entra ID). Only then may an SSO sign-in attach to an existing local account.
SSO_TRUSTED_EMAIL_DOMAINS = {
    d.strip().lower().lstrip("@") for d in os.getenv("SSO_TRUSTED_EMAIL_DOMAINS", "").split(",") if d.strip()
}
PASSWORD_RESET_MINUTES = 30


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _audit(db: Session, *, actor: str, action: str, resource_type: str, resource_id: str,
           details: dict | None = None, outcome: str = "success") -> None:
    db.add(AuditLog(actor=actor, action=action, resource_type=resource_type, resource_id=str(resource_id),
                    outcome=outcome, details=details or {}))


def _send_email_mfa(user: User) -> None:
    code = generate_email_code()
    user.email_mfa_code = hash_code(code)
    user.email_mfa_expires_at = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=10)
    try:
        send_email_mfa_code(email=user.email, username=user.username, code=code)
    except Exception as exc:
        logger.warning("MFA e-mail to %s failed: %s", user.email, exc)
        raise HTTPException(status_code=503, detail="The verification e-mail could not be sent right now. Try again shortly.") from exc


def _qr_data_uri(text: str) -> str | None:
    try:
        import segno
    except Exception:
        return None
    try:
        return segno.make(text, error="m").svg_data_uri(scale=5, border=2)
    except Exception:
        return None


def _get_provider(db: Session, provider_id: str) -> SSOProvider | None:
    import uuid

    try:
        return db.get(SSOProvider, uuid.UUID(str(provider_id)))
    except (ValueError, TypeError):
        return None


def _sso_available(db: Session) -> bool:
    return db.query(SSOProvider).filter(SSOProvider.enabled.is_(True)).count() > 0


def _local_login_blocked(db: Session, policy: AuthPolicy | None) -> bool:
    """Password sign-in is off when the policy says so, but only while an SSO provider can be used."""
    if not policy:
        return False
    return (not policy.allow_local_login or policy.sso_required) and _sso_available(db)


def _mfa_enrollment_required(policy: AuthPolicy | None, user: User) -> bool:
    # SSO users authenticate (and do MFA) at their identity provider.
    return bool(policy and policy.mfa_required and not user.mfa_enabled and (user.auth_source or "local") in {"local", "ldap"})


def _issue_session(db: Session, request: Request, user: User, device_name: str | None, *, via: str) -> TokenResponse:
    session = create_auth_session(
        db,
        user,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        device_name=device_name or request.headers.get("x-device-name") or "Browser session",
    )
    user.last_login_at = datetime.now(timezone.utc)
    user.last_login_ip = client_ip(request)
    user.last_login_user_agent = request.headers.get("user-agent")
    access_token, expires_in = create_access_token({"sub": user.username, "role": user.role, "sid": session.session_token})
    _audit(db, actor=user.username, action="auth.login", resource_type="user", resource_id=user.id,
           details={"ip_address": user.last_login_ip, "device_name": session.device_name,
                    "auth_source": user.auth_source, "via": via})
    db.commit()
    return TokenResponse(access_token=access_token, token_type="bearer", expires_in=expires_in,
                         session_id=str(session.id), device_name=session.device_name)


def _finish_login(db: Session, request: Request, user: User, device_name: str | None, policy: AuthPolicy | None,
                  *, via: str) -> TokenResponse:
    """Credentials (and MFA, if enrolled) are verified: run the remaining required steps or open a session."""
    if user.must_change_password and is_local_password_hash(user.password_hash):
        ticket, expires = issue_step_ticket(user, "password_change")
        db.commit()
        return TokenResponse(requires_password_change=True, step_ticket=ticket, expires_in=expires, device_name=device_name)
    if _mfa_enrollment_required(policy, user):
        ticket, expires = issue_step_ticket(user, "mfa_enroll")
        db.commit()
        return TokenResponse(requires_mfa_enrollment=True, step_ticket=ticket, expires_in=expires, device_name=device_name)
    return _issue_session(db, request, user, device_name, via=via)


def _check_password_credential(user: User, password: str) -> bool:
    """Verify a password against the account's credential source. Directory users always re-bind."""
    if (user.auth_source or "local") == "ldap" or user.password_hash == "LDAP":
        result = authenticate_ldap(user.username, password)
        if result:
            # The directory decides directory users' roles.
            user.role = normalize_role(result.get("role"))
            if result.get("email") and not user.email:
                user.email = result["email"]
            return True
        return False
    if is_local_password_hash(user.password_hash):
        try:
            return verify_password(password, user.password_hash)
        except Exception:
            return False
    burn_password_check(password)  # SSO-only accounts have no password
    return False


def _verify_second_factor(user: User, code: str | None) -> bool:
    if not user.mfa_enabled or not code:
        return False
    if (user.mfa_delivery_method or "totp") == "email":
        return email_code_matches(user, code)
    return verify_totp_once(user, code)


def _reauthenticate(user: User, password: str | None, code: str | None) -> None:
    """Sensitive account changes need proof beyond the session token."""
    if code and _verify_second_factor(user, code):
        return
    if password and _check_password_credential(user, password):
        return
    raise HTTPException(status_code=403, detail="Confirm with your current password or authenticator code.")


def _provision_ldap_user(db: Session, directory_user: dict) -> User | None:
    username = directory_user["username"]
    email = (directory_user.get("email") or f"{username}@directory.invalid").lower()
    if db.query(User).filter((User.username == username) | (User.email == email)).first():
        # A local account already owns this name/e-mail: never merge it with a directory identity silently.
        return None
    user = User(username=username, email=email, role=normalize_role(directory_user.get("role")),
                password_hash="LDAP", auth_source="ldap")
    db.add(user)
    db.flush()
    _audit(db, actor=username, action="user.provisioned", resource_type="user", resource_id=user.id,
           details={"auth_source": "ldap", "role": user.role})
    return user


# ---------------------------------------------------------------------------
# account administration (legacy /auth/admin endpoints; the UI uses /iam)
# ---------------------------------------------------------------------------


def _create_local_user(db: Session, payload: UserCreate, actor: User) -> tuple[User, dict]:
    existing = db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first()
    if existing:
        raise HTTPException(status_code=409, detail="User already exists")
    if payload.group_name and not db.query(UserGroup).filter(UserGroup.name == payload.group_name).first():
        raise HTTPException(status_code=404, detail="User group not found")
    if payload.password:
        check_password_policy(payload.password, username=payload.username, email=payload.email)
    user = User(username=payload.username, email=payload.email, role=normalize_role(payload.role),
                group_name=payload.group_name, mfa_delivery_method=payload.mfa_delivery_method or "totp",
                mfa_enabled=False, auth_source="local")
    prepare_new_user(user, payload.password)
    db.add(user)
    db.flush()
    _audit(db, actor=actor.username, action="user.create", resource_type="user", resource_id=user.id,
           details={"username": user.username, "role": user.role, "group_name": user.group_name})
    db.commit()
    db.refresh(user)
    return user, send_onboarding(user, password_was_set=bool(payload.password))


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: UserCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    # Self-registration is disabled: only administrators may create accounts.
    enforce_roles(current_user, "admin")
    user, _ = _create_local_user(db, payload, current_user)
    return user


# ---------------------------------------------------------------------------
# sign-in
# ---------------------------------------------------------------------------


@router.post("/login", response_model=TokenResponse)
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    otp_code: str | None = Form(default=None),
    captcha_token: str | None = Form(default=None),
    device_name: str | None = Form(default=None),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    username = (username or "").strip()
    # Per source IP; repeated failures on one account are handled by the account lockout.
    throttle_login(ip, None)
    policy = get_auth_policy(db)
    verify_access_code(policy, captcha_token)

    user = db.query(User).filter((User.username == username) | (User.email == username.lower())).first()
    if user:
        ensure_account_not_locked(user)
        if not _check_password_credential(user, password):
            record_login_failure(db, user)
            _audit(db, actor=username, action="auth.login_failed", resource_type="user", resource_id=user.id,
                   details={"ip_address": ip, "reason": "bad_credentials"}, outcome="failure")
            db.commit()
            raise HTTPException(status_code=401, detail="Invalid credentials")
    else:
        directory_user = authenticate_ldap(username, password) if ldap_enabled() else None
        if not directory_user:
            burn_password_check(password)
        user = _provision_ldap_user(db, directory_user) if directory_user else None
        if not user:
            _audit(db, actor=username[:64] or "-", action="auth.login_failed", resource_type="user", resource_id="-",
                   details={"ip_address": ip, "reason": "unknown_user"}, outcome="failure")
            db.commit()
            raise HTTPException(status_code=401, detail="Invalid credentials")

    if not user.is_active:
        _audit(db, actor=user.username, action="auth.login_failed", resource_type="user", resource_id=user.id,
               details={"ip_address": ip, "reason": "inactive"}, outcome="failure")
        db.commit()
        raise HTTPException(status_code=403, detail="This account is disabled. Contact an administrator.")

    via = "password"
    if _local_login_blocked(db, policy):
        if normalize_role(user.role) != "admin":
            raise HTTPException(status_code=403, detail="Password sign-in is turned off. Sign in with your organization's SSO.")
        via = "break_glass"  # administrators keep password sign-in so a broken IdP cannot lock everyone out

    if user.mfa_enabled:
        if not otp_code:
            if (user.mfa_delivery_method or "totp") == "email":
                _send_email_mfa(user)
                db.commit()
            mfa_ticket, expires_in = issue_mfa_ticket(user.username)
            return TokenResponse(requires_mfa=True, mfa_ticket=mfa_ticket, expires_in=expires_in, device_name=device_name)
        if not _verify_second_factor(user, otp_code):
            record_login_failure(db, user)
            _audit(db, actor=user.username, action="auth.login_failed", resource_type="user", resource_id=user.id,
                   details={"ip_address": ip, "reason": "bad_mfa_code"}, outcome="failure")
            db.commit()
            raise HTTPException(status_code=401, detail="Invalid multi-factor authentication code")
        user.email_mfa_code = None
        user.email_mfa_expires_at = None

    reset_login_failures(db, user)
    return _finish_login(db, request, user, device_name, policy, via=via)


@router.post("/step/password", response_model=TokenResponse)
def complete_password_change_step(payload: StepPasswordRequest, request: Request, db: Session = Depends(get_db)):
    """Forced password change during sign-in (temporary password set by an administrator)."""
    throttle_login(client_ip(request), None, scope="step")
    user = read_step_ticket(db, payload.ticket, "password_change")
    check_password_policy(payload.new_password, username=user.username, email=user.email)
    if verify_password(payload.new_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Choose a password different from the temporary one.")
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    user.password_changed_at = datetime.now(timezone.utc)
    _audit(db, actor=user.username, action="auth.password_changed", resource_type="user", resource_id=user.id,
           details={"reason": "first_sign_in"})
    db.commit()
    return _finish_login(db, request, user, payload.device_name, get_auth_policy(db), via="password")


@router.post("/step/mfa/start", response_model=MFATotpSetupResponse)
def start_mfa_enrollment_step(payload: StepTicketRequest, request: Request, db: Session = Depends(get_db)):
    """MFA enrollment required by policy, during sign-in."""
    throttle_login(client_ip(request), None, scope="step")
    user = read_step_ticket(db, payload.ticket, "mfa_enroll")
    secret = generate_totp_secret()
    user.mfa_pending_secret = secret
    db.commit()
    uri = build_otpauth_uri(user.username, secret)
    return MFATotpSetupResponse(secret=secret, otpauth_url=uri, manual_entry_key=secret, qr_svg=_qr_data_uri(uri))


@router.post("/step/mfa/finish", response_model=TokenResponse)
def finish_mfa_enrollment_step(payload: StepMFAEnrollFinish, request: Request, db: Session = Depends(get_db)):
    throttle_login(client_ip(request), None, scope="step")
    user = read_step_ticket(db, payload.ticket, "mfa_enroll")
    if not user.mfa_pending_secret or not verify_totp_once(user, payload.code, user.mfa_pending_secret):
        raise HTTPException(status_code=400, detail="That code didn't match. Check the time on your phone and try the next code.")
    user.mfa_secret, user.mfa_pending_secret = user.mfa_pending_secret, None
    user.mfa_enabled, user.mfa_delivery_method = True, "totp"
    _audit(db, actor=user.username, action="auth.mfa_enabled", resource_type="user", resource_id=user.id,
           details={"method": "totp", "during": "sign_in"})
    db.commit()
    return _finish_login(db, request, user, payload.device_name, get_auth_policy(db), via="password")


# ---------------------------------------------------------------------------
# passwords
# ---------------------------------------------------------------------------


@router.post("/password/setup")
def set_password_from_link(payload: StepPasswordRequest, request: Request, db: Session = Depends(get_db)):
    """Set a password from an e-mailed one-time link (new account or reset). The link stops working
    as soon as the password changes."""
    throttle_login(client_ip(request), None, scope="setup")
    user = read_step_ticket(db, payload.ticket, "password_setup")
    if not is_local_password_hash(user.password_hash):
        raise HTTPException(status_code=400, detail="This account signs in through your organization's directory or SSO.")
    check_password_policy(payload.new_password, username=user.username, email=user.email)
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    user.password_changed_at = datetime.now(timezone.utc)
    user.failed_login_attempts, user.locked_until = 0, None
    for session in db.query(AuthSession).filter(AuthSession.user_id == user.id, AuthSession.is_active.is_(True)).all():
        session.is_active = False
    _audit(db, actor=user.username, action="auth.password_set", resource_type="user", resource_id=user.id,
           details={"ip_address": client_ip(request)})
    db.commit()
    return {"message": "Password saved. You can sign in now.", "username": user.username}


@router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED)
def forgot_password(payload: PasswordForgotRequest, request: Request, background_tasks: BackgroundTasks,
                    db: Session = Depends(get_db)):
    """Always answers the same way, so it cannot be used to find out which e-mails have accounts."""
    email = (payload.email or "").strip().lower()
    throttle_login(client_ip(request), email, scope="forgot")
    user = db.query(User).filter(User.email == email).first() if email else None
    if user and user.is_active and is_local_password_hash(user.password_hash) and email_config_status().get("configured"):
        ticket, _ = issue_step_ticket(user, "password_setup", minutes=PASSWORD_RESET_MINUTES)
        background_tasks.add_task(_send_reset_safe, user.email, user.username, ticket)
        _audit(db, actor=user.username, action="auth.password_reset_requested", resource_type="user", resource_id=user.id,
               details={"ip_address": client_ip(request)})
        db.commit()
    return {"message": "If that address belongs to an account, a reset link is on its way."}


def _send_reset_safe(email: str, username: str, ticket: str) -> None:
    try:
        send_password_reset_email(email=email, username=username, setup_ticket=ticket, minutes=PASSWORD_RESET_MINUTES)
    except Exception as exc:
        logger.warning("Password reset e-mail to %s failed: %s", email, exc)


@router.post("/password/change")
def change_password(payload: PasswordChangeRequest, request: Request, current_user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    if not is_local_password_hash(current_user.password_hash):
        raise HTTPException(status_code=400, detail="This account's password is managed by your directory or SSO provider.")
    throttle_login(client_ip(request), current_user.username, scope="change")
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=403, detail="Your current password is not correct.")
    check_password_policy(payload.new_password, username=current_user.username, email=current_user.email)
    current_user.password_hash = hash_password(payload.new_password)
    current_user.must_change_password = False
    current_user.password_changed_at = datetime.now(timezone.utc)
    # Sign out every other session; keep the one making this change.
    token = request.headers.get("authorization", "").partition(" ")[2]
    try:
        sid = decode_token(token).get("sid") if token else None
    except JWTError:
        sid = None
    revoked = 0
    for session in db.query(AuthSession).filter(AuthSession.user_id == current_user.id, AuthSession.is_active.is_(True)).all():
        if session.session_token != sid:
            session.is_active = False
            revoked += 1
    _audit(db, actor=current_user.username, action="auth.password_changed", resource_type="user", resource_id=current_user.id,
           details={"other_sessions_signed_out": revoked})
    db.commit()
    return {"message": "Password changed.", "other_sessions_signed_out": revoked}


# ---------------------------------------------------------------------------
# profile and sessions
# ---------------------------------------------------------------------------


@router.get("/me", response_model=UserResponse)
def read_profile(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/status", response_model=AuthStatusResponse)
def read_auth_status(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    active_sessions = db.query(AuthSession).filter(AuthSession.user_id == current_user.id, AuthSession.is_active.is_(True)).count()
    policy = get_auth_policy(db)
    return AuthStatusResponse(
        brute_force_protection=True,
        captcha_enabled=access_code_required(policy),
        mfa_required=(policy.mfa_required if policy else False) or current_user.mfa_enabled,
        active_sessions=active_sessions,
        locked_until=current_user.locked_until,
    )


@router.get("/sessions", response_model=list[AuthSessionResponse])
def list_sessions(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sessions = (
        db.query(AuthSession)
        .filter(AuthSession.user_id == current_user.id)
        .order_by(AuthSession.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        AuthSessionResponse(id=str(s.id), device_name=s.device_name, ip_address=s.ip_address, user_agent=s.user_agent,
                            is_active=s.is_active, last_seen_at=s.last_seen_at, created_at=s.created_at)
        for s in sessions
    ]


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_session(session_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    deactivate_session(db, current_user, session_id)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """End the session behind the presented token, so the token stops working immediately."""
    token = request.headers.get("authorization", "").partition(" ")[2]
    try:
        sid = decode_token(token).get("sid") if token else None
    except JWTError:
        sid = None
    if sid:
        session = db.query(AuthSession).filter(AuthSession.session_token == sid, AuthSession.user_id == current_user.id).first()
        if session:
            session.is_active = False
            db.commit()


# ---------------------------------------------------------------------------
# MFA self-service
# ---------------------------------------------------------------------------


@router.post("/mfa/setup", response_model=MFATotpSetupResponse)
def setup_mfa(payload: MFASetupRequest | None = None, current_user: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    """Start TOTP enrollment. Existing MFA stays active until the new authenticator is confirmed;
    replacing an enrolled method needs the current password or code."""
    if current_user.mfa_enabled:
        _reauthenticate(current_user, payload.password if payload else None, payload.code if payload else None)
    secret = generate_totp_secret()
    current_user.mfa_pending_secret = secret
    db.commit()
    uri = build_otpauth_uri(current_user.username, secret)
    return MFATotpSetupResponse(secret=secret, otpauth_url=uri, manual_entry_key=secret, qr_svg=_qr_data_uri(uri))


@router.post("/mfa/setup-email", response_model=MFAEmailSetupResponse)
def setup_email_mfa(payload: MFASetupRequest | None = None, current_user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    """Send a code to the account's e-mail. E-mail MFA turns on once that code is confirmed (/mfa/verify)."""
    if current_user.mfa_enabled:
        _reauthenticate(current_user, payload.password if payload else None, payload.code if payload else None)
    _send_email_mfa(current_user)
    db.commit()
    return MFAEmailSetupResponse(status="code_sent", delivery_method="email", destination=current_user.email)


@router.post("/mfa/verify", response_model=UserResponse)
def verify_mfa(payload: MFAVerifyRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    method = (payload.method or "totp").lower()
    if method == "email":
        if not email_code_matches(current_user, payload.code):
            raise HTTPException(status_code=400, detail="Invalid or expired code")
        current_user.mfa_delivery_method = "email"
        current_user.mfa_secret = None
        current_user.email_mfa_code = None
        current_user.email_mfa_expires_at = None
    else:
        if not current_user.mfa_pending_secret or not verify_totp_once(current_user, payload.code, current_user.mfa_pending_secret):
            raise HTTPException(status_code=400, detail="Invalid TOTP code")
        current_user.mfa_secret, current_user.mfa_pending_secret = current_user.mfa_pending_secret, None
        current_user.mfa_delivery_method = "totp"
    current_user.mfa_enabled = True
    _audit(db, actor=current_user.username, action="auth.mfa_enabled", resource_type="user", resource_id=current_user.id,
           details={"method": current_user.mfa_delivery_method})
    db.commit()
    db.refresh(current_user)
    return current_user


@router.post("/mfa/disable", response_model=UserResponse)
def disable_mfa(payload: MFADisableRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    policy = get_auth_policy(db)
    if policy and policy.mfa_required and (current_user.auth_source or "local") in {"local", "ldap"}:
        raise HTTPException(status_code=403, detail="Your organization requires MFA. Set up a new method instead of turning it off.")
    if current_user.mfa_enabled:
        _reauthenticate(current_user, payload.password, payload.code)
    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    current_user.mfa_pending_secret = None
    current_user.email_mfa_code = None
    current_user.email_mfa_expires_at = None
    _audit(db, actor=current_user.username, action="auth.mfa_disabled", resource_type="user", resource_id=current_user.id)
    db.commit()
    db.refresh(current_user)
    return current_user


# ---------------------------------------------------------------------------
# /auth/admin (legacy administration API)
# ---------------------------------------------------------------------------


@router.get("/admin/users", response_model=list[UserResponse])
def list_users(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    return db.query(User).order_by(User.created_at.desc()).all()


@router.patch("/admin/users/{user_id}", response_model=UserResponse)
def update_admin_user(user_id: str, payload: UserUpdate, db: Session = Depends(get_db),
                      current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if payload.group_name and not db.query(UserGroup).filter(UserGroup.name == payload.group_name).first():
        raise HTTPException(status_code=404, detail="User group not found")
    if payload.username and payload.username != user.username:
        if db.query(User).filter(User.username == payload.username).first():
            raise HTTPException(status_code=409, detail="Username already exists")
        user.username = payload.username
    if payload.email and payload.email != user.email:
        if db.query(User).filter(User.email == payload.email).first():
            raise HTTPException(status_code=409, detail="Email already exists")
        user.email = payload.email
    if payload.password:
        check_password_policy(payload.password, username=user.username, email=user.email)
        user.password_hash = hash_password(payload.password)
        user.must_change_password = True
        for session in db.query(AuthSession).filter(AuthSession.user_id == user.id, AuthSession.is_active.is_(True)).all():
            session.is_active = False
    if payload.role:
        user.role = normalize_role(payload.role)
    if payload.group_name is not None:
        user.group_name = payload.group_name or None
    if payload.is_active is not None:
        user.is_active = payload.is_active
        if not payload.is_active:
            for session in db.query(AuthSession).filter(AuthSession.user_id == user.id, AuthSession.is_active.is_(True)).all():
                session.is_active = False
    if payload.mfa_enabled is True and not user.mfa_enabled:
        raise HTTPException(status_code=400, detail="Users turn MFA on themselves so they receive the secret. You can only reset it.")
    if payload.mfa_enabled is False:
        user.mfa_enabled = False
        user.mfa_secret = None
        user.mfa_pending_secret = None
        user.email_mfa_code = None
        user.email_mfa_expires_at = None
    _audit(db, actor=current_user.username, action="user.update", resource_type="user", resource_id=user.id,
           details={"username": user.username, "role": user.role, "group_name": user.group_name,
                    "is_active": user.is_active, "password_reset": bool(payload.password)})
    db.commit()
    db.refresh(user)
    return user


@router.delete("/admin/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_admin_user(user_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    if str(current_user.id) == str(user_id):
        raise HTTPException(status_code=400, detail="You cannot delete your own active account.")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    db.query(AuthSession).filter(AuthSession.user_id == user.id).delete(synchronize_session=False)
    _audit(db, actor=current_user.username, action="user.delete", resource_type="user", resource_id=user.id,
           details={"username": user.username, "email": user.email, "role": user.role})
    db.delete(user)
    db.commit()
    return None


@router.post("/admin/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_admin_user(payload: UserCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    user, _ = _create_local_user(db, payload, current_user)
    return user


@router.get("/admin/email/status", response_model=EmailGatewayStatusResponse)
def get_email_gateway_status(current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    return EmailGatewayStatusResponse(**email_config_status())


@router.get("/admin/groups", response_model=list[UserGroupResponse])
def list_user_groups(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    return db.query(UserGroup).order_by(UserGroup.name.asc()).all()


@router.post("/admin/groups", response_model=UserGroupResponse, status_code=status.HTTP_201_CREATED)
def create_user_group(payload: UserGroupCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    if db.query(UserGroup).filter(UserGroup.name == payload.name).first():
        raise HTTPException(status_code=409, detail="User group already exists")
    group = UserGroup(name=payload.name, description=payload.description)
    db.add(group)
    _audit(db, actor=current_user.username, action="group.create", resource_type="group", resource_id=payload.name,
           details={"description": payload.description})
    db.commit()
    db.refresh(group)
    return group


# ---------------------------------------------------------------------------
# policy
# ---------------------------------------------------------------------------


@router.get("/sso/providers", response_model=list[SSOProviderResponse])
def list_sso_providers(db: Session = Depends(get_db)):
    return db.query(SSOProvider).filter(SSOProvider.enabled.is_(True)).order_by(SSOProvider.created_at.desc()).all()


@router.get("/policy", response_model=AuthPolicyResponse)
def read_auth_policy(db: Session = Depends(get_db)):
    """Public sign-in policy. captcha_enabled is the effective value: whether sign-in asks for the access code."""
    policy = get_auth_policy(db)
    if not policy:
        policy = AuthPolicy(policy_name="default", captcha_enabled=False, mfa_required=False, sso_required=False, allow_local_login=True)
        db.add(policy)
        db.commit()
        db.refresh(policy)
    return AuthPolicyResponse(
        policy_name=policy.policy_name,
        captcha_enabled=access_code_required(policy),
        mfa_required=policy.mfa_required,
        sso_required=policy.sso_required,
        allow_local_login=policy.allow_local_login,
        updated_at=policy.updated_at,
    )


@router.post("/admin/policy", response_model=AuthPolicyResponse)
def update_auth_policy(payload: AuthPolicyUpdate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    if (payload.sso_required or not payload.allow_local_login) and not _sso_available(db):
        raise HTTPException(status_code=400, detail="Enable a working SSO provider before requiring SSO, or nobody can sign in.")
    policy = get_auth_policy(db)
    if not policy:
        policy = AuthPolicy(policy_name="default")
        db.add(policy)
    before = {"captcha_enabled": policy.captcha_enabled, "mfa_required": policy.mfa_required,
              "sso_required": policy.sso_required, "allow_local_login": policy.allow_local_login}
    policy.captcha_enabled = payload.captcha_enabled
    policy.mfa_required = payload.mfa_required
    policy.sso_required = payload.sso_required
    policy.allow_local_login = payload.allow_local_login
    _audit(db, actor=current_user.username, action="auth.policy_update", resource_type="auth", resource_id="default",
           details={"before": before, "after": payload.model_dump()})
    db.commit()
    db.refresh(policy)
    return policy


# ---------------------------------------------------------------------------
# SSO (OpenID Connect / OAuth 2.0 authorization code flow with PKCE)
# ---------------------------------------------------------------------------


@router.post("/admin/sso/providers", response_model=SSOProviderResponse)
def create_sso_provider(payload: SSOProviderCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    for url in (payload.login_url, payload.metadata_url, payload.token_url, payload.userinfo_url):
        if url and not re.match(r"^https://", url) and not url.startswith("http://localhost"):
            raise HTTPException(status_code=400, detail="SSO endpoints must use https://")
    provider = SSOProvider(
        name=payload.name, provider_type=payload.provider_type, login_url=payload.login_url,
        metadata_url=payload.metadata_url, client_id=payload.client_id, client_secret=encrypt_secret(payload.client_secret),
        token_url=payload.token_url, userinfo_url=payload.userinfo_url, scope=payload.scope, enabled=True,
    )
    db.add(provider)
    _audit(db, actor=current_user.username, action="auth.sso_provider_create", resource_type="auth", resource_id=payload.name,
           details={"type": payload.provider_type})
    db.commit()
    db.refresh(provider)
    return provider


@router.post("/admin/sso/providers/{provider_id}/toggle", response_model=SSOProviderResponse)
def toggle_sso_provider(provider_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    provider = _get_provider(db, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="SSO provider not found")
    provider.enabled = not provider.enabled
    _audit(db, actor=current_user.username, action="auth.sso_toggle", resource_type="auth", resource_id=str(provider.id),
           details={"enabled": provider.enabled})
    db.commit()
    db.refresh(provider)
    return provider


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _binding_hash(binding: str) -> str:
    return hashlib.sha256(f"sso-binding:{binding}".encode()).hexdigest()


def pkce_verifier(binding: str) -> str:
    """Derived from the browser-held binding, so it never travels through the IdP redirect."""
    return _b64url(hmac.new(SECRET_KEY.encode(), f"pkce:{binding}".encode(), hashlib.sha256).digest())


def pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode()).digest())


def _provider_metadata(provider: SSOProvider) -> dict:
    if provider.metadata_url and provider.provider_type in {"oidc", "oauth2"}:
        try:
            response = requests.get(provider.metadata_url, timeout=15)
            response.raise_for_status()
            return response.json()
        except Exception as exc:
            logger.warning("SSO metadata for %s unavailable: %s", provider.name, exc)
    return {}


def _redirect_uri(provider_id: str) -> str:
    return f"{FRONTEND_BASE_URL}/login?sso_callback=1&provider={provider_id}"


@router.get("/sso/{provider_id}/start")
def start_sso_login(provider_id: str, db: Session = Depends(get_db)):
    provider = _get_provider(db, provider_id)
    if not provider or not provider.enabled:
        raise HTTPException(status_code=404, detail="SSO provider not found")
    binding = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(16)
    state = jwt.encode(
        {"type": "sso_state", "provider_id": provider_id, "bh": _binding_hash(binding), "nonce": nonce,
         "exp": datetime.now(timezone.utc) + timedelta(minutes=SSO_STATE_MINUTES)},
        SECRET_KEY, algorithm=ALGORITHM,
    )
    params = {
        "response_type": "code",
        "client_id": provider.client_id or "",
        "redirect_uri": _redirect_uri(provider_id),
        "scope": provider.scope or "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce_challenge(pkce_verifier(binding)),
        "code_challenge_method": "S256",
    }
    separator = "&" if "?" in provider.login_url else "?"
    # The browser keeps `binding` (sessionStorage) and sends it back with the callback; a callback
    # forged in someone else's browser therefore fails (login CSRF protection).
    return {"redirect_url": f"{provider.login_url}{separator}{urlencode(params)}", "binding": binding}


def _verify_id_token(id_token: str, provider: SSOProvider, metadata: dict, nonce: str) -> dict:
    jwks_uri = metadata.get("jwks_uri")
    if not jwks_uri:
        raise HTTPException(status_code=400, detail="The identity provider's signing keys are unknown (set the metadata URL).")
    try:
        header = jwt.get_unverified_header(id_token)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="The identity provider's ID token is malformed.") from exc
    if str(header.get("alg", "")).upper() not in {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}:
        raise HTTPException(status_code=400, detail="Unsupported ID token algorithm.")
    try:
        keys = requests.get(jwks_uri, timeout=15).json()
        claims = jwt.decode(
            id_token, keys, algorithms=[header.get("alg", "RS256")], audience=provider.client_id,
            issuer=metadata.get("issuer"), options={"verify_at_hash": False},
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail="The identity provider's ID token could not be verified.") from exc
    if not hmac.compare_digest(str(claims.get("nonce") or ""), nonce):
        raise HTTPException(status_code=400, detail="SSO nonce mismatch.")
    return claims


def _email_is_verified(claims: dict) -> bool:
    verified = claims.get("email_verified")
    if verified is True or str(verified).lower() == "true":
        return True
    domain = str(claims.get("email") or "").rsplit("@", 1)[-1].lower()
    return bool(domain) and domain in SSO_TRUSTED_EMAIL_DOMAINS


def _unique_username(db: Session, base: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]", "", base)[:40] or "user"
    candidate, n = base, 1
    while db.query(User).filter(User.username == candidate).first():
        n += 1
        candidate = f"{base}{n}"
    return candidate


def link_sso_identity(db: Session, provider: SSOProvider, claims: dict) -> User:
    """Find or create the platform user for an IdP identity, keyed on (provider, sub).

    An existing local account is only attached when the IdP vouches for the e-mail address, and
    never by username (an IdP username like "admin" must not map onto the local admin)."""
    subject = str(claims.get("sub") or "").strip()
    if not subject:
        raise HTTPException(status_code=400, detail="The identity provider did not return a subject (sub).")
    identity = db.query(SSOIdentity).filter(SSOIdentity.provider_id == provider.id, SSOIdentity.subject == subject).first()
    if identity:
        user = db.get(User, identity.user_id)
        if user:
            identity.last_login_at = datetime.now(timezone.utc)
            return user
        db.delete(identity)
        db.flush()

    email = str(claims.get("email") or "").strip().lower()
    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="The identity provider did not share an e-mail address. Add the 'email' scope.")
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        if not _email_is_verified(claims):
            raise HTTPException(status_code=409, detail="An account with this e-mail already exists. Ask an administrator to link it.")
        user = existing
    else:
        preferred = str(claims.get("preferred_username") or email.split("@")[0]).split("@")[0]
        user = User(username=_unique_username(db, preferred), email=email, password_hash="SSO", role="viewer",
                    auth_source=provider.provider_type or "sso", mfa_enabled=False,
                    full_name=str(claims.get("name") or "")[:200] or None)
        db.add(user)
        db.flush()
        _audit(db, actor=user.username, action="user.provisioned", resource_type="user", resource_id=user.id,
               details={"auth_source": user.auth_source, "provider": provider.name})
    db.add(SSOIdentity(provider_id=provider.id, subject=subject, user_id=user.id, email=email,
                       last_login_at=datetime.now(timezone.utc)))
    return user


@router.get("/sso/{provider_id}/callback", response_model=TokenResponse)
def complete_sso_login(
    provider_id: str,
    request: Request,
    code: str = Query(...),
    state: str = Query(...),
    binding: str = Query(default=""),
    device_name: str | None = Query(default="SSO browser"),
    db: Session = Depends(get_db),
):
    throttle_login(client_ip(request), None, scope="sso")
    provider = _get_provider(db, provider_id)
    if not provider or not provider.enabled:
        raise HTTPException(status_code=404, detail="SSO provider not found")
    try:
        payload = decode_token(state)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid SSO state") from exc
    if payload.get("type") != "sso_state" or payload.get("provider_id") != provider_id:
        raise HTTPException(status_code=400, detail="SSO state validation failed")
    if not binding or not hmac.compare_digest(str(payload.get("bh") or ""), _binding_hash(binding)):
        raise HTTPException(status_code=400, detail="This sign-in was started in a different browser. Start it again here.")
    if provider.provider_type not in {"oidc", "oauth2"} or not provider.client_id:
        raise HTTPException(status_code=400, detail="This provider is not fully configured for callback-based SSO.")

    metadata = _provider_metadata(provider)
    token_url = provider.token_url or metadata.get("token_endpoint")
    userinfo_url = provider.userinfo_url or metadata.get("userinfo_endpoint")
    if not token_url:
        raise HTTPException(status_code=400, detail="This provider has no token endpoint configured.")
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": _redirect_uri(provider_id),
        "client_id": provider.client_id,
        "code_verifier": pkce_verifier(binding),
    }
    secret = decrypt_secret(provider.client_secret)
    if secret:
        form["client_secret"] = secret
    try:
        token_response = requests.post(token_url, data=form, timeout=20)
        token_response.raise_for_status()
        token_payload = token_response.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="The identity provider rejected the sign-in code.") from exc

    claims: dict = {}
    if token_payload.get("id_token"):
        claims = _verify_id_token(token_payload["id_token"], provider, metadata, str(payload.get("nonce") or ""))
    access_token_value = token_payload.get("access_token")
    if userinfo_url and access_token_value:
        try:
            profile = requests.get(userinfo_url, headers={"Authorization": f"Bearer {access_token_value}"}, timeout=20)
            profile.raise_for_status()
            info = profile.json()
            if claims and info.get("sub") and str(info.get("sub")) != str(claims.get("sub")):
                raise HTTPException(status_code=400, detail="SSO user info does not match the ID token.")
            claims = {**info, **claims}
        except HTTPException:
            raise
        except Exception as exc:
            if not claims:
                raise HTTPException(status_code=400, detail="Could not read the user's profile from the identity provider.") from exc
    if not claims:
        raise HTTPException(status_code=400, detail="The identity provider returned no identity.")

    user = link_sso_identity(db, provider, claims)
    if not user.is_active:
        db.commit()
        raise HTTPException(status_code=403, detail="This account is disabled. Contact an administrator.")
    ensure_account_not_locked(user)
    db.flush()
    return _issue_session(db, request, user, device_name, via=f"sso:{provider.name}")
