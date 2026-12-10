import os
import hashlib
import ipaddress
import re
import secrets
import ssl
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from passlib.context import CryptContext
from pydantic import BaseModel, BeforeValidator, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.agent import AgentDevice, AgentEnrollmentToken, SoftwareAllowlist
from app.models.asset import Asset
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.services.orchestrator import _store_findings, _upsert_asset_from_finding
from app.services.security import require_admin

def stored_enrollment_token(raw: str) -> str:
    from app.services.crypto import hash_token

    return "sha256:" + hash_token(raw)


router = APIRouter(prefix="/agent", tags=["Windows Endpoint Agent"])
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Agent payload schemas
def _null_as_empty(value: Any) -> Any:
    # Go agents encode an empty slice as null (a PC where no hotfixes could be listed, say).
    # Rejecting that turned away every check-in from such PCs, so read it as an empty list.
    return [] if value is None else value


StrList = Annotated[list[str], BeforeValidator(_null_as_empty)]
DictList = Annotated[list[dict[str, Any]], BeforeValidator(_null_as_empty)]


class EnrollRequest(BaseModel):
    token: str
    hostname: str
    hardware_id: str | None = None
    os_info: str | None = None
    # The PC's own IPv4 addresses (agents from December 2026 on). Through NAT or Docker the console
    # only sees a gateway address such as 172.18.0.1, so these give the endpoint's real address.
    ip_addresses: StrList = []
    # The source address of the PC's default route: the one it actually uses for the internet.
    primary_ip: str | None = None


class EnrollResponse(BaseModel):
    device_id: str
    agent_key: str
    checkin_interval_sec: int = 14400  # Default 4 hours


MAX_TOKEN_USES = 1000  # most PCs one enrollment token (one install script) may enroll


class TokenGenerateRequest(BaseModel):
    ttl_hours: int = Field(default=72, ge=1, le=720)
    # How many PCs the token may enroll. One downloaded install-agent.ps1 carries one token, so a
    # token for many PCs lets the same script be run on each of them.
    max_uses: int = Field(default=1, ge=1, le=MAX_TOKEN_USES)


class TokenGenerateResponse(BaseModel):
    token: str
    created_at: datetime
    expires_at: datetime
    max_uses: int
    uses_left: int


class TokenCheckRequest(BaseModel):
    # The token, or its SHA-256 (hex). The install script sends the SHA-256, so the token itself
    # only ever leaves the PC through the agent's certificate-pinned enrollment.
    token: str | None = Field(default=None, max_length=200)
    token_sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    # The PC being set up (the install script sends both): its host name, which the agent enrolls
    # as hardware_id, and the DeviceID of the agent already enrolled there, if any.
    hostname: str | None = Field(default=None, max_length=255)
    device_id: str | None = Field(default=None, max_length=64)


class TokenCheckResponse(BaseModel):
    can_enroll: bool
    status: str  # "ok", "used_up", "expired" or "unknown"
    message: str
    max_uses: int | None = None
    uses_left: int | None = None
    expires_at: datetime | None = None
    # This console's record of that PC: "active" (enrolling again would be refused), "revoked"
    # (an administrator must delete it first) or None. Only reported for a token this console knows.
    device_status: str | None = None
    device_id: str | None = None


class AssetFactPayload(BaseModel):
    hostname: str
    domain: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    architecture: str | None = None
    manufacturer: str | None = None
    model: str | None = None
    serial_number: str | None = None
    cpu_info: str | None = None
    ram_gb: float | None = None
    disk_total_gb: float | None = None
    disk_free_gb: float | None = None
    ip_addresses: StrList = []
    primary_ip: str | None = None  # the address the PC uses for the internet (see EnrollRequest)
    mac_addresses: StrList = []
    username: str | None = None
    user_domain: str | None = None
    user_sid: str | None = None
    installed_patches: StrList = []
    bitlocker_status: str | None = None
    antivirus_status: str | None = None
    firewall_status: str | None = None


class CheckinRequest(BaseModel):
    agent_id: str
    collected_at: datetime
    asset: AssetFactPayload
    software_inventory: DictList = []
    misconfigurations: DictList = []
    shadow_it_flags: DictList = []


def _usable_address(value: str | None) -> str | None:
    """value as a normalized IP address if it can identify the endpoint on a network, else None."""
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return None
    return str(ip)


def get_preferred_physical_ip(ip_list: list[str] | None = None, fallback_ip: str | None = None,
                              primary_ip: str | None = None) -> str:
    """
    The endpoint's address to show. Agents from December 2026 on report primary_ip, the source
    address of the PC's default route, i.e. the address it actually uses for the internet; it wins,
    so a virtual adapter (VMware, VirtualBox, Hyper-V) or an idle second network card is not picked.

    For older agents: prefer real LAN subnets (192.168.x.x, then 10.x.x.x), discard Docker bridges
    (172.17-172.20.x), loopback and APIPA, and rank x.x.x.1 lower: on an endpoint that is usually the
    host side of a virtual network, not the address it uses.
    """
    preferred = _usable_address(primary_ip)
    if preferred:
        return preferred

    candidates = []
    for ip in (ip_list or []):
        ip_str = str(ip).strip()
        if not ip_str or ip_str in {"0.0.0.0", "Unknown IP", "127.0.0.1", "localhost"}:
            continue
        if ip_str.startswith("127.") or ip_str.startswith("169.254."):
            continue
        # Discard Docker and virtual bridge subnets
        if ip_str.startswith(("172.17.", "172.18.", "172.19.", "172.20.")):
            continue
        candidates.append(ip_str)

    def ip_rank(ip_str: str) -> int:
        if ip_str.startswith("192.168."):
            rank = 100
        elif ip_str.startswith("10."):
            rank = 90
        elif ip_str.startswith("172."):
            rank = 50
        else:
            rank = 10
        return rank - 20 if ip_str.endswith(".1") else rank

    if candidates:
        candidates.sort(key=ip_rank, reverse=True)
        return candidates[0]

    # Check fallback_ip
    if fallback_ip:
        fb = str(fallback_ip).strip()
        if fb and not fb.startswith(("172.17.", "172.18.", "172.19.", "172.20.", "127.", "169.254.", "0.0.0.0", "Unknown IP")):
            return fb

    return ip_list[0] if (ip_list and len(ip_list) > 0) else (fallback_ip or "127.0.0.1")


def _utc(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def enrollment_token_status(entry: AgentEnrollmentToken | None) -> tuple[str, str]:
    """("ok" | "unknown" | "expired" | "used_up", message for whoever is enrolling a PC)."""
    if entry is None:
        return "unknown", ("This console does not know this enrollment token. Generate a token on the "
                           "Agents page and download install-agent.ps1 again.")
    expires_at = _utc(entry.expires_at)
    if expires_at and expires_at < datetime.now(timezone.utc):
        return "expired", ("This enrollment token expired on " + expires_at.strftime("%Y-%m-%d %H:%M UTC")
                           + ". Generate a new token on the Agents page and download install-agent.ps1 again.")
    if (entry.use_count or 0) >= (entry.max_uses or 1):
        allowed = entry.max_uses or 1
        return "used_up", (f"This enrollment token has already enrolled the {allowed} PC{'s' if allowed != 1 else ''} "
                           "it allows. Generate a new token on the Agents page (with enough PCs) and download "
                           "install-agent.ps1 again.")
    return "ok", "The enrollment token can enroll this PC."


def device_for_hardware_id(db: Session, hardware_id: str | None) -> AgentDevice | None:
    """The enrolled device with this hardware id (the PC's host name; Windows host names ignore case),
    preferring an active one."""
    hardware_id = (hardware_id or "").strip()
    if not hardware_id:
        return None
    matches = db.query(AgentDevice).filter(func.lower(AgentDevice.hardware_id) == hardware_id.lower()).all()
    return next((d for d in matches if d.status == "active"), matches[0] if matches else None)


def _count_token_use(db: Session, entry: AgentEnrollmentToken) -> bool:
    """Count one enrollment against the token; False when it is already used up. The guarded UPDATE
    keeps the count within max_uses even if two enrollments both saw a use left."""
    counted = (
        db.query(AgentEnrollmentToken)
        .filter(AgentEnrollmentToken.id == entry.id,
                AgentEnrollmentToken.use_count < AgentEnrollmentToken.max_uses)
        .update({
            AgentEnrollmentToken.use_count: AgentEnrollmentToken.use_count + 1,
            AgentEnrollmentToken.is_used: AgentEnrollmentToken.use_count + 1 >= AgentEnrollmentToken.max_uses,
        }, synchronize_session=False)
    )
    return counted == 1


@router.post("/enroll", response_model=EnrollResponse)
def enroll_agent_device(request: Request, payload: EnrollRequest, db: Session = Depends(get_db)):
    """Enroll a PC with a token that may enroll a set number of PCs (one by default)."""
    presented = payload.token.strip()
    # Tokens are stored hashed (older plaintext rows are hashed at startup). Lock the row so
    # concurrent enrollments with the same token are counted one after another.
    token_entry = (
        db.query(AgentEnrollmentToken)
        .filter(AgentEnrollmentToken.token == stored_enrollment_token(presented))
        .with_for_update()
        .first()
    )

    token_status, message = enrollment_token_status(token_entry)
    if token_status == "ok" and not _count_token_use(db, token_entry):
        token_status, message = "used_up", ("This enrollment token was just used up by other PCs. Generate a "
                                            "new token on the Agents page (with enough PCs).")
    if token_status != "ok":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)
    # The use is only kept if this enrollment is committed below; a refused enrollment (an already
    # enrolled or revoked PC) is rolled back and does not use the token up.

    # Determine remote client IP from headers or direct socket
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        raw_ip = forwarded_for.split(",")[0].strip()
    else:
        raw_ip = request.client.host if request.client else "Unknown IP"

    client_ip = get_preferred_physical_ip(payload.ip_addresses, raw_ip, payload.primary_ip)

    # The server always assigns the device identity. A client-supplied hardware_id is stored
    # for reference only, so one enrollment token can never overwrite another device's key.
    hardware_id = (payload.hardware_id or "").strip() or None
    if hardware_id:
        existing = device_for_hardware_id(db, hardware_id)
        if existing and existing.status == "revoked":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This device has been revoked. An administrator must delete it before it can re-enroll.",
            )
        if existing and existing.status == "active":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This device is already enrolled. Revoke and delete it in Agent Management to re-enroll.",
            )

    device_id = f"WIN-{secrets.token_hex(6).upper()}"
    raw_agent_key = f"vap_agent_sec_{secrets.token_urlsafe(32)}"
    credential_hash = pwd_context.hash(raw_agent_key)

    device = AgentDevice(
        device_id=device_id,
        hostname=payload.hostname,
        hardware_id=hardware_id,
        credential_hash=credential_hash,
        enrollment_token_ref=presented[:12] + "...",
        status="active",
        ip_address=client_ip,
        os_info=payload.os_info,
    )
    db.add(device)

    # Immediately upsert Asset record so device appears on Assets page instantly upon enrollment
    asset_obj = db.query(Asset).filter(
        (Asset.hostname == payload.hostname) | (Asset.asset_name == payload.hostname)
    ).first()
    if not asset_obj:
        asset_obj = Asset(
            asset_name=payload.hostname,
            hostname=payload.hostname,
            ip_address=client_ip if client_ip != "Unknown IP" else "Enrolled Agent",
            os=payload.os_info or "Windows Endpoint",
            asset_type="Endpoint Workstation",
            environment="prod",
            criticality="medium",
            exposure="internal",
            tags=["managed-agent", "vap-agent-active"],
            business_unit="IT Workstation Fleet",
            risk_score=5.0,
        )
        db.add(asset_obj)
    else:
        if client_ip and client_ip != "Unknown IP":
            asset_obj.ip_address = client_ip

    db.commit()
    db.refresh(device)

    return EnrollResponse(
        device_id=device.device_id,
        agent_key=raw_agent_key,
        checkin_interval_sec=14400,
    )


import traceback

@router.post("/checkin")
def agent_checkin(
    payload: CheckinRequest,
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
    request: Request = None,
    db: Session = Depends(get_db),
):
    """Periodic agent checkin ingestion with per-device key auth and revocation check."""
    try:
        # Find matching device
        device = db.query(AgentDevice).filter(AgentDevice.device_id == payload.agent_id).first()
        if not device:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown agent device.")

        if not pwd_context.verify(x_agent_key, device.credential_hash):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credential.")

        if device.status == "revoked":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent device credential has been revoked.")

        # Resolve real physical adapter IP (excluding Docker/virtual bridge subnets)
        raw_client_ip = request.client.host if (request and request.client) else None
        primary_ip = get_preferred_physical_ip(payload.asset.ip_addresses, raw_client_ip, payload.asset.primary_ip)

        device.last_seen = datetime.now(timezone.utc)
        device.ip_address = primary_ip

        if payload.asset.os_name:
            device.os_info = f"{payload.asset.os_name} {payload.asset.os_version or ''}".strip()

        # 1. Upsert Device Asset Facts into PostgreSQL Asset table
        asset_obj = db.query(Asset).filter(
            (Asset.hostname == payload.asset.hostname) | (Asset.ip_address == primary_ip)
        ).first()


        owner_str = f"{payload.asset.user_domain}\\{payload.asset.username}" if payload.asset.user_domain and payload.asset.username else payload.asset.username

        if not asset_obj:
            asset_obj = Asset(
                asset_name=payload.asset.hostname,
                hostname=payload.asset.hostname,
                ip_address=primary_ip,
                os=payload.asset.os_name,
                asset_type="Endpoint Workstation",
                environment="prod",
                criticality="medium",
                owner=owner_str,
                exposure="internal",
                tags=["managed-agent", "vap-agent-active"],
                business_unit="IT Workstation Fleet",
                risk_score=5.0,
            )
            db.add(asset_obj)
        else:
            asset_obj.hostname = payload.asset.hostname
            asset_obj.ip_address = primary_ip
            if payload.asset.os_name:
                asset_obj.os = payload.asset.os_name
            if owner_str:
                asset_obj.owner = owner_str
            asset_obj.tags = list(set((asset_obj.tags or []) + ["managed-agent", "vap-agent-active"]))
        db.flush()

        # Create dummy scan record to associate agent findings for deduplication
        scan = Scan(
            scan_name=f"Endpoint Checkin - {payload.asset.hostname}",
            scan_type="endpoint",
            tool="endpoint-agent",
            target=primary_ip,
            status="completed",
            progress="100",
        )
        db.add(scan)
        db.flush()

        normalized_findings = []

        # 2. Process Misconfigurations
        for mc in payload.misconfigurations:
            normalized_findings.append({
                "title": mc.get("title") or "Endpoint Misconfiguration",
                "category": "Misconfiguration",
                "source": "endpoint-agent",
                "port": 0,
                "protocol": "local",
                "service": "Windows Host",
                "state": "open",
                "severity": mc.get("severity", "medium"),
                "cvss_score": mc.get("cvss_score", 5.0),
                "cve_id": mc.get("cis_control"),
                "evidence": f"Endpoint: {payload.asset.hostname}\nSetting: {mc.get('title')}\nEvidence: {mc.get('evidence')}",
                "remediation": mc.get("remediation") or "Remediate local security configuration according to CIS Benchmark.",
                "compliance_map": mc.get("compliance_map") or ["CIS Windows Benchmark", "NIST SP 800-53"],
                "finding_metadata": {
                    "hostname": payload.asset.hostname,
                    "ip_address": primary_ip,
                    "user_sid": payload.asset.user_sid,
                    "bitlocker": payload.asset.bitlocker_status,
                    "defender": payload.asset.antivirus_status,
                    "check_key": mc.get("check_key"),
                },
            })

        # 3. Process Shadow IT & Full Software Inventory against Allowlist and Governance tables
        from app.services.software_discovery import process_software_governance
        allowlist_names = {item.name.lower() for item in db.query(SoftwareAllowlist).all()}
        
        for sw in payload.software_inventory:
            sw_name = sw.get("name")
            if not sw_name:
                continue

            # Ingest into Software & SoftwareAsset governance tables (batch processing)
            process_software_governance(
                db,
                software_name=sw_name,
                vendor=sw.get("vendor"),
                version=sw.get("version"),
                category=sw.get("category") or "Application",
                asset_id=str(asset_obj.id) if asset_obj else None,
                installed_path=sw.get("install_location"),
                ip_address=primary_ip,
                hostname=payload.asset.hostname,
                endpoint_name=payload.asset.hostname,
                source="VAP Endpoint Agent",
                commit=False,
                query_nvd=False,
            )


            # Generate security finding for unapproved software drift
            if allowlist_names and sw_name.lower() not in allowlist_names:
                normalized_findings.append({
                    "title": f"Unauthorized Software Drift: {sw_name}",
                    "category": "Shadow IT",
                    "source": "endpoint-agent",
                    "port": 0,
                    "protocol": "local",
                    "service": "Software Inventory",
                    "state": "open",
                    "severity": "high" if sw.get("category") == "RemoteAccess" else "medium",
                    "cvss_score": 6.5,
                    "cve_id": None,
                    "evidence": f"Unsanctioned software '{sw_name}' (Version: {sw.get('version')}) installed on {payload.asset.hostname}.",
                    "remediation": "Uninstall unapproved application or add it to the corporate Software Allowlist policy.",
                    "compliance_map": ["ISO 27001 A.12.6.2", "CIS Control 2.1"],
                    "finding_metadata": {
                        "hostname": payload.asset.hostname,
                        "software_name": sw_name,
                        "version": sw.get("version"),
                        "vendor": sw.get("vendor"),
                        "install_location": sw.get("install_location"),
                    },
                })

        for flag in payload.shadow_it_flags:
            normalized_findings.append({
                "title": flag.get("title") or "Shadow IT Finding",
                "category": "Shadow IT",
                "source": "endpoint-agent",
                "port": 0,
                "protocol": "local",
                "service": "System Inspection",
                "state": "open",
                "severity": flag.get("severity", "high"),
                "cvss_score": 7.0,
                "cve_id": None,
                "evidence": f"Endpoint: {payload.asset.hostname}\nFlag: {flag.get('title')}\nDetails: {flag.get('evidence')}",
                "remediation": flag.get("remediation") or "Review unauthorized tool or storage client and enforce policy.",
                "compliance_map": ["CIS Control 2.3", "NIST CSF PR.DS-1"],
                "finding_metadata": {
                    "hostname": payload.asset.hostname,
                    "ip_address": primary_ip,
                    "tool_type": flag.get("type"),
                },
            })

        # Store normalized findings using standard platform deduplication
        if normalized_findings:
            _store_findings(db, scan, normalized_findings)

        db.commit()
        return {"status": "success", "processed_findings": len(normalized_findings)}
    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Checkin error: {str(e)}")


# Admin Token & Device Management Endpoints
@router.post("/tokens/generate", response_model=TokenGenerateResponse)
def generate_enrollment_token(
    payload: TokenGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Generate an agent enrollment token that may enroll up to max_uses PCs (one by default)."""
    raw_token = f"vap_tok_{secrets.token_hex(16)}"
    expires_at = datetime.now(timezone.utc) + timedelta(hours=payload.ttl_hours)

    entry = AgentEnrollmentToken(
        token=stored_enrollment_token(raw_token),
        created_by=current_user.username,
        is_used=False,
        max_uses=payload.max_uses,
        use_count=0,
        expires_at=expires_at,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    # The raw token is shown once; only its hash is stored.
    return TokenGenerateResponse(
        token=raw_token,
        created_at=entry.created_at,
        expires_at=entry.expires_at,
        max_uses=entry.max_uses,
        uses_left=entry.max_uses - entry.use_count,
    )


@router.post("/tokens/check", response_model=TokenCheckResponse)
def check_enrollment_token(payload: TokenCheckRequest, db: Session = Depends(get_db)):
    """Whether a token can still enroll a PC, without using it. The install script asks this before
    it removes an earlier agent, and the Agents page uses it to show how many PCs are left."""
    if payload.token_sha256:
        stored = "sha256:" + payload.token_sha256.lower()
    elif payload.token and payload.token.strip():
        stored = stored_enrollment_token(payload.token.strip())
    else:
        raise HTTPException(status_code=422, detail="Send the enrollment token or its SHA-256.")
    entry = db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.token == stored).first()
    token_status, message = enrollment_token_status(entry)
    if entry is None:
        # Nothing about devices for an unknown token: this endpoint has no login.
        return TokenCheckResponse(can_enroll=False, status=token_status, message=message)
    # The PC's own enrollment (by its DeviceID) first, so a renamed PC is still recognised; then
    # whatever the host name is enrolled as, which is what /agent/enroll refuses on.
    device = None
    if payload.device_id and payload.device_id.strip():
        device = db.query(AgentDevice).filter(AgentDevice.device_id == payload.device_id.strip()).first()
    if device is None:
        device = device_for_hardware_id(db, payload.hostname)
    max_uses = entry.max_uses or 1
    return TokenCheckResponse(
        can_enroll=token_status == "ok",
        status=token_status,
        message=message,
        max_uses=max_uses,
        uses_left=max(0, max_uses - (entry.use_count or 0)),
        expires_at=_utc(entry.expires_at),
        device_status=device.status if device else None,
        device_id=device.device_id if device else None,
    )


@router.get("/devices")
def list_agent_devices(db: Session = Depends(get_db), _admin: User = Depends(require_admin)):
    """List all registered agent devices."""
    devices = db.query(AgentDevice).order_by(AgentDevice.last_seen.desc()).all()
    now = datetime.now(timezone.utc)
    return [
        {
            "id": str(d.id),
            "device_id": d.device_id,
            "hostname": d.hostname,
            "hardware_id": d.hardware_id,
            "status": d.status,
            "health": agent_health(d.status, d.last_seen, now),
            "ip_address": d.ip_address,
            "os_info": d.os_info,
            "first_seen": d.first_seen,
            "last_seen": d.last_seen,
        }
        for d in devices
    ]


def agent_health(status: str | None, last_seen, now) -> str:
    """online / stale / offline from the last check-in (agents check in every 4 hours), as the Agents page shows it."""
    if status == "revoked":
        return "revoked"
    if last_seen is None:
        return "offline"
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    hours = (now - last_seen).total_seconds() / 3600
    return "online" if hours <= 4.5 else "stale" if hours <= 24 else "offline"


@router.post("/devices/{device_id}/revoke")
def revoke_agent_device(device_id: str, db: Session = Depends(get_db), _admin: User = Depends(require_admin)):
    """Revoke an agent device credential immediately blocking subsequent checkins."""
    device = db.query(AgentDevice).filter(AgentDevice.device_id == device_id).first()
    if not device:
        try:
            device = db.query(AgentDevice).filter(AgentDevice.id == uuid.UUID(device_id)).first()
        except Exception:
            pass

    if not device:
        raise HTTPException(status_code=404, detail="Agent device not found.")

    device.status = "revoked"
    db.commit()
    return {"status": "success", "message": f"Device '{device.hostname}' credential has been revoked."}


@router.delete("/devices/{device_id}")
def delete_agent_device(device_id: str, db: Session = Depends(get_db), _admin: User = Depends(require_admin)):
    """Remove a revoked device so the endpoint can enroll again with a fresh token."""
    device = db.query(AgentDevice).filter(AgentDevice.device_id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Agent device not found.")
    if device.status != "revoked":
        raise HTTPException(status_code=400, detail="Revoke the device before deleting it.")
    db.delete(device)
    db.commit()
    return {"status": "success", "message": f"Device '{device.hostname}' was deleted and may re-enroll."}


def _agent_binary_path() -> str | None:
    for path in (
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "bin", "vap-agent.exe")),
        "/app/bin/vap-agent.exe",
    ):
        if os.path.exists(path):
            return path
    return None


_HASH_CACHE: dict[tuple[str, float, int], str] = {}


def agent_binary_sha256() -> str | None:
    path = _agent_binary_path()
    if not path:
        return None
    stat = os.stat(path)
    key = (path, stat.st_mtime, stat.st_size)
    if key not in _HASH_CACHE:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        _HASH_CACHE.clear()
        _HASH_CACHE[key] = digest.hexdigest().upper()
    return _HASH_CACHE[key]


_FEATURES_RE = re.compile(rb"VAP_AGENT_FEATURES=([a-z0-9,\-]*);")
_VCS_RE = {key: re.compile(rb"vcs\." + key.encode() + rb"=([0-9A-Za-z:\-]+)") for key in ("revision", "time", "modified")}
_INFO_CACHE: dict[tuple[str, float, int], dict[str, Any]] = {}

OUTDATED_AGENT = (
    "The agent this console serves is out of date: it cannot pin this console's self-signed or internal-CA "
    "certificate, so enrollment fails with 'certificate signed by unknown authority'. Rebuild it with "
    "agent/build_agent.cmd (it writes backend/bin/vap-agent.exe), then rebuild the API image."
)


def agent_binary_info() -> dict[str, Any] | None:
    """What the served agent can do, read from the .exe itself: the features it declares
    (VAP_AGENT_FEATURES=...; agents built before December 2026 declare none) and the commit Go
    stamped into it at build time."""
    path = _agent_binary_path()
    if not path:
        return None
    stat = os.stat(path)
    key = (path, stat.st_mtime, stat.st_size)
    if key not in _INFO_CACHE:
        with open(path, "rb") as handle:
            blob = handle.read()
        found = _FEATURES_RE.search(blob)
        features = [f for f in found.group(1).decode().split(",") if f] if found else []
        vcs = {name: (m.group(1).decode() if (m := rx.search(blob)) else None) for name, rx in _VCS_RE.items()}
        _INFO_CACHE.clear()
        _INFO_CACHE[key] = {
            "sha256": agent_binary_sha256(),
            "size": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
            "features": features,
            "supports_tls_pin": "tls-pin" in features,
            "commit": vcs["revision"],
            "commit_time": vcs["time"],
            "uncommitted_changes": {"true": True, "false": False}.get(vcs["modified"] or ""),
        }
    return _INFO_CACHE[key]


def console_certificate_sha256() -> str | None:
    """SHA-256 of the console's TLS certificate (shared read-only from the frontend container), used
    to pin self-signed / internal-CA certificates in the installer and the agent."""
    path = os.getenv("TLS_CERT_FILE", "/tls/tls.crt")
    try:
        with open(path, "r", encoding="ascii") as handle:
            pem = handle.read()
        der = ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN CERTIFICATE-----"):])
    except (OSError, ValueError):
        return None
    return hashlib.sha256(der).hexdigest().upper()


@router.get("/enrollment-info")
def enrollment_info(_admin: User = Depends(require_admin)):
    """What the Agents page needs to hand endpoints a working enrollment: the console certificate's
    fingerprint (for --cert-sha256) and whether the agent this console serves can use it."""
    agent = agent_binary_info()
    pin = console_certificate_sha256()
    warnings = []
    if agent is None:
        warnings.append("This console has no agent to hand out. Build it with agent/build_agent.cmd "
                        "(it writes backend/bin/vap-agent.exe), then rebuild the API image.")
    elif pin and not agent["supports_tls_pin"]:
        warnings.append(OUTDATED_AGENT)
    # Where other PCs reach this console. The Agents page uses it when it is itself opened on
    # localhost, an address that would send every PC back to itself.
    return {"console_cert_sha256": pin, "agent": agent, "warnings": warnings, "console_url": agent_console_url()}


@router.get("/download")
def download_agent_binary():
    """Download the compiled Go Windows Endpoint Agent static executable."""
    binary_path = _agent_binary_path()
    if not binary_path:
        raise HTTPException(status_code=404, detail="Agent binary not yet compiled. Run build script.")
    headers = {"Content-Disposition": 'attachment; filename="vap-agent.exe"'}
    sha = agent_binary_sha256()
    if sha:
        headers["X-Content-SHA256"] = sha
    return FileResponse(binary_path, filename="vap-agent.exe", media_type="application/octet-stream", headers=headers)


_TOKEN_RE = re.compile(r"^vap_tok_[0-9a-f]{32}$")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?$")
_LOOPBACK_HOST_RE = re.compile(r"^(localhost|.+\.localhost|127(\.\d{1,3}){3}|::1)$", re.IGNORECASE)


def is_loopback_url(url: str | None) -> bool:
    """localhost, 127.x.x.x or [::1]: an address that only reaches the PC it is used on."""
    from urllib.parse import urlsplit

    try:
        host = urlsplit((url or "").strip()).hostname or ""
    except ValueError:
        return False
    return bool(_LOOPBACK_HOST_RE.match(host))


def agent_console_url() -> str | None:
    """The address other PCs use to reach this console: AGENT_CONSOLE_URL, else FRONTEND_BASE_URL,
    and only if it is not a loopback address (those never reach the console from another PC)."""
    for name in ("AGENT_CONSOLE_URL", "FRONTEND_BASE_URL"):
        url = os.getenv(name, "").strip().rstrip("/")
        if url and _URL_RE.match(url) and not is_loopback_url(url):
            return url
    return None

_PIN_HELPER = r"""
# Trust the console's own certificate (pinned by fingerprint) even if it is self-signed or issued
# by an internal CA these endpoints do not know yet. Any other certificate is still rejected.
if (-not ([System.Management.Automation.PSTypeName]'VapCertPin').Type) {
    Add-Type -TypeDefinition @"
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class VapCertPin {
    public static string Pin;
    public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (errors == SslPolicyErrors.None) { return true; }
        if (cert == null || String.IsNullOrEmpty(Pin)) { return false; }
        using (SHA256 sha = SHA256.Create()) {
            string hash = BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "");
            return String.Equals(hash, Pin, StringComparison.OrdinalIgnoreCase);
        }
    }
    public static void Install(string pin) {
        Pin = pin;
        ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Check);
    }
}
"@
}
[VapCertPin]::Install($ServerCertSha256)
"""


@router.get("/installer-script")
def download_installer_script(
    token: str = Query(default=""),
    backend_url: str = Query(default=""),
):
    """Generate GPO / Intune PowerShell installation script for silent deployment.

    Both values are strictly validated before being written into the script so a crafted link
    cannot inject PowerShell. The server address comes from the console (the address the admin
    is using) or FRONTEND_BASE_URL; it must be reachable from the endpoints being enrolled, so a
    localhost / 127.x address is replaced by AGENT_CONSOLE_URL (see agent_console_url) when set.

    The script refuses to install a binary whose SHA-256 differs from the one the server reports
    here (so a tampered download, e.g. over plain HTTP, is never run as SYSTEM), pins the console's
    TLS certificate, and restricts the install folder to SYSTEM and Administrators.
    """
    safe_token = token if _TOKEN_RE.match(token or "") else "PASTE_ENROLLMENT_TOKEN_HERE"
    candidate = (backend_url or os.getenv("FRONTEND_BASE_URL", "")).strip().rstrip("/")
    if not candidate or is_loopback_url(candidate):
        # Opened on localhost, the console would send every PC back to itself.
        candidate = agent_console_url() or candidate
    safe_url = candidate if _URL_RE.match(candidate) else "https://YOUR_SERVER_ADDRESS"
    binary_sha = agent_binary_sha256() or ""
    cert_sha = console_certificate_sha256() if safe_url.startswith("https://") else None
    pin_block = _PIN_HELPER if cert_sha else ""
    agent = agent_binary_info()
    outdated_block = (
        f'throw "{OUTDATED_AGENT} Nothing was installed."\n' if cert_sha and agent and not agent["supports_tls_pin"] else ""
    )
    http_warning = (
        'Write-Warning "The console address uses plain HTTP. The agent binary is still verified by its SHA-256, '
        'but the agent key will travel unencrypted. Use the https:// console address."\n'
        if safe_url.startswith("http://") else ""
    )
    loopback_warning = (
        f'Write-Warning "This script was made for {safe_url}, an address that only reaches the PC it runs on. '
        'On any other PC, download install-agent.ps1 again with the console opened by its network address '
        '(or set AGENT_CONSOLE_URL on the console)."\n'
        if is_loopback_url(safe_url) else ""
    )
    ps_content = f"""#Requires -RunAsAdministrator
# VAP Windows Endpoint Agent - install script (one PC, or many through Intune / a GPO startup script).
# Run it in an administrator PowerShell by its full path (that prompt starts in C:\\Windows\\System32):
#   powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\install-agent.ps1"
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$BackendUrl = "{safe_url}"
$EnrollmentToken = "{safe_token}"
$ExpectedSha256 = "{binary_sha}"
$ServerCertSha256 = "{cert_sha or ''}"
$InstallDir = "$env:ProgramFiles\\VAP\\Agent"
$ExePath = "$InstallDir\\vap-agent.exe"

if ($EnrollmentToken -notmatch '^vap_tok_[0-9a-f]{{32}}$') {{
    throw "This script has no enrollment token. On the console's Agents page, generate a token and download install-agent.ps1 again (or put the token in place of PASTE_ENROLLMENT_TOKEN_HERE above). Nothing was changed."
}}
{outdated_block}{http_warning}{loopback_warning}{pin_block}
# Before anything on this PC is changed, ask the console whether this PC is enrolled already and
# whether the token can still enroll a PC. Only the token's SHA-256 is sent; nothing is used up.
$Hostname = [System.Net.Dns]::GetHostName()  # what the agent enrolls as (Go's os.Hostname)
$OldService = Get-Service -Name "VAPAgent" -ErrorAction SilentlyContinue
$LocalDeviceId = (Get-ItemProperty -Path "HKLM:\\SOFTWARE\\VAP\\Agent" -Name "DeviceID" -ErrorAction SilentlyContinue).DeviceID
Write-Host "Checking this PC ($Hostname) and the enrollment token with the console at $BackendUrl..."
$Sha = [System.Security.Cryptography.SHA256]::Create()
$TokenSha256 = -join ($Sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($EnrollmentToken)) | ForEach-Object {{ $_.ToString("x2") }})
$Check = @{{ UseBasicParsing = $true; Method = "Post"; Uri = "$BackendUrl/api/agent/tokens/check"; ContentType = "application/json"; Body = (@{{ token_sha256 = $TokenSha256; hostname = $Hostname; device_id = $LocalDeviceId }} | ConvertTo-Json) }}
if ($ServerCertSha256 -and $PSVersionTable.PSVersion.Major -ge 6) {{ $Check.SkipCertificateCheck = $true }}
try {{
    $TokenCheck = Invoke-RestMethod @Check
}} catch {{
    throw "Could not reach the console at $BackendUrl to check the enrollment token ($($_.Exception.Message)). Make sure this PC can reach that address. Nothing was changed."
}}

# Download the agent this console serves, check it against the SHA-256 the console published, and
# put it at $Target (stopping the service first when it runs from there).
function Install-VerifiedAgent([string]$Target) {{
    $TempExe = "$Target.download"
    $Download = @{{ UseBasicParsing = $true; Uri = "$BackendUrl/api/agent/download"; OutFile = $TempExe }}
    # PowerShell 7 ignores the certificate pin above; the file is still checked against its SHA-256 below.
    if ($ServerCertSha256 -and $PSVersionTable.PSVersion.Major -ge 6) {{ $Download.SkipCertificateCheck = $true }}
    Invoke-WebRequest @Download

    if (-not $ExpectedSha256) {{
        Remove-Item -Force $TempExe
        throw "The server did not publish the agent's SHA-256; refusing to install an unverified binary."
    }}
    $ActualSha256 = (Get-FileHash -Algorithm SHA256 -Path $TempExe).Hash
    if ($ActualSha256 -ne $ExpectedSha256) {{
        Remove-Item -Force $TempExe
        throw "Agent binary integrity check failed (expected $ExpectedSha256, got $ActualSha256). Not installed."
    }}
    $Signature = Get-AuthenticodeSignature -FilePath $TempExe
    if ($Signature.Status -eq "Valid") {{
        Write-Host "Agent binary is signed by: $($Signature.SignerCertificate.Subject)"
    }} else {{
        Write-Warning "Agent binary is not Authenticode-signed (status: $($Signature.Status)); integrity was verified by SHA-256."
    }}
    $Service = Get-Service -Name "VAPAgent" -ErrorAction SilentlyContinue
    if ($Service -and $Service.Status -ne "Stopped") {{
        Stop-Service -Name "VAPAgent" -Force
        $Service.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(60))
    }}
    if (Test-Path $Target) {{ Remove-Item -Force $Target }}
    Move-Item -Force $TempExe $Target
}}
if ($TokenCheck.device_status -eq "active") {{
    if ($OldService -and $LocalDeviceId -and $LocalDeviceId -eq $TokenCheck.device_id) {{
        # Run again on an enrolled PC (a GPO startup script runs at every boot): keep the enrollment,
        # bring the agent up to date, and make sure it starts with Windows and is running.
        $CurrentExe = ((Get-CimInstance Win32_Service -Filter "Name='VAPAgent'").PathName).Trim().Trim('"')
        if ((Get-FileHash -Algorithm SHA256 -Path $CurrentExe -ErrorAction SilentlyContinue).Hash -ne $ExpectedSha256) {{
            Write-Host "Updating the VAP Agent at $CurrentExe..."
            Install-VerifiedAgent $CurrentExe
        }}
        # Starts with Windows (delayed), restarts after a failure, and a start task covers a missed boot start.
        & "$CurrentExe" install
        if ($LASTEXITCODE -ne 0) {{ Write-Warning "Could not set the agent service to start with Windows (exit code $LASTEXITCODE)." }}
        if ((Get-Service -Name "VAPAgent").Status -ne "Running") {{ Start-Service -Name "VAPAgent" }}
        Write-Host "This PC is already enrolled with this console as $LocalDeviceId. Its agent is up to date and running."
        exit 0
    }}
    throw "This console already has an active agent for this PC ($Hostname) as $($TokenCheck.device_id), so it would refuse to enroll it again. To reinstall, revoke and then delete $($TokenCheck.device_id) on the Agents page, then run this script again. Nothing was changed."
}}
if ($TokenCheck.device_status -eq "revoked") {{
    throw "This PC ($Hostname) is revoked on the console as $($TokenCheck.device_id). An administrator must delete it on the Agents page before it can enroll again. Nothing was changed."
}}
if (-not $TokenCheck.can_enroll) {{
    throw "$($TokenCheck.message) Nothing was changed."
}}
Write-Host "The enrollment token can enroll $($TokenCheck.uses_left) more PC(s) (of $($TokenCheck.max_uses)); it expires $($TokenCheck.expires_at)."

# Start clean: remove an earlier VAP Agent service (wherever its .exe was) and its old enrollment
# (one this console no longer has, or one with another console).
if ($OldService) {{
    Write-Host "Removing the existing VAP Agent service..."
    if ($OldService.Status -ne "Stopped") {{ Stop-Service -Name "VAPAgent" -Force -ErrorAction SilentlyContinue }}
    & sc.exe delete VAPAgent | Out-Null
    Start-Sleep -Seconds 2
}}
Remove-Item -Path "HKLM:\\SOFTWARE\\VAP\\Agent" -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "Creating installation directory at $InstallDir..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
# Only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) may read or change the agent and its key.
& icacls.exe "$InstallDir" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

Write-Host "Downloading VAP Agent binary..."
Install-VerifiedAgent $ExePath

if ($ServerCertSha256) {{
    $RegPath = "HKLM:\\SOFTWARE\\VAP\\Agent"
    New-Item -Path $RegPath -Force | Out-Null
    Set-ItemProperty -Path $RegPath -Name "TLSPinSHA256" -Value $ServerCertSha256
}}

Write-Host "Enrolling endpoint with VAP platform..."
& "$ExePath" enroll --url "$BackendUrl" --token "$EnrollmentToken"
if ($LASTEXITCODE -ne 0) {{ throw "Enrollment failed (exit code $LASTEXITCODE)." }}

Write-Host "Installing VAP Windows Service (starts with Windows, restarts after a failure)..."
& "$ExePath" install
if ($LASTEXITCODE -ne 0) {{ throw "Installing the service failed (exit code $LASTEXITCODE)." }}

Write-Host "Starting VAP Windows Service..."
& "$ExePath" start

Write-Host "VAP Windows Endpoint Agent successfully deployed."
"""
    return Response(content=ps_content, media_type="text/plain", headers={"Content-Disposition": "attachment; filename=install-agent.ps1"})
