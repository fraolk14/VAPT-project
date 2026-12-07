from datetime import datetime
import ipaddress
import re
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.schemas.finding import FindingOut


FQDN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$"
)


def validate_network_target(value: str) -> str:
    normalized = value.strip()
    if not normalized:
        raise ValueError("Target is required.")

    if "/" in normalized:
        try:
            network = ipaddress.ip_network(normalized, strict=False)
        except ValueError:
            network = None
        if network:
            if network.version != 4:
                raise ValueError("Network block scanning currently supports IPv4 CIDR ranges only.")
            if network.num_addresses > 256:
                raise ValueError("Network block scans are limited to /24 or smaller ranges for safety.")
            return str(network)

    try:
        ipaddress.ip_address(normalized)
        return normalized
    except ValueError:
        pass

    if FQDN_PATTERN.fullmatch(normalized):
        return normalized.rstrip(".")

    raise ValueError("Target must be a valid IP address or fully qualified domain name.")


class ScanCreate(BaseModel):
    scan_name: str
    scan_type: str
    tool: str
    target: str
    profile: str = "standard"
    schedule: Optional[str] = None
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str, info):
        tool = (info.data.get("tool") or "").lower() if info.data else ""
        if tool == "openvas":
            return validate_network_target(value)
        return value.strip()


def _node_label(value: Optional[str]) -> Optional[str]:
    value = (value or "").strip()
    if not value:
        return None
    import re

    if not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", value):
        raise ValueError("node_label may contain letters, digits, '.', '_' and '-' (60 characters at most)")
    return value


class NetworkScanRequest(BaseModel):
    target: str
    label: Optional[str] = None
    # Run on scanner nodes with this label (e.g. a branch-office node); empty = any node.
    node_label: Optional[str] = None
    # Stored credentials for authenticated (credentialed) scanning.
    credential_ids: list[str] = Field(default_factory=list)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        return validate_network_target(value)

    @field_validator("node_label")
    @classmethod
    def validate_node_label(cls, value: Optional[str]) -> Optional[str]:
        return _node_label(value)


class WebScanRequest(BaseModel):
    target: str
    label: Optional[str] = None
    # auto: fast for internal hosts, balanced for public sites; or polite / balanced / fast.
    pace: str = "auto"
    node_label: Optional[str] = None
    # Stored web login profile for authenticated scanning.
    auth_profile_id: Optional[str] = None

    @field_validator("pace")
    @classmethod
    def validate_pace(cls, value: str) -> str:
        value = (value or "auto").strip().lower()
        if value not in {"auto", "polite", "balanced", "normal", "fast"}:
            raise ValueError("pace must be auto, polite, balanced or fast")
        return value

    @field_validator("node_label")
    @classmethod
    def validate_node_label(cls, value: Optional[str]) -> Optional[str]:
        return _node_label(value)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        return value.strip()


class ScanResponse(BaseModel):
    scan_name: str
    scan_type: str
    tool: str
    target: str
    profile: str = "standard"
    schedule: Optional[str] = None
    id: UUID
    status: str
    progress: str
    engine_metadata: dict[str, Any]
    result_summary: dict[str, Any]
    error_message: Optional[str] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    node_label: Optional[str] = None
    claimed_by: Optional[str] = None
    attempts: Optional[int] = None
    priority: Optional[int] = None

    class Config:
        from_attributes = True
        populate_by_name = True


class ScanDebugResponse(BaseModel):
    id: UUID
    scan_name: str
    tool: str
    status: str
    target: str
    progress: str
    error_message: Optional[str] = None
    engine_metadata: dict[str, Any] = Field(default_factory=dict)
    result_summary: dict[str, Any] = Field(default_factory=dict)
    related_findings: list[FindingOut] = Field(default_factory=list)
    audit_trail: list[dict[str, Any]] = Field(default_factory=list)


class ScanJobCreateSchema(BaseModel):
    name: str
    engine: str = "Network"  # "Network", "Web", "Mobile"
    target: str
    target_type: str = "IP"  # "IP", "Domain", "CIDR", "URL", "APK"
    scheduled_at: Optional[datetime] = None
    schedule_interval: Optional[str] = None  # "Daily", "Weekly", "Monthly"
    asset_id: Optional[str] = None


class ScanJobResponseSchema(BaseModel):
    id: int
    name: str
    engine: str
    target: str
    target_type: str
    status: str
    progress: int
    scheduled_at: Optional[datetime] = None
    schedule_interval: Optional[str] = None
    created_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    asset_id: Optional[str] = None
    user_id: Optional[str] = None

    class Config:
        from_attributes = True

