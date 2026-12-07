from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.schemas.scan import validate_network_target

SCHEDULABLE_TOOLS = {"openvas": "network", "zap": "web"}
MIN_CADENCE_MINUTES = 15
MAX_CADENCE_MINUTES = 366 * 24 * 60


class ScheduledScanCreate(BaseModel):
    job_name: str = Field(min_length=1, max_length=160)
    scan_type: str | None = None
    tool: str
    target: str = Field(min_length=1, max_length=500)
    profile: str = "standard"
    cadence_minutes: int = Field(default=1440, ge=MIN_CADENCE_MINUTES, le=MAX_CADENCE_MINUTES)
    options: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    first_run_at: datetime | None = None

    @field_validator("tool")
    @classmethod
    def validate_tool(cls, value: str) -> str:
        tool = (value or "").strip().lower()
        if tool in {"network", "nmap"}:
            tool = "openvas"
        if tool in {"web"}:
            tool = "zap"
        if tool not in SCHEDULABLE_TOOLS:
            raise ValueError("Only network (openvas) and web (zap) assessments can be scheduled.")
        return tool

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str, info):
        tool = (info.data.get("tool") or "").lower() if info.data else ""
        if tool == "openvas":
            return validate_network_target(value)
        return value.strip()

    @field_validator("options")
    @classmethod
    def validate_options(cls, value: dict[str, Any]) -> dict[str, Any]:
        allowed = {"pace", "node_label", "auth_profile_id", "credential_ids", "compliance_pack"}
        unknown = set(value or {}) - allowed
        if unknown:
            raise ValueError(f"Unsupported schedule option(s): {', '.join(sorted(unknown))}")
        value = dict(value or {})
        if value.get("compliance_pack"):
            from app.services.compliance_packs import PACK_IDS

            if value["compliance_pack"] not in PACK_IDS:
                raise ValueError(f"compliance_pack must be one of: {', '.join(PACK_IDS)}")
        if "node_label" in value:
            from app.schemas.scan import _node_label

            label = _node_label(value.get("node_label"))
            if label:
                value["node_label"] = label
            else:
                value.pop("node_label")
        return value


class ScheduledScanResponse(BaseModel):
    id: UUID
    job_name: str
    scan_type: str
    tool: str
    target: str
    profile: str
    cadence_minutes: str
    options: dict[str, Any] = Field(default_factory=dict)
    enabled: bool
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None
    created_by: str | None = None
    last_status: str | None = None
    last_message: str | None = None
    last_scan_id: str | None = None
    created_at: datetime | None = None

    class Config:
        from_attributes = True
