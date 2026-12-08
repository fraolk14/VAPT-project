from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, Field, field_validator


class FindingOut(BaseModel):
    id: UUID
    scan_id: Optional[UUID] = None
    asset_id: Optional[UUID] = None
    vulnerability_id: Optional[UUID] = None
    title: str
    category: str
    source: str
    status: str
    port: int
    protocol: str
    service: Optional[str]
    state: str
    cve_id: Optional[str]
    cvss_score: Optional[float]
    severity: Optional[str]
    confidence: float
    evidence: Optional[str]
    remediation: Optional[str]
    assigned_to: Optional[str] = None
    team_name: Optional[str] = None
    sla_due_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    verification_state: str = "pending"
    compliance_map: list[str] = Field(default_factory=list)
    finding_metadata: dict = Field(default_factory=dict)
    duplicate_count: int = 1
    group_key: str = ""
    display_id: Optional[str] = None
    asset_name: Optional[str] = None
    resolved_by: Optional[str] = None
    target_details: dict = Field(default_factory=dict)
    target: Optional[str] = None
    detected_at: datetime
    scan_finished_at: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    risk_reason: Optional[str] = None
    risk_accepted_by: Optional[str] = None
    risk_accepted_at: Optional[datetime] = None
    risk_expires_at: Optional[datetime] = None
    comment_count: int = 0

    @field_validator("compliance_map", mode="before")
    @classmethod
    def _drop_source_labels(cls, value):
        from app.services.vulnerability_correlation import clean_compliance_map

        return clean_compliance_map(value)

    class Config:
        from_attributes = True


FINDING_STATUSES = ("open", "in_progress", "resolved", "false_positive", "risk_accepted")
FINDING_SEVERITIES = ("critical", "high", "medium", "low", "info")
VERIFICATION_STATES = ("pending", "scheduled", "verified", "failed")
MAX_RISK_ACCEPTANCE_DAYS = 365


def _pick(value: Optional[str], allowed: tuple[str, ...], aliases: dict[str, str], label: str) -> Optional[str]:
    if value is None:
        return None
    key = value.strip().lower().replace("-", "_").replace(" ", "_")
    key = aliases.get(key, key)
    if key not in allowed:
        raise ValueError(f"{label} must be one of: {', '.join(allowed)}")
    return key


class FindingUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    mark_false_positive: bool = False
    assigned_to: Optional[str] = None
    team_name: Optional[str] = None
    sla_due_at: Optional[datetime] = None
    verification_state: Optional[str] = None
    # Required when status = risk_accepted
    risk_reason: Optional[str] = Field(default=None, max_length=4000)
    risk_expires_at: Optional[datetime] = None

    @field_validator("status")
    @classmethod
    def _status(cls, v):
        return _pick(v, FINDING_STATUSES, {"accepted": "risk_accepted", "accepted_risk": "risk_accepted",
                                           "fixed": "resolved", "closed": "resolved", "reopened": "open"}, "status")

    @field_validator("severity")
    @classmethod
    def _severity(cls, v):
        return _pick(v, FINDING_SEVERITIES, {"informational": "info", "information": "info", "none": "info"}, "severity")

    @field_validator("verification_state")
    @classmethod
    def _verification(cls, v):
        return _pick(v, VERIFICATION_STATES, {}, "verification_state")


class FindingCommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


class FindingCommentOut(BaseModel):
    id: UUID
    finding_id: UUID
    author: str
    body: str
    created_at: datetime
    edited_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class FalsePositiveRuleOut(BaseModel):
    id: UUID
    title_pattern: str
    cve_id: Optional[str] = None
    source: Optional[str] = None
    reason: Optional[str] = None
    enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True


class BatchDeleteRequest(BaseModel):
    finding_ids: list[str]
