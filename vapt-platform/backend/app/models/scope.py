import uuid

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from app.database import Base


class ScanScope(Base):
    """An authorized target range (rules of engagement): what may be scanned, by whose authority,
    until when and in which hours."""

    __tablename__ = "scan_scopes"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    name = Column(String, nullable=False)
    kind = Column(String, nullable=False)  # "network" (IP/CIDR), "domain", "url"
    value = Column(String, nullable=False)
    include_subdomains = Column(Boolean, nullable=False, default=True)
    owner = Column(String, nullable=True)  # who authorized testing (system owner / client contact)
    authorization_ref = Column(String, nullable=True)  # contract, ticket or letter of authorization
    notes = Column(Text, nullable=True)
    window_start_hour = Column(Integer, nullable=True)  # 0-23 UTC; both set = scans only inside the window
    window_end_hour = Column(Integer, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class PlatformSetting(Base):
    """Small key/value store for platform-wide settings changed from the UI."""

    __tablename__ = "platform_settings"

    key = Column(String, primary_key=True)
    value = Column(JSON, nullable=True)
    updated_by = Column(String, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
