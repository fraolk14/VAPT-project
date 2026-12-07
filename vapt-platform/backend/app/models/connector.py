"""Outbound connectors: ticketing systems (Jira, ServiceNow) and SIEM forwarding (Splunk HEC, syslog/CEF)."""
import uuid

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, JSON, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from app.database import Base


class Connector(Base):
    __tablename__ = "connectors"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String, nullable=False)
    kind = Column(String, nullable=False, index=True)  # jira | servicenow | splunk_hec | syslog
    enabled = Column(Boolean, nullable=False, default=True)
    # Non-secret settings (URLs, project keys, ports, event filters...).
    config = Column(JSON, nullable=False, default=dict)
    # API token / password / HEC token, encrypted with services.crypto. Never returned by the API.
    secret = Column(Text, nullable=True)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String, nullable=True)  # ok | error
    last_message = Column(Text, nullable=True)
    last_activity_at = Column(DateTime(timezone=True), nullable=True)


class FindingTicket(Base):
    __tablename__ = "finding_tickets"
    __table_args__ = (UniqueConstraint("finding_id", "connector_id", name="uq_finding_ticket_connector"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id = Column(UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    connector_id = Column(UUID(as_uuid=True), ForeignKey("connectors.id", ondelete="SET NULL"), nullable=True, index=True)
    system = Column(String, nullable=False)  # jira | servicenow
    external_id = Column(String, nullable=False)  # Jira issue id / ServiceNow sys_id
    external_key = Column(String, nullable=False)  # PROJ-123 / INC0010001
    external_url = Column(String, nullable=True)
    external_status = Column(String, nullable=True)
    external_done = Column(Boolean, nullable=False, default=False)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    sync_error = Column(Text, nullable=True)
