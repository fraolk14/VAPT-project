"""External attack surface management: root domains to watch and the hosts found under them."""
import uuid

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from app.database import Base


class EasmDomain(Base):
    __tablename__ = "easm_domains"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain = Column(String, nullable=False, index=True)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    enabled = Column(Boolean, nullable=False, default=True)
    interval_hours = Column(Integer, nullable=False, default=24)  # 0 = only on demand
    brute_force = Column(Boolean, nullable=False, default=True)  # try common sub-domain names
    probe_http = Column(Boolean, nullable=False, default=True)  # only hosts inside the scan scope
    add_to_inventory = Column(Boolean, nullable=False, default=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    running = Column(Boolean, nullable=False, default=False)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String, nullable=True)
    last_message = Column(Text, nullable=True)


class EasmHost(Base):
    __tablename__ = "easm_hosts"
    __table_args__ = (UniqueConstraint("domain_id", "hostname", name="uq_easm_host_domain_hostname"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain_id = Column(UUID(as_uuid=True), ForeignKey("easm_domains.id", ondelete="CASCADE"), nullable=False, index=True)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    hostname = Column(String, nullable=False)
    ips = Column(JSON, nullable=False, default=list)
    sources = Column(JSON, nullable=False, default=list)  # crt.sh | certspotter | dns
    resolves = Column(Boolean, nullable=False, default=False)
    live = Column(Boolean, nullable=False, default=False)
    http_status = Column(Integer, nullable=True)
    https_status = Column(Integer, nullable=True)
    title = Column(String, nullable=True)
    server = Column(String, nullable=True)
    probe_note = Column(String, nullable=True)
    asset_id = Column(UUID(as_uuid=True), nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
