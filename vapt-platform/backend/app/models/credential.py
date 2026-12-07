"""Credential vault for authenticated scanning. Secrets are encrypted at rest (services/crypto.py)
and never returned by the API."""
import uuid

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from app.database import Base


class ScanCredential(Base):
    """Host credentials used by network scans (SSH today)."""

    __tablename__ = "scan_credentials"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    name = Column(String, nullable=False)
    kind = Column(String, nullable=False)  # "ssh_password" | "ssh_key"
    username = Column(String, nullable=False)
    secret = Column(Text, nullable=False)  # encrypted password or private key
    passphrase = Column(Text, nullable=True)  # encrypted private-key passphrase
    port = Column(Integer, nullable=False, default=22)
    # Optional comma-separated CIDRs / host names: the credential is only ever offered to these hosts.
    host_scope = Column(String, nullable=True)
    description = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)


class WebAuthProfile(Base):
    """How a web scan signs in to the application under test."""

    __tablename__ = "web_auth_profiles"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id = Column(String, nullable=False, default="default", index=True)
    name = Column(String, nullable=False)
    method = Column(String, nullable=False)  # "header" | "basic" | "form" | "json"
    # The site the profile belongs to (scheme://host[:port]). Credentials are only ever sent there.
    target_origin = Column(String, nullable=False)
    login_url = Column(String, nullable=True)
    username = Column(String, nullable=True)
    secret = Column(Text, nullable=True)  # encrypted password (basic/form/json) or JSON headers (header)
    username_field = Column(String, nullable=True)
    password_field = Column(String, nullable=True)
    extra_fields = Column(JSON, nullable=False, default=dict)
    token_path = Column(String, nullable=True)  # json: where the token is in the login response, e.g. "data.access_token"
    logged_in_regex = Column(String, nullable=True)  # optional check that the login worked
    exclude_regex = Column(JSON, nullable=False, default=list)  # URLs the scanners must not touch (logout, ...)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    last_test_ok = Column(Boolean, nullable=True)
    last_test_message = Column(Text, nullable=True)


class SSHHostKey(Base):
    """Trust-on-first-use SSH host keys: a changed key stops credentialed checks on that host,
    so a man-in-the-middle cannot harvest the scan password."""

    __tablename__ = "ssh_host_keys"
    __table_args__ = (UniqueConstraint("host", "port", "key_type", name="uq_ssh_host_key"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    host = Column(String, nullable=False, index=True)
    port = Column(Integer, nullable=False, default=22)
    key_type = Column(String, nullable=False)
    key_b64 = Column(Text, nullable=False)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
