"""Scanner nodes: processes that claim queued scans and run them (see services/scan_queue.py)."""
from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String
from sqlalchemy.sql import func

from app.database import Base


class ScannerNode(Base):
    __tablename__ = "scanner_nodes"

    id = Column(String, primary_key=True)  # stable per process: <hostname>-<random>
    name = Column(String, nullable=False)
    mode = Column(String, nullable=False, default="embedded")  # embedded (inside the API) | dedicated
    labels = Column(JSON, nullable=False, default=list)
    tools = Column(JSON, nullable=False, default=list)  # openvas | zap | mobsf
    max_concurrent = Column(Integer, nullable=False, default=3)
    only_labeled = Column(Boolean, nullable=False, default=False)  # takes only scans carrying one of its labels
    running = Column(Integer, nullable=False, default=0)
    version = Column(String, nullable=True)
    # An administrator can drain a node: it finishes its scans but takes no new ones.
    draining = Column(Boolean, nullable=False, default=False)
    started_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    stopped_at = Column(DateTime(timezone=True), nullable=True)
