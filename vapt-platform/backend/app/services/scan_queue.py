"""Durable scan queue and scanner nodes.

Scans wait in the `scans` table (status queued / waiting, or running after an interruption). A
scanner node claims them with `SELECT ... FOR UPDATE SKIP LOCKED`, so two nodes never take the same
scan, and holds each claim with a lease that its heartbeat renews. When a node stops or dies, its
leases expire and another node picks the scans up (up to SCAN_MAX_ATTEMPTS runs per scan).

Node kinds
- embedded:  the API process itself (SCANNER_MODE=embedded, the default). Small installations need
             nothing else.
- dedicated: `python -m app.scanner_node` (the compose `scanner` service). Add as many as needed, on
             other hosts too; set SCANNER_MODE=off on the API to leave all scanning to them.

Each node runs at most SCANNER_MAX_CONCURRENT scans. SCANNER_LABELS pins work: a scan whose
`node_label` is set only runs on a node with that label (e.g. a node inside a segmented network).
Before a claimed scan starts, its target is checked against the authorized scan scope again,
because the scope may have changed while the scan waited.
"""
from __future__ import annotations

import logging
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models.finding import AuditLog
from app.models.scan import Scan
from app.models.scanner import ScannerNode

logger = logging.getLogger(__name__)

TOOLS = ("openvas", "zap", "mobsf")
CLAIMABLE = ("queued", "waiting", "running")
TERMINAL = ("completed", "failed", "cancelled")


def _int_env(name: str, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


LEASE_SECONDS = _int_env("SCAN_LEASE_SECONDS", 120, 30)
HEARTBEAT_SECONDS = max(5, LEASE_SECONDS // 6)
POLL_SECONDS = _int_env("SCAN_QUEUE_POLL_SECONDS", 5, 1)
MAX_ATTEMPTS = _int_env("SCAN_MAX_ATTEMPTS", 3, 1)
RESUME_MAX_AGE_HOURS = _int_env("RESUME_MAX_AGE_HOURS", 6, 1)
QUEUE_MAX_WAIT_HOURS = _int_env("SCAN_QUEUE_MAX_WAIT_HOURS", 24, 1)
OFFLINE_AFTER_SECONDS = LEASE_SECONDS
VERSION = os.getenv("APP_VERSION", "1.0")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _csv_env(name: str) -> list[str]:
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


def node_status(node: ScannerNode, now: datetime | None = None) -> str:
    now = now or _now()
    if node.stopped_at is not None and (node.last_heartbeat_at is None or
                                        _aware(node.stopped_at) >= _aware(node.last_heartbeat_at)):
        return "stopped"
    beat = _aware(node.last_heartbeat_at)
    if beat is None or (now - beat).total_seconds() > OFFLINE_AFTER_SECONDS:
        return "offline"
    return "draining" if node.draining else "online"


class NodeRuntime:
    """One scanner node: registration, heartbeat, claiming and starting scans."""

    def __init__(self, *, mode: str, name: str | None = None, labels: list[str] | None = None,
                 tools: list[str] | None = None, max_concurrent: int | None = None, only_labeled: bool | None = None,
                 session_factory=None, starter=None):
        self.mode = mode
        self.name = (name or os.getenv("SCANNER_NAME") or socket.gethostname() or "scanner")[:60]
        self.id = f"{self.name}-{uuid.uuid4().hex[:8]}"
        self.labels = sorted(set(labels if labels is not None else _csv_env("SCANNER_LABELS")))
        wanted = tools if tools is not None else (_csv_env("SCANNER_TOOLS") or list(TOOLS))
        self.tools = [t for t in TOOLS if t in wanted]
        self.max_concurrent = max_concurrent if max_concurrent is not None else _int_env("SCANNER_MAX_CONCURRENT", 3, 1)
        self.only_labeled = only_labeled if only_labeled is not None else \
            os.getenv("SCANNER_ONLY_LABELED", "false").strip().lower() in {"1", "true", "yes"}
        if session_factory is None:
            from app.database import SessionLocal

            session_factory = SessionLocal
        self._session = session_factory
        self._starter = starter  # (scan_id, tool) -> None; defaults to the orchestrator's workers
        self.draining = False
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._last_heartbeat = 0.0
        self._thread: threading.Thread | None = None

    # -- local state ----------------------------------------------------------------------------
    def active(self) -> set[str]:
        from app.services import orchestrator

        with orchestrator._worker_lock:
            return set(orchestrator._active_workers)

    def nudge(self) -> None:
        self._wake.set()

    # -- registration and heartbeat ---------------------------------------------------------------
    def register(self) -> None:
        db = self._session()
        try:
            db.merge(ScannerNode(id=self.id, name=self.name, mode=self.mode, labels=self.labels, tools=self.tools,
                                 max_concurrent=self.max_concurrent, only_labeled=self.only_labeled, running=0,
                                 version=VERSION, draining=False,
                                 started_at=_now(), last_heartbeat_at=_now(), stopped_at=None))
            db.commit()
        finally:
            db.close()
        logger.info("Scanner node %s (%s) ready: tools=%s labels=%s max=%s", self.id, self.mode, self.tools,
                    self.labels, self.max_concurrent)

    def heartbeat(self) -> None:
        db = self._session()
        try:
            node = db.get(ScannerNode, self.id)
            if node is None:  # removed by an administrator while we were alive: register again
                db.close()
                self.register()
                db = self._session()
                node = db.get(ScannerNode, self.id)
            active = self.active()
            node.last_heartbeat_at = _now()
            node.running = len(active)
            node.stopped_at = None
            self.draining = bool(node.draining)
            ids = [uuid.UUID(s) for s in active if _is_uuid(s)]
            if ids:
                (db.query(Scan).filter(Scan.id.in_(ids), Scan.claimed_by == self.id)
                 .update({Scan.lease_expires_at: _now() + timedelta(seconds=LEASE_SECONDS)}, synchronize_session=False))
            db.commit()
            self._last_heartbeat = time.monotonic()
        finally:
            db.close()

    # -- claiming -----------------------------------------------------------------------------------
    def _eligible(self, db: Session, now: datetime):
        q = db.query(Scan).filter(Scan.status.in_(CLAIMABLE), Scan.tool.in_(self.tools),
                                  or_(Scan.claimed_by.is_(None), Scan.lease_expires_at.is_(None),
                                      Scan.lease_expires_at < now))
        unlabeled = or_(Scan.node_label.is_(None), Scan.node_label == "")
        if self.labels:
            q = q.filter(Scan.node_label.in_(self.labels)) if self.only_labeled else \
                q.filter(or_(unlabeled, Scan.node_label.in_(self.labels)))
        else:
            q = q.filter(unlabeled)
        return q.order_by(Scan.priority.desc(), Scan.created_at.asc())

    def claim(self) -> list[tuple[str, str]]:
        """Claim up to the free slots. Returns [(scan_id, tool)] to start."""
        if self.draining or not self.tools:
            return []
        local = self.active()
        free = self.max_concurrent - len(local)
        if free <= 0:
            return []
        now = _now()
        db = self._session()
        claimed: list[tuple[str, str]] = []
        try:
            rows = self._eligible(db, now).limit(free + 10).with_for_update(skip_locked=True).all()
            for scan in rows:
                if len(claimed) >= free:
                    break
                sid = str(scan.id)
                if sid in local:
                    # Our own worker is still on it (e.g. a lease we failed to renew): take the lease back.
                    scan.claimed_by, scan.lease_expires_at = self.id, now + timedelta(seconds=LEASE_SECONDS)
                    continue
                problem = self._stale_reason(scan, now)
                if problem:
                    scan.status, scan.error_message = "failed", problem
                    scan.finished_at = now
                    scan.claimed_by = scan.lease_expires_at = None
                    db.add(AuditLog(actor=f"scanner:{self.name}", action="scan.failed", resource_type="scan",
                                    resource_id=sid, tenant_id=scan.tenant_id or "default",
                                    details={"reason": problem, "attempts": scan.attempts}))
                    continue
                scan.claimed_by = self.id
                scan.lease_expires_at = now + timedelta(seconds=LEASE_SECONDS)
                scan.attempts = (scan.attempts or 0) + 1
                claimed.append((sid, scan.tool))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return claimed

    @staticmethod
    def _stale_reason(scan: Scan, now: datetime) -> str | None:
        if (scan.attempts or 0) >= MAX_ATTEMPTS:
            return (f"The scan was interrupted {scan.attempts} times (scanner restarts or a node that stopped "
                    "responding) and was not started again. Re-run it if still needed.")
        started = _aware(scan.started_at)
        resumed = (scan.engine_metadata or {}).get("resumed_at")
        try:
            resumed_at = _aware(datetime.fromisoformat(resumed)) if resumed else None
        except (TypeError, ValueError):
            resumed_at = None
        anchor = max(filter(None, (started, resumed_at)), default=None)
        if anchor is not None and anchor < now - timedelta(hours=RESUME_MAX_AGE_HOURS):
            return ("Interrupted by a platform restart and not resumed (older than the resume window). "
                    "Re-run it if still needed.")
        created = _aware(scan.created_at)
        if started is None and (scan.attempts or 0) == 0 and created is not None and \
                created < now - timedelta(hours=QUEUE_MAX_WAIT_HOURS):
            return (f"Waited more than {QUEUE_MAX_WAIT_HOURS} hours for a scanner and was not started. "
                    "Check the scanner nodes (and the scan's node label), then re-run it.")
        return None

    def _launch(self, scan_id: str, tool: str) -> None:
        """Re-check the scope, then start the worker. A refused scan is failed and released."""
        db = self._session()
        try:
            scan = db.get(Scan, uuid.UUID(scan_id))
            if scan is None:
                return
            if tool != "mobsf":
                from app.services.scope import check_target
                from app.services.tenancy import scoped_to

                try:
                    with scoped_to(db, scan.tenant_id):
                        decision = check_target(db, scan.target)
                    allowed, reason = decision.allowed, decision.reason
                except Exception as exc:  # resolution problems etc.: let the worker report them
                    allowed, reason = True, str(exc)
                if not allowed:
                    scan.status, scan.finished_at = "failed", _now()
                    scan.error_message = f"Not started: the target is no longer inside the authorized scan scope ({reason})."
                    scan.claimed_by = scan.lease_expires_at = None
                    db.add(AuditLog(actor=f"scanner:{self.name}", action="scan.blocked", resource_type="scan",
                                    resource_id=scan_id, outcome="failure", tenant_id=scan.tenant_id or "default",
                                    details={"target": scan.target, "reason": reason}))
                    db.commit()
                    return
            scan.engine_metadata = {**(scan.engine_metadata or {}), "scanner_node": self.name}
            db.commit()
        finally:
            db.close()
        if self._starter is not None:
            self._starter(scan_id, tool)
        else:
            from app.services import orchestrator

            orchestrator.start_worker(tool, scan_id)

    def release(self, scan_id: str) -> None:
        db = self._session()
        try:
            (db.query(Scan).filter(Scan.id == uuid.UUID(scan_id), Scan.claimed_by == self.id)
             .update({Scan.claimed_by: None, Scan.lease_expires_at: None}, synchronize_session=False))
            db.commit()
        except Exception as exc:
            logger.warning("Could not release scan %s: %s", scan_id, exc)
        finally:
            db.close()
        self.nudge()

    def owns(self, scan: Scan) -> bool:
        return not scan.claimed_by or scan.claimed_by == self.id

    # -- loop ---------------------------------------------------------------------------------------
    def tick(self) -> int:
        if time.monotonic() - self._last_heartbeat >= HEARTBEAT_SECONDS:
            self.heartbeat()
        started = 0
        for scan_id, tool in self.claim():
            try:
                self._launch(scan_id, tool)
                started += 1
            except Exception:
                logger.exception("Could not start scan %s", scan_id)
                self.release(scan_id)
        return started

    def run_forever(self) -> None:
        self.register()
        self._loop()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:
                logger.warning("Scanner node %s: %s", self.id, exc)
            self._wake.wait(POLL_SECONDS)
            self._wake.clear()

    def start(self) -> None:
        try:
            self.register()
        except Exception as exc:  # the database may still be starting; the heartbeat registers later
            logger.warning("Scanner node %s could not register yet: %s", self.id, exc)
        self._thread = threading.Thread(target=self._loop, name=f"scanner-node-{self.name}", daemon=True)
        self._thread.start()

    def shutdown(self) -> None:
        """Stop claiming; hand our scans back at once so another node (or our successor) resumes them."""
        self._stop.set()
        self._wake.set()
        db = self._session()
        try:
            (db.query(Scan).filter(Scan.claimed_by == self.id)
             .update({Scan.lease_expires_at: _now()}, synchronize_session=False))
            node = db.get(ScannerNode, self.id)
            if node is not None:
                node.stopped_at = _now()
                node.running = 0
            db.commit()
        except Exception as exc:
            logger.warning("Scanner node shutdown: %s", exc)
        finally:
            db.close()


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------------------------
# Process-wide node
# ---------------------------------------------------------------------------------------------
_node: NodeRuntime | None = None
_node_lock = threading.Lock()


def current_node() -> NodeRuntime | None:
    return _node


def start_node(mode: str) -> NodeRuntime | None:
    """Start this process's scanner node (idempotent). mode: embedded | dedicated | off."""
    global _node
    if mode == "off":
        return None
    if mode not in {"embedded", "dedicated"}:
        logger.warning("Unknown SCANNER_MODE %r; using embedded.", mode)
        mode = "embedded"
    with _node_lock:
        if _node is None:
            _node = NodeRuntime(mode=mode)
            if mode == "embedded":
                _node.start()
    return _node


def stop_node() -> None:
    if _node is not None:
        _node.shutdown()


def nudge() -> None:
    """A scan was queued (or resumed): look for work now instead of at the next poll."""
    if _node is not None:
        _node.nudge()


def release(scan_id: str) -> None:
    if _node is not None:
        _node.release(scan_id)


def lost_claim(scan: Scan) -> bool:
    """True when another node holds this scan now (our lease lapsed): the local worker must stop."""
    return _node is not None and bool(scan.claimed_by) and scan.claimed_by != _node.id


# ---------------------------------------------------------------------------------------------
# Read models for the API
# ---------------------------------------------------------------------------------------------
def node_view(node: ScannerNode, scans: list[Scan], now: datetime | None = None) -> dict[str, Any]:
    def iso(v):
        return v.isoformat() if v else None

    return {"id": node.id, "name": node.name, "mode": node.mode, "labels": node.labels or [], "tools": node.tools or [],
            "only_labeled": node.only_labeled, "max_concurrent": node.max_concurrent, "running": node.running,
            "version": node.version,
            "draining": node.draining, "status": node_status(node, now), "started_at": iso(node.started_at),
            "last_heartbeat_at": iso(node.last_heartbeat_at), "stopped_at": iso(node.stopped_at),
            "scans": [{"id": str(s.id), "name": s.scan_name, "tool": s.tool, "status": s.status} for s in scans]}


def queue_view(db: Session) -> dict[str, Any]:
    now = _now()
    nodes = db.query(ScannerNode).all()
    online = [n for n in nodes if node_status(n, now) == "online"]
    waiting = (db.query(Scan).filter(Scan.status.in_(CLAIMABLE), Scan.tool.in_(TOOLS),
                                     or_(Scan.claimed_by.is_(None), Scan.lease_expires_at.is_(None),
                                         Scan.lease_expires_at < now))
               .order_by(Scan.priority.desc(), Scan.created_at.asc()).limit(500).all())
    items = []
    for pos, s in enumerate(waiting, start=1):
        label = (s.node_label or "").strip()
        fits = [n for n in online if s.tool in (n.tools or []) and
                ((label and label in (n.labels or [])) or (not label and not n.only_labeled))]
        if not online:
            reason = "No scanner node is online."
        elif not fits:
            reason = (f"No online scanner node has the label '{label}' and runs {s.tool}." if label
                      else f"No online scanner node runs {s.tool}.")
        else:
            reason = "Waiting for a free scanner slot."
        items.append({"position": pos, "id": str(s.id), "name": s.scan_name, "tool": s.tool, "target": s.target,
                      "status": s.status, "priority": s.priority, "node_label": s.node_label, "attempts": s.attempts,
                      "created_at": s.created_at.isoformat() if s.created_at else None, "reason": reason})
    capacity = sum(n.max_concurrent for n in online)
    running = sum(n.running for n in online)
    return {"waiting": items, "nodes_online": len(online), "capacity": capacity, "running": running}
