"""Scanner nodes and the scan queue."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.finding import AuditLog
from app.models.scan import Scan
from app.models.scanner import ScannerNode
from app.models.user import User
from app.services import scan_queue
from app.services.security import enforce_roles, get_current_user

router = APIRouter(prefix="/scanners", tags=["Scanners"])


@router.get("/nodes")
def list_nodes(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    nodes = db.query(ScannerNode).order_by(ScannerNode.name, ScannerNode.started_at.desc()).all()
    held = db.query(Scan).filter(Scan.claimed_by.in_([n.id for n in nodes] or ["-"]),
                                 Scan.status.notin_(scan_queue.TERMINAL)).all()
    by_node: dict[str, list[Scan]] = {}
    for s in held:
        by_node.setdefault(s.claimed_by, []).append(s)
    return [scan_queue.node_view(n, by_node.get(n.id, [])) for n in nodes]


@router.get("/queue")
def queue(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst", "viewer")
    return scan_queue.queue_view(db)


class DrainIn(BaseModel):
    draining: bool


@router.post("/nodes/{node_id}/drain")
def drain_node(node_id: str, payload: DrainIn, db: Session = Depends(get_db),
               current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    node = db.get(ScannerNode, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Scanner node not found")
    node.draining = payload.draining
    db.add(AuditLog(actor=current_user.username, action="scanner.drain" if payload.draining else "scanner.undrain",
                    resource_type="scanner_node", resource_id=node_id, details={"name": node.name}))
    db.commit()
    return {"message": f"{node.name} " + ("finishes its scans and takes no new ones." if payload.draining
                                          else "takes new scans again.")}


@router.delete("/nodes/{node_id}")
def forget_node(node_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin")
    node = db.get(ScannerNode, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Scanner node not found")
    if scan_queue.node_status(node) in {"online", "draining"}:
        raise HTTPException(status_code=409, detail="The node is still running; stop it (or drain it) first.")
    db.add(AuditLog(actor=current_user.username, action="scanner.forget", resource_type="scanner_node",
                    resource_id=node_id, details={"name": node.name}))
    db.delete(node)
    db.commit()
    return {"message": "Scanner node removed from the list."}


class PriorityIn(BaseModel):
    priority: int = Field(ge=-10, le=10)


@router.put("/queue/{scan_id}/priority")
def set_priority(scan_id: str, payload: PriorityIn, db: Session = Depends(get_db),
                 current_user: User = Depends(get_current_user)):
    enforce_roles(current_user, "admin", "analyst")
    try:
        scan = db.get(Scan, uuid.UUID(scan_id))
    except ValueError:
        scan = None
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status in scan_queue.TERMINAL:
        raise HTTPException(status_code=400, detail="The scan has already finished.")
    scan.priority = payload.priority
    db.add(AuditLog(actor=current_user.username, action="scan.priority", resource_type="scan", resource_id=scan_id,
                    details={"priority": payload.priority}))
    db.commit()
    scan_queue.nudge()
    return {"id": scan_id, "priority": scan.priority}
