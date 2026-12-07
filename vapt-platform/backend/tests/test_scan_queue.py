"""Scan queue and scanner nodes: claiming, labels, leases, recovery, drain, scope re-check, API."""
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from unittest import mock

import app.models.scan  # noqa: F401
import app.models.scanner  # noqa: F401
import app.models.scope  # noqa: F401
from app.models.finding import AuditLog
from app.models.scan import Scan
from app.models.scanner import ScannerNode
from app.routers import auth as auth_router
from app.routers import scanners as scanners_router
from app.services import orchestrator
from app.services import scan_queue as sq
from tests.auth_testkit import add_user, make_client, make_db

PW = "Correct-Horse-42!"
TABLES = ["scans", "scanner_nodes", "scan_scopes", "platform_settings"]
NO_DNS = [mock.patch("app.services.scope._resolve", return_value=[]),
          mock.patch("app.services.scope._own_container_networks", return_value=[])]


def _now():
    return datetime.now(timezone.utc)


class FakeNode(sq.NodeRuntime):
    """A node whose workers are a set in the test, not real threads."""

    def __init__(self, Session, name, **kw):
        self.started = []
        self.running = set()
        super().__init__(mode="dedicated", name=name, session_factory=Session, starter=self._start, **kw)

    def _start(self, scan_id, tool):
        self.started.append(scan_id)
        self.running.add(scan_id)

    def active(self):
        return set(self.running)


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.Session = make_db(TABLES)
        self.patches = [p.start() for p in NO_DNS]

    def tearDown(self):
        mock.patch.stopall()

    def _scan(self, target="10.0.0.5", tool="openvas", status="waiting", label=None, created=None, **kw):
        db = self.Session()
        s = Scan(scan_name=f"scan {target}", scan_type="network" if tool == "openvas" else "web", tool=tool,
                 status=status, target=target, node_label=label, engine_metadata=kw.pop("meta", {}),
                 result_summary={}, created_at=created or _now(), **kw)
        db.add(s)
        db.commit()
        sid = str(s.id)
        db.close()
        return sid

    def _get(self, sid):
        db = self.Session()
        s = db.get(Scan, uuid.UUID(sid))
        db.close()
        return s

    def test_nodes_share_the_queue_without_overlap(self):
        ids = [self._scan(created=_now() - timedelta(minutes=10 - i)) for i in range(5)]
        a = FakeNode(self.Session, "a", max_concurrent=2)
        b = FakeNode(self.Session, "b", max_concurrent=2)
        a.register()
        b.register()
        self.assertEqual(a.tick(), 2)
        self.assertEqual(b.tick(), 2)
        self.assertEqual(a.tick(), 0)  # full
        self.assertEqual(a.started, ids[:2])  # oldest first
        self.assertEqual(b.started, ids[2:4])
        self.assertFalse(set(a.started) & set(b.started))
        s = self._get(ids[0])
        self.assertEqual((s.claimed_by, s.attempts), (a.id, 1))
        self.assertEqual(s.engine_metadata["scanner_node"], "a")
        # A worker finishing releases its claim and frees a slot
        a.running.discard(ids[0])
        a.release(ids[0])
        self.assertIsNone(self._get(ids[0]).claimed_by)
        db = self.Session()
        db.get(Scan, uuid.UUID(ids[0])).status = "completed"
        db.commit()
        db.close()
        self.assertEqual(a.tick(), 1)
        self.assertEqual(a.started[-1], ids[4])

    def test_priority_and_tools(self):
        low = self._scan(created=_now() - timedelta(minutes=5))
        high = self._scan(priority=5)
        web = self._scan(tool="zap", target="https://a.example")
        n = FakeNode(self.Session, "net", max_concurrent=1, tools=["openvas"])
        n.register()
        n.tick()
        self.assertEqual(n.started, [high])
        self.assertNotIn(web, n.started)
        self.assertIsNotNone(low)

    def test_labels_pin_scans_to_nodes(self):
        dmz = self._scan(label="dmz")
        plain = self._scan()
        general = FakeNode(self.Session, "general", max_concurrent=5)
        only_dmz = FakeNode(self.Session, "dmz-node", max_concurrent=5, labels=["dmz"], only_labeled=True)
        general.register()
        only_dmz.register()
        general.tick()
        self.assertEqual(general.started, [plain])
        only_dmz.tick()
        self.assertEqual(only_dmz.started, [dmz])
        q = sq.queue_view(self.Session())
        self.assertEqual(q["waiting"], [])
        self.assertEqual(q["nodes_online"], 2)

    def test_lease_expiry_moves_scan_to_another_node_and_attempts_are_capped(self):
        sid = self._scan()
        a = FakeNode(self.Session, "a")
        b = FakeNode(self.Session, "b")
        a.register()
        b.register()
        a.tick()
        b.tick()
        self.assertEqual(b.started, [])  # a holds a live lease
        db = self.Session()
        db.get(Scan, uuid.UUID(sid)).lease_expires_at = _now() - timedelta(seconds=1)  # a died
        db.commit()
        db.close()
        b.tick()
        self.assertEqual(b.started, [sid])
        s = self._get(sid)
        self.assertEqual((s.claimed_by, s.attempts), (b.id, 2))
        # a's worker (if it was only slow) notices and stops
        with mock.patch.object(sq, "_node", a):
            self.assertTrue(sq.lost_claim(s))
        with mock.patch.object(sq, "_node", b):
            self.assertFalse(sq.lost_claim(s))
        # a third interruption is the last one
        for node in (a, b):
            node.running.clear()
        db = self.Session()
        db.get(Scan, uuid.UUID(sid)).lease_expires_at = _now() - timedelta(seconds=1)
        db.commit()
        db.close()
        a.tick()
        self.assertEqual(self._get(sid).attempts, 3)
        db = self.Session()
        db.get(Scan, uuid.UUID(sid)).lease_expires_at = _now() - timedelta(seconds=1)
        db.commit()
        db.close()
        b.tick()
        s = self._get(sid)
        self.assertEqual(s.status, "failed")
        self.assertIn("interrupted 3 times", s.error_message)

    def test_heartbeat_renews_leases_and_drain_stops_claims(self):
        sid = self._scan()
        a = FakeNode(self.Session, "a")
        a.register()
        a.tick()
        db = self.Session()
        db.get(Scan, uuid.UUID(sid)).lease_expires_at = _now() + timedelta(seconds=5)
        db.get(ScannerNode, a.id).draining = True
        db.commit()
        db.close()
        a.heartbeat()
        lease = self._get(sid).lease_expires_at
        self.assertGreater(sq._aware(lease), _now() + timedelta(seconds=60))
        self.assertTrue(a.draining)
        self._scan(target="10.0.0.6")
        self.assertEqual(a.claim(), [])
        db = self.Session()
        self.assertEqual(sq.node_status(db.get(ScannerNode, a.id)), "draining")
        db.close()
        a.shutdown()
        db = self.Session()
        self.assertEqual(sq.node_status(db.get(ScannerNode, a.id)), "stopped")
        self.assertLessEqual(sq._aware(db.get(Scan, uuid.UUID(sid)).lease_expires_at), _now())
        db.close()

    def test_interrupted_and_stale_scans(self):
        old_run = self._scan(status="running", started_at=_now() - timedelta(hours=7))
        resumed = self._scan(status="running", started_at=_now() - timedelta(hours=7),
                             meta={"resumed_at": _now().isoformat()})
        recent = self._scan(status="running", started_at=_now() - timedelta(minutes=20))
        forgotten = self._scan(created=_now() - timedelta(hours=30))
        n = FakeNode(self.Session, "n", max_concurrent=10)
        n.register()
        n.tick()
        self.assertEqual(sorted(n.started), sorted([resumed, recent]))
        self.assertEqual(self._get(old_run).status, "failed")
        self.assertIn("resume window", self._get(old_run).error_message)
        self.assertEqual(self._get(forgotten).status, "failed")
        self.assertIn("Waited more than", self._get(forgotten).error_message)

    def test_scope_is_checked_again_before_start(self):
        sid = self._scan(target="169.254.169.254")
        n = FakeNode(self.Session, "n")
        n.register()
        n.tick()
        self.assertEqual(n.started, [])
        s = self._get(sid)
        self.assertEqual(s.status, "failed")
        self.assertIn("no longer inside the authorized scan scope", s.error_message)
        self.assertIsNone(s.claimed_by)
        db = self.Session()
        self.assertEqual(db.query(AuditLog).filter(AuditLog.action == "scan.blocked").count(), 1)
        db.close()

    def test_queue_reasons(self):
        self._scan(label="branch-7")
        self._scan(tool="zap", target="https://a.example")
        db = self.Session()
        self.assertEqual(sq.queue_view(db)["waiting"][0]["reason"], "No scanner node is online.")
        db.close()
        n = FakeNode(self.Session, "n", tools=["openvas"], max_concurrent=1)
        n.register()
        db = self.Session()
        reasons = {i["tool"]: i["reason"] for i in sq.queue_view(db)["waiting"]}
        db.close()
        self.assertIn("label 'branch-7'", reasons["openvas"])
        self.assertEqual(reasons["zap"], "No online scanner node runs zap.")


class WorkerTests(unittest.TestCase):
    def test_start_worker_runs_once_and_releases(self):
        sid = str(uuid.uuid4())
        gate = threading.Event()
        calls = []

        def fake_worker(scan_id):
            calls.append(scan_id)
            gate.wait(5)
            with orchestrator._worker_lock:
                orchestrator._active_workers.discard(scan_id)

        with mock.patch.object(orchestrator, "_background_zap_worker", fake_worker), \
                mock.patch.object(sq, "release") as release:
            self.assertTrue(orchestrator.start_worker("zap", sid))
            self.assertFalse(orchestrator.start_worker("zap", sid))  # already running here
            gate.set()
            for _ in range(50):
                if release.called:
                    break
                time.sleep(0.05)
        self.assertEqual(calls, [sid])
        release.assert_called_once_with(sid)


class ScannerApiTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, scanners_router.router, extra_tables=TABLES)
        add_user(self.Session, "root", role="admin")
        add_user(self.Session, "ana", role="analyst")
        self.tokens = {}

    def _h(self, user):
        if user not in self.tokens:
            self.tokens[user] = self.client.post("/auth/login", data={"username": user, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def test_nodes_drain_forget_and_priority(self):
        node = FakeNode(self.Session, "edge", labels=["dmz"])
        node.register()
        listed = self.client.get("/scanners/nodes", headers=self._h("ana")).json()
        self.assertEqual(listed[0]["status"], "online")
        self.assertEqual(listed[0]["labels"], ["dmz"])
        self.assertEqual(self.client.post(f"/scanners/nodes/{node.id}/drain", json={"draining": True},
                                          headers=self._h("ana")).status_code, 403)
        self.assertEqual(self.client.post(f"/scanners/nodes/{node.id}/drain", json={"draining": True},
                                          headers=self._h("root")).status_code, 200)
        self.assertEqual(self.client.delete(f"/scanners/nodes/{node.id}", headers=self._h("root")).status_code, 409)
        node.shutdown()
        self.assertEqual(self.client.delete(f"/scanners/nodes/{node.id}", headers=self._h("root")).status_code, 200)
        db = self.Session()
        s = Scan(scan_name="s", scan_type="network", tool="openvas", status="waiting", target="10.0.0.5",
                 engine_metadata={}, result_summary={})
        db.add(s)
        db.commit()
        sid = str(s.id)
        db.close()
        resp = self.client.put(f"/scanners/queue/{sid}/priority", json={"priority": 7}, headers=self._h("ana"))
        self.assertEqual(resp.json()["priority"], 7)
        self.assertEqual(self.client.put(f"/scanners/queue/{sid}/priority", json={"priority": 70},
                                         headers=self._h("ana")).status_code, 422)
        q = self.client.get("/scanners/queue", headers=self._h("ana")).json()
        self.assertEqual(q["waiting"][0]["priority"], 7)


if __name__ == "__main__":
    unittest.main()
