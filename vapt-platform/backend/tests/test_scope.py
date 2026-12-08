"""Scan scope (rules of engagement), launch attribution and scheduled-scan safety."""
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import app.models.scan  # noqa: F401
import app.models.schedule  # noqa: F401
import app.models.scope  # noqa: F401
from app.models.finding import AuditLog
from app.models.scan import Scan
from app.models.schedule import ScheduledScan
from app.models.scope import ScanScope
from app.routers import auth as auth_router
from app.routers import scan as scan_router
from app.routers import schedule as schedule_router
from app.routers import scope as scope_router
from app.services import scheduler
from app.services.scope import check_target, set_setting
from tests.auth_testkit import add_user, make_client

PW = "Correct-Horse-42!"
TABLES = ["scans", "scan_scopes", "platform_settings", "scheduled_scans", "findings", "assets"]


def _no_dns(host):  # tests never touch real DNS
    return {"intranet.example.com": ["10.20.1.5"], "shop.example.com": ["203.0.113.10"],
            "sneaky.example.com": ["127.0.0.1"], "meta.example.com": ["169.254.169.254"]}.get(host, [])


def _resolve(host):
    import ipaddress
    return [ipaddress.ip_address(a) for a in _no_dns(host)]


class ScopeRulesTests(unittest.TestCase):
    def setUp(self):
        from tests.auth_testkit import make_db
        self.Session = make_db(TABLES)
        self.db = self.Session()
        self.patches = [mock.patch("app.services.scope._resolve", side_effect=_resolve),
                        mock.patch("app.services.scope._own_container_networks", return_value=[])]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.db.close()

    def _enforce(self):
        set_setting(self.db, "scan_scope_mode", "enforce", "test")
        self.db.commit()

    def _add(self, **fields):
        entry = ScanScope(name=fields.pop("name", "entry"), created_by="test", **fields)
        self.db.add(entry)
        self.db.commit()
        return entry

    def test_deny_list_applies_even_in_open_mode(self):
        for target in ["127.0.0.1", "http://localhost:8080", "169.254.169.254", "http://sneaky.example.com/",
                       "meta.example.com", "db", "http://zap:8090", "10.0.0.0/8,127.0.0.1".split(",")[1],
                       "127.0.0.0/24", "http://[::1]/"]:
            self.assertFalse(check_target(self.db, target).allowed, target)
        self.assertTrue(check_target(self.db, "203.0.113.10").allowed)
        self.assertTrue(check_target(self.db, "https://shop.example.com").allowed)

    def test_range_overlapping_protected_network_is_blocked(self):
        self.assertFalse(check_target(self.db, "169.254.0.0/24").allowed)
        self.assertFalse(check_target(self.db, "0.0.0.0/0").allowed)

    def test_lab_targets_on_the_platform_network(self):
        import ipaddress
        import os

        platform = [ipaddress.ip_network("172.18.0.0/16")]
        lab_dns = {"dvwa": ["172.18.0.4"], "juice-shop": ["172.18.0.9"], "db": ["172.18.0.2"]}

        def resolve(host):
            return [ipaddress.ip_address(a) for a in lab_dns.get(host, _no_dns(host))]

        with mock.patch("app.services.scope._own_container_networks", return_value=platform),                 mock.patch("app.services.scope._resolve", side_effect=resolve):
            blocked = check_target(self.db, "http://dvwa")
            self.assertFalse(blocked.allowed)
            self.assertIn("SCAN_ALLOWED_TARGETS", blocked.reason)
            with mock.patch.dict(os.environ, {"SCAN_ALLOWED_TARGETS": "dvwa, 172.18.0.9/32, db, 127.0.0.1"}):
                self.assertTrue(check_target(self.db, "http://dvwa/login.php").allowed)
                self.assertTrue(check_target(self.db, "172.18.0.4").allowed)  # dvwa's address
                self.assertTrue(check_target(self.db, "http://juice-shop:3000").allowed)  # by CIDR
                self.assertFalse(check_target(self.db, "172.18.0.5").allowed)  # other platform hosts stay blocked
                self.assertFalse(check_target(self.db, "172.18.0.0/24").allowed)
                self.assertFalse(check_target(self.db, "db").allowed)  # platform services can't be allow-listed
                self.assertFalse(check_target(self.db, "127.0.0.1").allowed)  # nor loopback
            with mock.patch.dict(os.environ, {"SCAN_ALLOW_PLATFORM_TARGETS": "true"}):
                self.assertTrue(check_target(self.db, "172.18.0.5").allowed)
                for target in ("127.0.0.1", "169.254.169.254", "http://sneaky.example.com/"):
                    self.assertFalse(check_target(self.db, target).allowed, target)  # never lifted

    def test_enforce_mode_requires_matching_entry(self):
        self._enforce()
        self.assertFalse(check_target(self.db, "10.20.1.5").allowed)
        self._add(kind="network", value="10.20.0.0/16")
        self._add(kind="domain", value="example.com", include_subdomains=True)
        self._add(kind="url", value="https://app.other.test/portal")
        self.assertTrue(check_target(self.db, "10.20.1.5").allowed)
        self.assertTrue(check_target(self.db, "10.20.4.0/24").allowed)
        self.assertFalse(check_target(self.db, "10.0.0.0/8").allowed)  # wider than the authorized range
        self.assertTrue(check_target(self.db, "https://shop.example.com/cart").allowed)
        self.assertTrue(check_target(self.db, "https://app.other.test/portal/login").allowed)
        self.assertFalse(check_target(self.db, "https://app.other.test/admin").allowed)
        self.assertFalse(check_target(self.db, "https://app.other.test/portalx").allowed)
        self.assertFalse(check_target(self.db, "https://evil-example.com").allowed)

    def test_subdomains_only_when_included(self):
        self._enforce()
        self._add(kind="domain", value="example.com", include_subdomains=False)
        self.assertTrue(check_target(self.db, "https://example.com").allowed)
        self.assertFalse(check_target(self.db, "https://shop.example.com").allowed)

    def test_expired_disabled_and_window(self):
        self._enforce()
        self._add(kind="network", value="10.20.0.0/16", expires_at=datetime(2025, 12, 31, tzinfo=timezone.utc))
        self._add(kind="network", value="10.20.0.0/16", enabled=False)
        self.assertFalse(check_target(self.db, "10.20.1.5").allowed)
        self._add(name="night", kind="network", value="10.20.0.0/16", window_start_hour=22, window_end_hour=4)
        at_noon = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
        at_night = datetime(2026, 1, 1, 23, tzinfo=timezone.utc)
        decision = check_target(self.db, "10.20.1.5", now=at_noon)
        self.assertFalse(decision.allowed)
        self.assertIn("22:00", decision.reason)
        self.assertTrue(check_target(self.db, "10.20.1.5", now=at_night).allowed)
        self.assertTrue(check_target(self.db, "10.20.1.5", now=datetime(2026, 1, 1, 3, tzinfo=timezone.utc)).allowed)


class ScopeApiTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, scope_router.router, scan_router.router,
                                                schedule_router.router, extra_tables=TABLES)
        self.admin = add_user(self.Session, "root", role="admin")
        self.analyst = add_user(self.Session, "ana", role="analyst")
        add_user(self.Session, "vic", role="viewer")
        self.patches = [mock.patch("app.services.scope._resolve", side_effect=_resolve),
                        mock.patch("app.services.scope._own_container_networks", return_value=[]),
                        mock.patch("app.routers.scan.enqueue_openvas_scan"),
                        mock.patch("app.routers.scan.enqueue_zap_scan"),
                        mock.patch("app.services.scheduler.enqueue_openvas_scan"),
                        mock.patch("app.services.scheduler.enqueue_zap_scan")]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def _h(self, user):
        token = self.client.post("/auth/login", data={"username": user, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    def test_only_admins_change_scope(self):
        entry = {"name": "Corp LAN", "kind": "network", "value": "10.20.0.0/16", "owner": "CISO",
                 "authorization_ref": "LOA-2026-01"}
        self.assertEqual(self.client.post("/scope", json=entry, headers=self._h("ana")).status_code, 403)
        created = self.client.post("/scope", json=entry, headers=self._h("root"))
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(self.client.get("/scope", headers=self._h("vic")).json()["entries"][0]["value"], "10.20.0.0/16")
        self.assertEqual(self.client.post("/scope", json={**entry, "value": "0.0.0.0/0"},
                                          headers=self._h("root")).status_code, 400)
        db = self.Session()
        self.assertEqual(db.query(AuditLog).filter(AuditLog.action == "scope.create").count(), 1)
        db.close()

    def test_enforce_needs_an_entry(self):
        admin = self._h("root")
        self.assertEqual(self.client.put("/scope/settings/mode", json={"mode": "enforce"}, headers=admin).status_code, 400)
        self.client.post("/scope", json={"name": "lan", "kind": "network", "value": "10.20.0.0/16"}, headers=admin)
        self.assertEqual(self.client.put("/scope/settings/mode", json={"mode": "enforce"}, headers=admin).json()["mode"],
                         "enforce")

    def test_blocked_scan_is_refused_and_audited(self):
        resp = self.client.post("/scans/network", json={"target": "127.0.0.1"}, headers=self._h("ana"))
        self.assertEqual(resp.status_code, 403, resp.text)
        db = self.Session()
        audit = db.query(AuditLog).filter(AuditLog.action == "scan.blocked").one()
        self.assertEqual(audit.actor, "ana")
        self.assertEqual(audit.outcome, "denied")
        self.assertEqual(db.query(Scan).count(), 0)
        db.close()

    def test_launch_is_attributed(self):
        resp = self.client.post("/scans/network", json={"target": "203.0.113.10"}, headers=self._h("ana"))
        self.assertEqual(resp.status_code, 200, resp.text)
        db = self.Session()
        scan = db.query(Scan).one()
        self.assertEqual(scan.triggered_by, self.analyst.id)
        self.assertEqual(scan.engine_metadata["scope"]["mode"], "open")
        audit = db.query(AuditLog).filter(AuditLog.action == "scan.create").one()
        self.assertEqual(audit.actor, "ana")
        db.close()

    def test_viewer_cannot_launch(self):
        self.assertEqual(self.client.post("/scans/network", json={"target": "203.0.113.10"},
                                          headers=self._h("vic")).status_code, 403)

    def test_schedule_runs_under_owner_and_rechecks_scope(self):
        resp = self.client.post("/schedules/", json={"job_name": "weekly", "tool": "openvas", "target": "203.0.113.10",
                                                     "cadence_minutes": 10080}, headers=self._h("ana"))
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["created_by"], "ana")
        self.assertEqual(self.client.post("/schedules/", json={"job_name": "x", "tool": "openvas", "target": "127.0.0.1"},
                                          headers=self._h("ana")).status_code, 403)
        self.assertEqual(self.client.post("/schedules/", json={"job_name": "x", "tool": "openvas", "target": "203.0.113.10",
                                                               "cadence_minutes": 1}, headers=self._h("ana")).status_code, 422)

        db = self.Session()
        job = db.query(ScheduledScan).one()
        job.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
        db.close()
        with mock.patch.object(scheduler, "SessionLocal", self.Session):
            self.assertEqual(scheduler.run_due_schedules(), 1)
            self.assertEqual(scheduler.run_due_schedules(), 0)  # not due again until next cadence
        db = self.Session()
        scan = db.query(Scan).one()
        self.assertEqual(scan.triggered_by, self.analyst.id)
        self.assertEqual(db.query(ScheduledScan).one().last_status, "launched")

        # Scope now enforced without an entry for the target: the next run is skipped and audited.
        set_setting(db, "scan_scope_mode", "enforce", "root")
        job = db.query(ScheduledScan).one()
        job.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
        db.close()
        with mock.patch.object(scheduler, "SessionLocal", self.Session):
            scheduler.run_due_schedules()
        db = self.Session()
        self.assertEqual(db.query(Scan).count(), 1)
        self.assertEqual(db.query(ScheduledScan).one().last_status, "blocked")
        self.assertEqual(db.query(AuditLog).filter(AuditLog.action == "schedule.blocked").count(), 1)
        db.close()

    def test_schedule_of_disabled_owner_does_not_run(self):
        self.client.post("/schedules/", json={"job_name": "daily", "tool": "zap", "target": "https://shop.example.com",
                                              "cadence_minutes": 1440}, headers=self._h("ana"))
        db = self.Session()
        from app.models.user import User
        db.query(User).filter(User.username == "ana").one().is_active = False
        job = db.query(ScheduledScan).one()
        job.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
        db.close()
        with mock.patch.object(scheduler, "SessionLocal", self.Session):
            scheduler.run_due_schedules()
        db = self.Session()
        self.assertEqual(db.query(Scan).count(), 0)
        self.assertIn("disabled", db.query(ScheduledScan).one().last_message)
        db.close()

    def test_mobile_cannot_be_scheduled(self):
        self.assertEqual(self.client.post("/schedules/", json={"job_name": "m", "tool": "mobsf", "target": "app.apk"},
                                          headers=self._h("ana")).status_code, 422)


if __name__ == "__main__":
    unittest.main()
