"""Multi-tenancy: isolation between organisations, the operator's view, gates, users, scope, workers."""
import unittest
import uuid
from unittest import mock

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

import app.models.connector  # noqa: F401
import app.models.scan  # noqa: F401
import app.models.schedule  # noqa: F401
import app.models.scope  # noqa: F401
import app.models.tenant  # noqa: F401
from app.database import get_db
from app.models.asset import Asset
from app.models.finding import AuditLog, Finding
from app.models.scan import Scan
from app.models.scope import PlatformSetting
from app.models.tenant import Tenant
from app.routers import auth as auth_router
from app.routers import finding as finding_router
from app.routers import iam as iam_router
from app.routers import operations as operations_router
from app.routers import scan as scan_router
from app.routers import scope as scope_router
from app.services import connectors as connectors_svc
from app.services import tenancy
from app.services.login_security import reset_throttle
from app.services.security import get_current_user, require_admin
from tests.auth_testkit import add_user, make_db

PW = "Correct-Horse-42!"
TABLES = ["tenants", "scans", "findings", "assets", "finding_comments", "false_positive_rules", "alert_rules",
          "notifications", "scan_scopes", "platform_settings", "connectors", "finding_tickets", "scheduled_scans",
          "monitoring_rules", "monitoring_events", "security_incidents", "compliance_assessments"]


def _app(Session):
    app = FastAPI()
    signed_in = [Depends(get_current_user)]
    app.include_router(auth_router.router)
    for r in (finding_router, scan_router, scope_router, operations_router):
        app.include_router(r.router, dependencies=signed_in)
    app.include_router(iam_router.router, dependencies=[Depends(require_admin)])

    def _db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _db
    reset_throttle()
    return TestClient(app)


class TenancyTests(unittest.TestCase):
    def setUp(self):
        self.Session = make_db(TABLES)
        mock.patch("app.services.scope._resolve", return_value=[]).start()
        mock.patch("app.services.scope._own_container_networks", return_value=[]).start()
        mock.patch("app.routers.scan.enqueue_openvas_scan").start()
        db = self.Session()
        db.add_all([Tenant(id="default", name="Operator", slug="default", is_default=True, settings={}),
                    Tenant(id="acme", name="Acme", slug="acme", settings={}),
                    Tenant(id="globex", name="Globex", slug="globex", settings={})])
        self.findings = {}
        for tenant in ("default", "acme", "globex"):
            scan = Scan(scan_name=f"{tenant} scan", scan_type="network", tool="openvas", status="completed",
                        target="10.0.0.5", tenant_id=tenant, engine_metadata={}, result_summary={})
            db.add(scan)
            db.flush()
            f = Finding(scan_id=scan.id, title=f"{tenant} issue", category="vuln", source="nmap", port=22,
                        protocol="tcp", state="open", severity="high", tenant_id=tenant,
                        finding_metadata={"host": "10.0.0.5"})
            db.add(f)
            db.flush()
            self.findings[tenant] = str(f.id)
        db.commit()
        db.close()
        add_user(self.Session, "op", role="admin")
        add_user(self.Session, "acme_admin", role="admin", tenant_id="acme")
        add_user(self.Session, "acme_ana", role="analyst", tenant_id="acme")
        add_user(self.Session, "glob_ana", role="analyst", tenant_id="globex")
        self.client = _app(self.Session)
        self.tokens = {}

    def tearDown(self):
        mock.patch.stopall()

    def _h(self, user, tenant=None):
        if user not in self.tokens:
            resp = self.client.post("/auth/login", data={"username": user, "password": PW})
            self.tokens[user] = resp.json()["access_token"]
        h = {"Authorization": f"Bearer {self.tokens[user]}"}
        if tenant:
            h["X-Tenant-ID"] = tenant
        return h

    def _titles(self, user, tenant=None):
        resp = self.client.get("/findings/", headers=self._h(user, tenant))
        self.assertEqual(resp.status_code, 200, resp.text)
        return sorted(f["title"] for f in resp.json())

    def test_findings_are_isolated(self):
        self.assertEqual(self._titles("acme_ana"), ["acme issue"])
        self.assertEqual(self._titles("glob_ana"), ["globex issue"])
        self.assertEqual(self._titles("op"), ["acme issue", "default issue", "globex issue"])
        self.assertEqual(self._titles("op", "globex"), ["globex issue"])
        # A customer cannot widen its view with the header
        self.assertEqual(self._titles("acme_ana", "globex"), ["acme issue"])
        self.assertEqual(self.client.get("/findings/", headers=self._h("op", "nope")).status_code, 400)
        other = self.findings["globex"]
        self.assertEqual(self.client.get(f"/findings/{other}/comments", headers=self._h("acme_ana")).status_code, 404)
        upd = self.client.patch(f"/findings/{other}", json={"status": "resolved"}, headers=self._h("acme_ana"))
        self.assertEqual(upd.status_code, 404)

    def test_new_records_belong_to_the_callers_tenant(self):
        resp = self.client.post("/scans/network", json={"target": "203.0.113.7"}, headers=self._h("acme_ana"))
        self.assertEqual(resp.status_code, 200, resp.text)
        resp_op = self.client.post("/scans/network", json={"target": "203.0.113.8"}, headers=self._h("op", "globex"))
        self.assertEqual(resp_op.status_code, 200, resp_op.text)
        db = self.Session()
        self.assertEqual(db.get(Scan, uuid.UUID(resp.json()["id"])).tenant_id, "acme")
        self.assertEqual(db.get(Scan, uuid.UUID(resp_op.json()["id"])).tenant_id, "globex")
        launches = {a.resource_id: a.tenant_id for a in db.query(AuditLog).filter(AuditLog.action == "scan.create")}
        db.close()
        self.assertEqual(launches[resp.json()["id"]], "acme")
        audit = self.client.get("/operations/audit-logs", headers=self._h("acme_admin"))
        self.assertEqual(audit.status_code, 200, audit.text)
        self.assertTrue(audit.json())
        self.assertTrue(all(a["resource_id"] != resp_op.json()["id"] for a in audit.json()))

    def test_scope_entries_authorize_only_their_own_tenant(self):
        db = self.Session()
        db.add(PlatformSetting(key="scan_scope_mode", value="enforce"))
        db.commit()
        db.close()
        entry = {"name": "Acme DMZ", "kind": "network", "value": "203.0.113.0/24", "owner": "Acme CISO",
                 "authorization_ref": "SOW-1"}
        resp = self.client.post("/scope", json=entry, headers=self._h("acme_admin"))
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(self.client.get("/scope", headers=self._h("glob_ana")).json()["entries"], [])
        ok = self.client.post("/scans/network", json={"target": "203.0.113.9"}, headers=self._h("acme_ana"))
        self.assertEqual(ok.status_code, 200, ok.text)
        denied = self.client.post("/scans/network", json={"target": "203.0.113.9"}, headers=self._h("glob_ana"))
        self.assertEqual(denied.status_code, 403)
        # The operator scanning on Globex's behalf is bound by Globex's scope too
        self.assertEqual(self.client.post("/scans/network", json={"target": "203.0.113.9"},
                                          headers=self._h("op", "globex")).status_code, 403)
        # Only the operator switches scope enforcement
        self.assertEqual(self.client.put("/scope/settings/mode", json={"mode": "open"},
                                         headers=self._h("acme_admin")).status_code, 403)

    def test_operator_features_and_tenant_admin(self):
        self.assertEqual(self.client.get("/operations/tenants", headers=self._h("acme_admin")).status_code, 403)
        listed = self.client.get("/operations/tenants", headers=self._h("op"))
        self.assertEqual(sorted(t["id"] for t in listed.json()), ["acme", "default", "globex"])
        created = self.client.post("/operations/tenants", json={"name": "Initech", "slug": "initech"},
                                   headers=self._h("op"))
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(created.json()["id"], "initech")
        self.assertEqual(self.client.post("/operations/tenants", json={"name": "Bad", "slug": "Bad Slug"},
                                          headers=self._h("op")).status_code, 422)
        users = self.client.get("/iam/users", headers=self._h("acme_admin")).json()
        self.assertEqual(sorted(u["username"] for u in users), ["acme_admin", "acme_ana"])
        # Sign-in names stay unique across tenants
        dup = self.client.post("/iam/users", json={"email": "glob_ana@example.com", "full_name": "X",
                                                   "username": "glob_ana", "password": "Another-Strong-Pass-9!"},
                               headers=self._h("acme_admin"))
        self.assertEqual(dup.status_code, 400, dup.text)
        made = self.client.post("/iam/users", json={"email": "new@acme.example", "full_name": "New",
                                                    "password": "Another-Strong-Pass-9!"}, headers=self._h("acme_admin"))
        self.assertEqual(made.status_code, 200, made.text)
        self.assertEqual(self.client.post("/iam/users", json={"email": "x@acme.example", "full_name": "X",
                                                              "tenant_id": "globex"},
                                          headers=self._h("acme_admin")).status_code, 403)
        op_made = self.client.post("/iam/users", json={"email": "boss@globex.example", "full_name": "Boss",
                                                       "tenant_id": "globex"}, headers=self._h("op"))
        self.assertEqual(op_made.status_code, 200, op_made.text)
        db = self.Session()
        from app.models.user import User

        tenants = {u.username: u.tenant_id for u in db.query(User).all()}
        db.close()
        self.assertEqual(tenants["new"], "acme")
        self.assertEqual(tenants["boss"], "globex")
        other = [u for u in self.client.get("/iam/users", headers=self._h("op")).json() if u["username"] == "glob_ana"][0]
        self.assertEqual(self.client.delete(f"/iam/users/{other['id']}", headers=self._h("acme_admin")).status_code, 404)

    def test_suspended_tenant_is_locked_out(self):
        self._h("glob_ana")
        resp = self.client.put("/operations/tenants/globex", json={"status": "suspended"}, headers=self._h("op"))
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(self.client.get("/findings/", headers=self._h("glob_ana")).status_code, 403)
        self.assertEqual(self.client.put("/operations/tenants/default", json={"status": "suspended"},
                                         headers=self._h("op")).status_code, 400)

    def test_orm_guards_and_worker_scoping(self):
        db = self.Session()
        db.add(Asset(asset_name="shared", hostname="shared.example.com", ip_address="shared.example.com",
                     asset_type="web", tenant_id="globex"))
        db.commit()
        with tenancy.scoped_to(db, "acme"):
            self.assertIsNone(db.query(Asset).filter(Asset.hostname == "shared.example.com").first())
            mine = Asset(asset_name="mine", hostname="mine.example.com", ip_address="mine.example.com", asset_type="web")
            db.add(mine)
            db.commit()
            self.assertEqual(mine.tenant_id, "acme")
            self.assertEqual(db.query(Finding).count(), 1)
        self.assertEqual(db.query(Finding).count(), 3)  # scope restored
        tenancy.scope_session(db, "acme", restricted=True)
        f = db.query(Finding).first()
        f.tenant_id = "globex"
        with self.assertRaises(PermissionError):
            db.flush()
        db.rollback()
        db.close()

    def test_siem_events_follow_the_tenant(self):
        cfg = {"events": ["finding.new"], "min_severity": "info"}
        e = {"type": "finding.new", "severity": "high", "tenant": "acme"}
        self.assertTrue(connectors_svc.wants(cfg, e, "c", "acme"))
        self.assertFalse(connectors_svc.wants(cfg, e, "c", "globex"))
        self.assertTrue(connectors_svc.wants(cfg, e, "c", "default"))  # the operator's SIEM sees all


if __name__ == "__main__":
    unittest.main()
