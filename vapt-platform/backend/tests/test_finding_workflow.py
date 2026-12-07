"""Finding workflow: validated status/severity, risk acceptance, comments, scoped deletion."""
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from unittest import mock

import app.models.notification  # noqa: F401
import app.models.scan  # noqa: F401
from app.models.asset import Asset
from app.models.finding import AuditLog, Finding, FindingComment
from app.models.scan import Scan
from app.routers import auth as auth_router
from app.routers import finding as finding_router
from app.services import orchestrator
from app.services.finding_workflow import reopen_expired_risk_acceptances
from tests.auth_testkit import add_user, make_client

PW = "Correct-Horse-42!"
TABLES = ["scans", "assets", "findings", "finding_comments", "false_positive_rules", "alert_rules", "notifications"]


class FindingWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, finding_router.router, extra_tables=TABLES)
        add_user(self.Session, "root", role="admin")
        add_user(self.Session, "ana", role="analyst")
        add_user(self.Session, "bob", role="analyst")
        add_user(self.Session, "vic", role="viewer")
        db = self.Session()
        self.scan = Scan(scan_name="s", scan_type="web", tool="zap", target="https://a.example.com", status="completed")
        db.add(self.scan)
        db.flush()
        self.asset_a = Asset(asset_name="a.example.com", hostname="a.example.com", asset_type="web")
        self.asset_b = Asset(asset_name="b.example.com", hostname="b.example.com", asset_type="web")
        db.add_all([self.asset_a, self.asset_b])
        db.flush()
        self.f_a = self._finding(db, self.asset_a.id, "Cross Site Scripting (Reflected)")
        self.f_b = self._finding(db, self.asset_b.id, "Cross Site Scripting (Reflected)")
        db.commit()
        db.close()
        self.tokens = {}

    def _finding(self, db, asset_id, title, scan=None, **extra):
        f = Finding(scan_id=(scan or self.scan).id, asset_id=asset_id, title=title, category="web", source="zap",
                    status="open", port=443, protocol="tcp", state="open", severity="high",
                    finding_metadata={"url": "https://x/search"}, **extra)
        db.add(f)
        db.flush()
        return f

    def _h(self, user):
        if user not in self.tokens:
            self.tokens[user] = self.client.post("/auth/login", data={"username": user, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def _get(self, fid):
        db = self.Session()
        try:
            return db.get(Finding, fid)
        finally:
            db.close()

    def test_status_and_severity_are_validated(self):
        url = f"/findings/{self.f_a.id}"
        self.assertEqual(self.client.patch(url, json={"status": "whatever"}, headers=self._h("ana")).status_code, 422)
        self.assertEqual(self.client.patch(url, json={"severity": "urgent"}, headers=self._h("ana")).status_code, 422)
        ok = self.client.patch(url, json={"severity": "CRITICAL", "status": "In Progress"}, headers=self._h("ana"))
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(ok.json()["severity"], "critical")
        self.assertEqual(ok.json()["status"], "in_progress")
        self.assertEqual(self.client.get("/findings/not-a-uuid", headers=self._h("ana")).status_code, 404)

    def test_risk_acceptance_needs_admin_reason_and_expiry(self):
        url = f"/findings/{self.f_a.id}"
        until = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
        body = {"status": "risk_accepted", "risk_reason": "WAF rule 942100 blocks this payload class.",
                "risk_expires_at": until}
        self.assertEqual(self.client.patch(url, json=body, headers=self._h("ana")).status_code, 403)
        self.assertEqual(self.client.patch(url, json={**body, "risk_reason": "ok"}, headers=self._h("root")).status_code, 400)
        self.assertEqual(self.client.patch(url, json={**body, "risk_expires_at": None}, headers=self._h("root")).status_code, 400)
        too_long = (datetime.now(timezone.utc) + timedelta(days=800)).isoformat()
        self.assertEqual(self.client.patch(url, json={**body, "risk_expires_at": too_long},
                                           headers=self._h("root")).status_code, 400)
        resp = self.client.patch(url, json=body, headers=self._h("root"))
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["status"], "risk_accepted")
        self.assertEqual(resp.json()["risk_accepted_by"], "root")
        db = self.Session()
        self.assertEqual(db.query(AuditLog).filter(AuditLog.action == "finding.risk_accept").count(), 1)
        db.close()

        # Reopening clears the acceptance but keeps it in the history.
        resp = self.client.patch(url, json={"status": "open"}, headers=self._h("ana"))
        self.assertEqual(resp.json()["status"], "open")
        self.assertIsNone(resp.json()["risk_expires_at"])
        self.assertEqual(resp.json()["finding_metadata"]["risk_history"][0]["accepted_by"], "root")

    def test_expired_acceptance_reopens_and_notifies(self):
        db = self.Session()
        f = db.get(Finding, self.f_a.id)
        f.status = "risk_accepted"
        f.risk_reason = "accepted for the migration window"
        f.risk_accepted_by = "root"
        f.risk_accepted_at = datetime.now(timezone.utc) - timedelta(days=30)
        f.risk_expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        f.assigned_to = "ana"
        db.commit()
        self.assertEqual(reopen_expired_risk_acceptances(db), 1)
        db.close()
        f = self._get(self.f_a.id)
        self.assertEqual(f.status, "open")
        self.assertIsNone(f.risk_expires_at)
        from app.models.notification import Notification
        db = self.Session()
        self.assertEqual({n.username for n in db.query(Notification).filter(Notification.kind == "risk_expired")},
                         {"ana", "root"})
        db.close()

    def test_comments_and_mentions(self):
        url = f"/findings/{self.f_a.id}/comments"
        self.assertEqual(self.client.post(url, json={"body": "hi"}, headers=self._h("vic")).status_code, 403)
        resp = self.client.post(url, json={"body": "Reproduced on staging, @bob can you take it?"}, headers=self._h("ana"))
        self.assertEqual(resp.status_code, 200, resp.text)
        cid = resp.json()["id"]
        self.assertEqual(len(self.client.get(url, headers=self._h("vic")).json()), 1)
        self.assertEqual(self.client.get(f"/findings/{self.f_a.id}", headers=self._h("vic")).json()["comment_count"], 1)
        from app.models.notification import Notification
        db = self.Session()
        self.assertEqual([n.username for n in db.query(Notification).filter(Notification.kind == "finding_comment")], ["bob"])
        db.close()
        self.assertEqual(self.client.delete(f"{url}/{cid}", headers=self._h("bob")).status_code, 403)
        self.assertEqual(self.client.delete(f"{url}/{cid}", headers=self._h("root")).status_code, 200)
        db = self.Session()
        self.assertEqual(db.query(FindingComment).count(), 0)
        db.close()

    def test_delete_is_scoped_to_one_asset_and_creates_no_global_rule(self):
        resp = self.client.delete(f"/findings/{self.f_a.id}", headers=self._h("ana"))
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIsNone(self._get(self.f_a.id))
        self.assertIsNotNone(self._get(self.f_b.id))  # same title on another site is untouched
        from app.models.finding import FalsePositiveRule
        db = self.Session()
        self.assertEqual(db.query(FalsePositiveRule).count(), 0)
        scan = db.get(Scan, self.scan.id)
        self.assertTrue(scan.engine_metadata["deleted_finding_keys"])
        db.close()

    def test_triage_carries_forward_and_deleted_rows_stay_deleted(self):
        db = self.Session()
        f = db.get(Finding, self.f_a.id)
        f.status = "risk_accepted"
        f.risk_reason = "compensating control in place"
        f.risk_accepted_by = "root"
        f.risk_accepted_at = datetime.now(timezone.utc)
        f.risk_expires_at = datetime.now(timezone.utc) + timedelta(days=30)
        new_scan = Scan(scan_name="s2", scan_type="web", tool="zap", target="https://a.example.com", status="running",
                        engine_metadata={"deleted_finding_keys": ["sql injection|443|tcp|https://x/search"]})
        db.add(new_scan)
        db.commit()
        items = [
            {"title": "Cross Site Scripting (Reflected)", "category": "web", "source": "zap", "port": 443,
             "protocol": "tcp", "severity": "high", "metadata": {"url": "https://x/search"}},
            {"title": "SQL Injection", "category": "web", "source": "zap", "port": 443, "protocol": "tcp",
             "severity": "high", "metadata": {"url": "https://x/search"}},
        ]
        with mock.patch.object(orchestrator, "correlate_finding", side_effect=lambda item, db=None: item), \
                mock.patch.object(orchestrator, "_upsert_asset_from_finding", return_value=db.get(Asset, self.asset_a.id)):
            orchestrator._store_findings(db, new_scan, items)
            db.commit()
        rows = db.query(Finding).filter(Finding.scan_id == new_scan.id).all()
        self.assertEqual([r.title for r in rows], ["Cross Site Scripting (Reflected)"])  # SQLi was deleted earlier
        self.assertEqual(rows[0].status, "risk_accepted")
        self.assertEqual(rows[0].risk_accepted_by, "root")
        self.assertEqual(rows[0].finding_metadata["triage"]["carried_from"], str(self.f_a.id))
        db.close()


if __name__ == "__main__":
    unittest.main()
