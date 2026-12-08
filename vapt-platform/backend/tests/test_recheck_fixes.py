"""Fixes from the 2026-12 feature re-check: single-scan lookup, per-scan report export, agent health."""
import json
import unittest
import uuid
from datetime import datetime, timedelta, timezone

import app.models.notification  # noqa: F401
import app.models.scan  # noqa: F401
from app.models.finding import Finding
from app.models.scan import Scan
from app.routers import reports as reports_router
from app.routers import scan as scan_router
from app.routers.agent import agent_health
from tests.auth_testkit import make_client

TABLES = ["scans", "assets", "findings", "finding_comments", "false_positive_rules", "alert_rules", "notifications"]


class ScanAndReportTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(scan_router.router, reports_router.router, extra_tables=TABLES)
        db = self.Session()
        self.mine = Scan(scan_name="mine", scan_type="network", tool="openvas", target="10.0.0.5", status="completed")
        other = Scan(scan_name="other", scan_type="network", tool="openvas", target="10.0.0.6", status="completed")
        db.add_all([self.mine, other])
        db.flush()
        for scan, title in ((self.mine, "Mine"), (other, "Someone else's")):
            db.add(Finding(scan_id=scan.id, title=title, category="network", source="nmap", status="open", port=22,
                           protocol="tcp", state="open", severity="high"))
        db.commit()
        db.close()

    def test_get_one_scan(self):
        r = self.client.get(f"/scans/{self.mine.id}")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["scan_name"], "mine")
        self.assertEqual(self.client.get(f"/scans/{uuid.uuid4()}").status_code, 404)
        self.assertEqual(self.client.get("/scans/not-a-uuid").status_code, 404)

    def test_post_download_exports_only_that_scan(self):
        r = self.client.post(f"/reports/download/{self.mine.id}", json={"format": "json"})
        self.assertEqual(r.status_code, 200, r.text)
        titles = json.dumps(r.json())
        self.assertIn("Mine", titles)
        self.assertNotIn("Someone else", titles)
        self.assertEqual(self.client.post(f"/reports/download/{uuid.uuid4()}", json={"format": "json"}).status_code, 404)


class AgentHealthTests(unittest.TestCase):
    def test_health_from_last_check_in(self):
        now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(agent_health("active", now - timedelta(hours=3), now), "online")
        self.assertEqual(agent_health("active", now - timedelta(hours=10), now), "stale")
        self.assertEqual(agent_health("active", now - timedelta(days=26), now), "offline")
        self.assertEqual(agent_health("active", (now - timedelta(hours=1)).replace(tzinfo=None), now), "online")
        self.assertEqual(agent_health("active", None, now), "offline")
        self.assertEqual(agent_health("revoked", now, now), "revoked")


if __name__ == "__main__":
    unittest.main()
