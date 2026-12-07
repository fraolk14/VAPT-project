"""Connectors (Jira, ServiceNow, Splunk HEC, syslog), the SIEM forwarder and delta reports."""
import base64
import json
import queue
import socket
import threading
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from sqlalchemy import event as sa_event

import app.models.connector  # noqa: F401
import app.models.scan  # noqa: F401
from app.models.connector import Connector, FindingTicket
from app.models.finding import AuditLog, Finding
from app.models.scan import Scan
from app.routers import auth as auth_router
from app.routers import connectors as connectors_router
from app.routers import reports as reports_router
from app.services import connectors as svc
from app.services import delta as delta_svc
from app.services.crypto import encrypt_secret
from tests.auth_testkit import add_user, make_client, make_db

PW = "Correct-Horse-42!"
TABLES = ["scans", "findings", "assets", "connectors", "finding_tickets"]


class _FakeApis(BaseHTTPRequestHandler):
    """Just enough of Jira, ServiceNow and Splunk HEC."""
    calls: list = []
    jira_status = {"name": "To Do", "statusCategory": {"key": "new"}}
    splunk_fail = 0

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth(self):
        return self.headers.get("Authorization", "")

    def _basic_ok(self, user, pw):
        return self._auth() == "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

    def do_GET(self):
        type(self).calls.append(("GET", self.path, None, self._auth()))
        if self.path.startswith("/rest/api/2/myself"):
            return self._send(200, {"displayName": "VAPT Bot"}) if self._basic_ok("bot@example.com", "jira-token") \
                else self._send(401, {"errorMessages": ["Unauthorized"]})
        if self.path.startswith("/rest/api/2/project/SEC"):
            return self._send(200, {"name": "Security", "issueTypes": [{"name": "Bug"}, {"name": "Task"}]})
        if self.path.startswith("/rest/api/2/issue/10001"):
            return self._send(200, {"fields": {"status": type(self).jira_status}})
        if self.path.startswith("/api/now/table/incident/abc123"):
            return self._send(200, {"result": {"state": {"value": "6", "display_value": "Resolved"}}})
        if self.path.startswith("/api/now/table/incident"):
            return self._send(200, {"result": []})
        self._send(404, {"errorMessages": ["nope"]})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        type(self).calls.append(("POST", self.path, raw, self._auth()))
        if self.path == "/rest/api/2/issue":
            if not self._basic_ok("bot@example.com", "jira-token"):
                return self._send(401, {"errorMessages": ["Unauthorized"]})
            return self._send(201, {"id": "10001", "key": "SEC-1", "self": "x"})
        if self.path == "/api/now/table/incident":
            if not self._basic_ok("svc", "snow-pass"):
                return self._send(401, {"error": {"message": "User Not Authenticated"}})
            return self._send(201, {"result": {"sys_id": "abc123", "number": "INC0010001"}})
        if self.path == "/services/collector/event":
            if self._auth() != "Splunk hec-token":
                return self._send(403, {"text": "Invalid token", "code": 4})
            if type(self).splunk_fail:
                type(self).splunk_fail -= 1
                return self._send(503, {"text": "Server is busy", "code": 9})
            return self._send(200, {"text": "Success", "code": 0})
        self._send(404, {})


def _scan(db, target="10.0.0.5", when=None, status="completed", name="scan"):
    s = Scan(scan_name=name, scan_type="network", tool="nmap", status=status, target=target,
             created_at=when or datetime.now(timezone.utc), engine_metadata={}, result_summary={})
    db.add(s)
    db.flush()
    return s


def _finding(db, scan, title, severity="high", port=443, status="open", host="10.0.0.5"):
    f = Finding(scan_id=scan.id, title=title, category="vuln", source="nmap", status=status, port=port, protocol="tcp",
                state="open", severity=severity, finding_metadata={"host": host}, evidence="banner | x=1",
                remediation="Patch it")
    db.add(f)
    db.flush()
    return f


class ConnectorTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _FakeApis)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _FakeApis.calls = []
        _FakeApis.jira_status = {"name": "To Do", "statusCategory": {"key": "new"}}
        _FakeApis.splunk_fail = 0


class ConnectorApiTests(ConnectorTestBase):
    def setUp(self):
        super().setUp()
        self.client, self.Session = make_client(auth_router.router, connectors_router.router, extra_tables=TABLES)
        add_user(self.Session, "root", role="admin")
        add_user(self.Session, "ana", role="analyst")
        add_user(self.Session, "vic", role="viewer")
        self.tokens = {}
        db = self.Session()
        scan = _scan(db)
        self.finding_id = str(_finding(db, scan, "OpenSSL 1.0 | outdated").id)
        db.commit()
        db.close()

    def _h(self, user):
        if user not in self.tokens:
            self.tokens[user] = self.client.post("/auth/login", data={"username": user, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def _jira(self, **cfg):
        body = {"name": "Jira", "kind": "jira", "secret": "jira-token",
                "config": {"base_url": self.base, "project_key": "sec", "username": "bot@example.com", **cfg}}
        resp = self.client.post("/connectors", json=body, headers=self._h("root"))
        self.assertEqual(resp.status_code, 200, resp.text)
        return resp.json()

    def test_admin_manages_connectors_and_secrets_stay_secret(self):
        body = {"name": "Jira", "kind": "jira", "secret": "jira-token",
                "config": {"base_url": self.base, "project_key": "SEC", "username": "bot@example.com"}}
        self.assertEqual(self.client.post("/connectors", json=body, headers=self._h("ana")).status_code, 403)
        created = self._jira()
        self.assertEqual(created["config"]["project_key"], "SEC")
        self.assertTrue(created["has_secret"])
        self.assertNotIn("jira-token", json.dumps(created))
        listed = self.client.get("/connectors", headers=self._h("ana"))
        self.assertEqual(listed.status_code, 200)
        self.assertNotIn("jira-token", listed.text)
        self.assertEqual(self.client.get("/connectors", headers=self._h("vic")).status_code, 403)
        db = self.Session()
        self.assertTrue(db.query(Connector).one().secret.startswith("enc:v1:"))
        db.close()
        # Validation: credentials in the URL, a missing token, an unknown kind
        bad = {**body, "config": {**body["config"], "base_url": "https://u:p@jira.example.com"}}
        self.assertEqual(self.client.post("/connectors", json=bad, headers=self._h("root")).status_code, 400)
        self.assertEqual(self.client.post("/connectors", json={**body, "secret": None},
                                          headers=self._h("root")).status_code, 400)
        self.assertEqual(self.client.post("/connectors", json={**body, "kind": "slack"},
                                          headers=self._h("root")).status_code, 400)
        # Update without a secret keeps the stored one; the kind cannot change
        upd = self.client.put(f"/connectors/{created['id']}", json={**body, "name": "Jira SEC", "secret": ""},
                              headers=self._h("root"))
        self.assertEqual(upd.status_code, 200, upd.text)
        self.assertTrue(upd.json()["has_secret"])
        self.assertEqual(self.client.put(f"/connectors/{created['id']}", json={**body, "kind": "servicenow"},
                                         headers=self._h("root")).status_code, 400)
        test = self.client.post(f"/connectors/{created['id']}/test", headers=self._h("root")).json()
        self.assertTrue(test["ok"], test)
        self.assertIn("VAPT Bot", test["message"])

    def test_jira_ticket_lifecycle(self):
        c = self._jira(priority_map={"high": "High"}, labels=["pentest 2026"], done_resolves=True)
        self.assertEqual(self.client.post(f"/findings/{self.finding_id}/tickets", json={"connector_id": c["id"]},
                                          headers=self._h("vic")).status_code, 403)
        resp = self.client.post(f"/findings/{self.finding_id}/tickets", json={"connector_id": c["id"]},
                                headers=self._h("ana"))
        self.assertEqual(resp.status_code, 201, resp.text)
        self.assertEqual(resp.json()["key"], "SEC-1")
        self.assertEqual(resp.json()["url"], f"{self.base}/browse/SEC-1")
        sent = json.loads([c_ for c_ in _FakeApis.calls if c_[1] == "/rest/api/2/issue"][0][2])["fields"]
        self.assertEqual(sent["project"], {"key": "SEC"})
        self.assertEqual(sent["priority"], {"name": "High"})
        self.assertIn("pentest-2026", sent["labels"])
        self.assertTrue(sent["summary"].startswith("[HIGH] OpenSSL 1.0 | outdated on 10.0.0.5"))
        self.assertIn("{noformat}", sent["description"])
        again = self.client.post(f"/findings/{self.finding_id}/tickets", json={"connector_id": c["id"]},
                                 headers=self._h("ana"))
        self.assertEqual(again.status_code, 200)
        self.assertFalse(again.json()["created"])
        self.assertEqual(len([x for x in _FakeApis.calls if x[1] == "/rest/api/2/issue"]), 1)
        listed = self.client.get(f"/findings/{self.finding_id}/tickets", headers=self._h("vic")).json()
        self.assertEqual([t["key"] for t in listed], ["SEC-1"])
        # Ticket closed in Jira -> the finding is resolved, pending verification by the next scan
        _FakeApis.jira_status = {"name": "Done", "statusCategory": {"key": "done"}}
        self.assertEqual(self.client.post("/connectors/tickets/sync", headers=self._h("ana")).json()["checked"], 1)
        db = self.Session()
        f = db.get(Finding, uuid.UUID(self.finding_id))
        self.assertEqual(f.status, "resolved")
        self.assertEqual(f.verification_state, "pending")
        t = db.query(FindingTicket).one()
        self.assertTrue(t.external_done)
        self.assertEqual(t.external_status, "Done")
        actions = [a.action for a in db.query(AuditLog).all()]
        self.assertIn("ticket.create", actions)
        db.close()
        # Deleting the connector keeps the ticket link on the finding
        self.client.delete(f"/connectors/{c['id']}", headers=self._h("root"))
        self.assertEqual(len(self.client.get(f"/findings/{self.finding_id}/tickets", headers=self._h("ana")).json()), 1)

    def test_jira_failure_is_reported_and_audited(self):
        body = {"name": "Jira", "kind": "jira", "secret": "wrong",
                "config": {"base_url": self.base, "project_key": "SEC", "username": "bot@example.com"}}
        c = self.client.post("/connectors", json=body, headers=self._h("root")).json()
        resp = self.client.post(f"/findings/{self.finding_id}/tickets", json={"connector_id": c["id"]},
                                headers=self._h("ana"))
        self.assertEqual(resp.status_code, 502)
        self.assertIn("HTTP 401", resp.json()["detail"])
        self.assertIn("check the user name and token", resp.json()["detail"])
        listed = self.client.get("/connectors", headers=self._h("ana")).json()
        self.assertEqual(listed[0]["last_status"], "error")
        test = self.client.post(f"/connectors/{c['id']}/test", headers=self._h("root")).json()
        self.assertFalse(test["ok"])

    def test_servicenow_ticket_and_bulk(self):
        body = {"name": "SNOW", "kind": "servicenow", "secret": "snow-pass",
                "config": {"instance_url": self.base, "username": "svc", "assignment_group": "SecOps"}}
        c = self.client.post("/connectors", json=body, headers=self._h("root")).json()
        db = self.Session()
        scan = db.query(Scan).first()
        other = str(_finding(db, scan, "Weak TLS", severity="critical", port=8443).id)
        db.commit()
        db.close()
        resp = self.client.post(f"/connectors/{c['id']}/tickets",
                                json={"finding_ids": [other, "not-a-uuid"]}, headers=self._h("ana"))
        self.assertEqual(resp.status_code, 200, resp.text)
        out = resp.json()
        self.assertEqual(out["created"], 1)
        self.assertEqual(out["failed"], 1)
        sent = json.loads([x for x in _FakeApis.calls if x[1] == "/api/now/table/incident" and x[0] == "POST"][0][2])
        self.assertEqual((sent["impact"], sent["urgency"]), ("1", "1"))
        self.assertEqual(sent["assignment_group"], "SecOps")
        self.assertEqual(sent["correlation_id"], f"vapt:{other}")
        ticket = self.client.get(f"/findings/{other}/tickets", headers=self._h("ana")).json()[0]
        self.assertEqual(ticket["key"], "INC0010001")
        self.assertIn("incident.do%3Fsys_id%3Dabc123", ticket["url"])
        self.client.post("/connectors/tickets/sync", headers=self._h("ana"))
        ticket = self.client.get(f"/findings/{other}/tickets", headers=self._h("ana")).json()[0]
        self.assertTrue(ticket["done"])
        self.assertEqual(ticket["status"], "Resolved")
        db = self.Session()
        self.assertEqual(db.get(Finding, uuid.UUID(other)).status, "open")  # done_resolves is off by default
        db.close()


class SiemDeliveryTests(ConnectorTestBase):
    def test_cef_escaping_and_syslog_udp(self):
        f = Finding(id=uuid.uuid4(), scan_id=uuid.uuid4(), title="SQLi | in login=admin\nnext", category="web",
                    source="zap", status="open", port=443, protocol="tcp", state="open", severity="critical",
                    cve_id="CVE-2024-1", cvss_score=9.8, finding_metadata={"url": "https://a.example/login?x=1"})
        e = svc.finding_event(f)
        cef = svc.format_cef(e)
        self.assertTrue(cef.startswith("CEF:0|VAPT|VAPT Platform|"))
        self.assertIn("|finding.new|SQLi \\| in login=admin next|10|", cef)
        self.assertIn("request=https://a.example/login?x\\=1", cef)
        self.assertIn("cs1Label=cve cs1=CVE-2024-1", cef)
        self.assertIn("cn1=9.8", cef)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(5)
        cfg = svc.validate_config("syslog", {"host": "127.0.0.1", "port": sock.getsockname()[1], "facility": "local4"},
                                  has_secret=False)
        svc.deliver("syslog", cfg, None, [e])
        data = sock.recv(65535).decode()
        sock.close()
        self.assertTrue(data.startswith("<162>1 "), data)  # local4 (20) * 8 + crit (2)
        self.assertIn(" vapt-platform - finding.new - CEF:0|", data)

    def test_syslog_tcp_octet_framing_json(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        got = []

        def accept():
            conn, _ = srv.accept()
            with conn:
                buf = b""
                while True:
                    chunk = conn.recv(65535)
                    if not chunk:
                        break
                    buf += chunk
                got.append(buf)

        t = threading.Thread(target=accept)
        t.start()
        cfg = svc.validate_config("syslog", {"host": "127.0.0.1", "port": srv.getsockname()[1], "protocol": "tcp",
                                             "format": "json", "framing": "octet"}, has_secret=False)
        e = svc._stamp({"type": "audit", "severity": "info", "actor": "root", "action": "user.create", "_only": "x"})
        svc.deliver("syslog", cfg, None, [e])
        t.join(5)
        srv.close()
        length, msg = got[0].split(b" ", 1)
        self.assertEqual(int(length), len(msg))
        payload = json.loads(msg.decode().split(" - ", 2)[-1].split(" - ", 1)[-1])
        self.assertEqual(payload["action"], "user.create")
        self.assertNotIn("_only", payload)

    def test_splunk_backlog_retries_after_outage(self):
        cfg = svc.validate_config("splunk_hec", {"url": self.base, "min_severity": "medium"}, has_secret=True)
        target = {"id": "c1", "kind": "splunk_hec", "name": "splunk", "config": cfg, "secret": "hec-token"}
        events = [svc._stamp({"type": "finding.new", "severity": s, "title": s}) for s in ("low", "high", "critical")]
        _FakeApis.splunk_fail = 1
        svc._backlog.clear()
        svc._retry_at.clear()
        svc._failures.clear()
        with mock.patch.object(svc, "_siem_targets", return_value=[target]), mock.patch.object(svc, "_note") as note:
            svc._dispatch(events)
            self.assertEqual(len(svc._backlog["c1"]), 2)  # low is below the threshold
            self.assertFalse(note.call_args[0][1])
            svc._dispatch([])  # still backing off: nothing is sent
            self.assertEqual(len([c for c in _FakeApis.calls if c[0] == "POST"]), 1)
            svc._retry_at["c1"] = 0
            svc._dispatch([])
            self.assertEqual(len(svc._backlog["c1"]), 0)
            self.assertTrue(note.call_args[0][1])
        sent = [json.loads(line) for line in _FakeApis.calls[-1][2].splitlines()]
        self.assertEqual([s["event"]["title"] for s in sent], ["high", "critical"])
        self.assertEqual(sent[0]["sourcetype"], "vapt:event")
        svc._backlog.clear()

    def test_event_filters(self):
        cfg = {"events": ["finding.new", "audit"], "min_severity": "high"}
        self.assertTrue(svc.wants(cfg, {"type": "finding.new", "severity": "critical"}, "a"))
        self.assertFalse(svc.wants(cfg, {"type": "finding.new", "severity": "medium"}, "a"))
        self.assertFalse(svc.wants(cfg, {"type": "scan.finished", "severity": "critical"}, "a"))
        self.assertTrue(svc.wants(cfg, {"type": "audit", "severity": "info"}, "a"))
        self.assertTrue(svc.wants(cfg, {"type": "finding.new", "severity": "low", "_only": "a"}, "a"))
        self.assertFalse(svc.wants(cfg, {"type": "finding.new", "severity": "critical", "_only": "b"}, "a"))


class ForwarderHookTests(unittest.TestCase):
    def test_committed_changes_become_events_and_rollbacks_do_not(self):
        Session = make_db(TABLES)
        q = queue.Queue()
        sa_event.listen(Session, "after_flush", svc._after_flush)
        sa_event.listen(Session, "after_commit", svc._after_commit)
        sa_event.listen(Session, "after_soft_rollback", svc._after_rollback)
        try:
            with mock.patch.object(svc, "_running", True), mock.patch.object(svc, "_queue", q):
                db = Session()
                scan = _scan(db, status="running")
                f = _finding(db, scan, "Open redis", severity="critical", port=6379)
                db.add(AuditLog(actor="root", action="user.create", resource_type="user", resource_id="1", details={}))
                db.commit()
                f.status = "in_progress"
                scan.status = "completed"
                db.commit()
                _finding(db, scan, "Rolled back")
                db.rollback()
                db.close()
                events = []
                while not q.empty():
                    events.append(q.get_nowait())
        finally:
            sa_event.remove(Session, "after_flush", svc._after_flush)
            sa_event.remove(Session, "after_commit", svc._after_commit)
            sa_event.remove(Session, "after_soft_rollback", svc._after_rollback)
        types = [e["type"] for e in events]
        self.assertEqual(sorted(types), ["audit", "finding.new", "finding.status", "scan.finished"])
        status = next(e for e in events if e["type"] == "finding.status")
        self.assertEqual((status["previous_status"], status["status"]), ("open", "in_progress"))
        self.assertEqual(next(e for e in events if e["type"] == "finding.new")["target"], "10.0.0.5")
        self.assertNotIn("Rolled back", json.dumps(events))


class DeltaTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(reports_router.router, extra_tables=TABLES)
        db = self.Session()
        t0 = datetime(2026, 11, 1, tzinfo=timezone.utc)
        self.base = _scan(db, when=t0, name="november")
        _finding(db, self.base, "Old TLS", severity="medium")
        _finding(db, self.base, "Telnet open", severity="high", port=23)
        _finding(db, self.base, "Noise", severity="low", port=80, status="false_positive")
        self.cur = _scan(db, when=t0 + timedelta(days=30), name="december")
        _finding(db, self.cur, "Old TLS", severity="high")  # still there, now rated higher
        _finding(db, self.cur, "=cmd|' /C calc'!A0", severity="critical", port=3389)
        _finding(db, self.cur, "Noise", severity="low", port=80, status="false_positive")
        self.other = _scan(db, target="10.0.0.9", when=t0 + timedelta(days=31))
        self.running = _scan(db, when=t0 + timedelta(days=15), status="failed")
        db.commit()
        self.ids = {k: str(getattr(self, k).id) for k in ("base", "cur", "other", "running")}
        db.close()

    def test_compare_and_formats(self):
        resp = self.client.get("/reports/delta", params={"current": self.ids["cur"], "base": self.ids["base"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        d = resp.json()
        self.assertEqual([i["title"] for i in d["new"]], ["=cmd|' /C calc'!A0"])
        self.assertEqual([i["title"] for i in d["fixed"]], ["Telnet open"])
        self.assertEqual(d["unchanged"][0]["previous_severity"], "medium")
        self.assertEqual(d["summary"]["severity_changed"], 1)
        self.assertEqual(d["summary"]["trend"], "worse")
        self.assertEqual(d["base"]["findings"], 2)  # the false positive is left out
        # Default baseline: the previous *completed* scan of the same target (the failed one is skipped)
        auto = self.client.get("/reports/delta", params={"current": self.ids["cur"]}).json()
        self.assertEqual(auto["base"]["id"], self.ids["base"])
        self.assertEqual(self.client.get("/reports/delta", params={"current": self.ids["base"]}).status_code, 404)
        self.assertEqual(self.client.get("/reports/delta", params={"current": self.ids["cur"],
                                                                   "base": self.ids["other"]}).status_code, 400)
        swapped = self.client.get("/reports/delta", params={"current": self.ids["base"], "base": self.ids["cur"]}).json()
        self.assertEqual(swapped["current"]["id"], self.ids["cur"])
        csv_text = self.client.get("/reports/delta", params={"current": self.ids["cur"], "format": "csv"}).text
        self.assertIn("new,critical,,'=cmd", csv_text)
        pdf = self.client.get("/reports/delta", params={"current": self.ids["cur"], "format": "pdf"})
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        baselines = self.client.get("/reports/delta/baselines", params={"current": self.ids["cur"]}).json()
        self.assertEqual([b["name"] for b in baselines], ["scan", "november"])


if __name__ == "__main__":
    unittest.main()
