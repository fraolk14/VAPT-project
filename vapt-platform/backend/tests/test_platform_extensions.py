"""EASM discovery, compliance packs and plugins."""
import hashlib
import tempfile
import textwrap
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import app.models.easm  # noqa: F401
import app.models.notification  # noqa: F401
import app.models.platform  # noqa: F401
import app.models.scan  # noqa: F401
import app.models.schedule  # noqa: F401
import app.models.scope  # noqa: F401
import app.models.tenant  # noqa: F401
from app.models.asset import Asset
from app.models.easm import EasmDomain, EasmHost
from app.models.finding import Finding
from app.models.notification import Notification
from app.models.platform import PluginRegistration
from app.models.scan import Scan
from app.models.schedule import ScheduledScan
from app.models.scope import PlatformSetting, ScanScope
from app.routers import auth as auth_router
from app.routers import platform as platform_router
from app.services import compliance_packs, easm, plugins
from tests.auth_testkit import add_user, make_client, make_db

TABLES = ["tenants", "scans", "findings", "assets", "finding_comments", "false_positive_rules", "notifications",
          "scan_scopes", "platform_settings", "easm_domains", "easm_hosts", "plugin_registrations", "scheduled_scans",
          "public_api_keys"]
PW = "Correct-Horse-42!"


def _resolver(table, default=None):
    return lambda name: list(table.get(name, default or []))


class EasmTests(unittest.TestCase):
    def setUp(self):
        self.Session = make_db(TABLES)
        mock.patch("app.services.scope._resolve", return_value=[]).start()
        mock.patch("app.services.scope._own_container_networks", return_value=[]).start()

    def tearDown(self):
        mock.patch.stopall()

    def test_normalize_domain(self):
        self.assertEqual(easm.normalize_domain("https://*.Example.COM/login"), "example.com")
        with self.assertRaises(easm.EasmError):
            easm.normalize_domain("10.0.0.1")
        with self.assertRaises(easm.EasmError):
            easm.normalize_domain("not a domain")

    def test_discover_merges_sources_and_drops_guesses_that_do_not_exist(self):
        guess = easm.COMMON_NAMES[1]
        table = {"example.com": ["93.184.216.34"], "www.example.com": ["10.0.0.1"], f"{guess}.example.com": ["10.0.0.2"]}
        hosts, notes = easm.discover("example.com", brute_force=True,
                                     sources={"ct": lambda d: {"www.example.com", "old.example.com"}},
                                     resolver=_resolver(table))
        self.assertIn("www.example.com", hosts)
        self.assertEqual(hosts["old.example.com"]["ips"], [])  # seen in CT logs, no longer resolves: kept
        self.assertIn(f"{guess}.example.com", hosts)
        self.assertEqual(hosts[f"{guess}.example.com"]["sources"], ["dns"])
        self.assertNotIn(f"{easm.COMMON_NAMES[2]}.example.com", hosts)  # guessed, does not resolve
        self.assertEqual(notes, [])

    def test_wildcard_dns_guesses_are_ignored(self):
        table = {"www.example.com": ["10.0.0.1"]}
        hosts, notes = easm.discover("example.com", brute_force=True, sources={"ct": lambda d: {"www.example.com"}},
                                     resolver=_resolver(table, default=["9.9.9.9"]))
        self.assertEqual(sorted(hosts), ["example.com", "www.example.com"])
        self.assertTrue(any("Wildcard" in n for n in notes))

    def test_failing_ct_source_falls_back(self):
        def broken(_d):
            raise RuntimeError("rate limited")

        hosts, notes = easm.discover("example.com", brute_force=False,
                                     sources={"a": broken, "b": lambda d: {"api.example.com"}},
                                     resolver=_resolver({"api.example.com": ["10.0.0.3"]}))
        self.assertIn("api.example.com", hosts)
        self.assertTrue(any("a unavailable" in n for n in notes))

    def test_run_discovery_probes_only_in_scope_hosts_and_reports_new_ones(self):
        db = self.Session()
        db.add(PlatformSetting(key="scan_scope_mode", value="enforce"))
        db.add(ScanScope(name="Shop", kind="domain", value="www.example.com", include_subdomains=False,
                         owner="CISO", authorization_ref="SOW-7"))
        row = EasmDomain(domain="example.com", created_by="alice", brute_force=False)
        db.add(row)
        db.commit()
        found = {"www.example.com": {"ips": ["10.0.0.1"], "sources": ["ct"]},
                 "api.example.com": {"ips": ["10.0.0.2"], "sources": ["ct"]}}
        probed = []

        def probe(host):
            probed.append(host)
            return {"https_status": 200, "http_status": 301, "title": "Shop", "server": "nginx"}

        summary = easm.run_discovery(db, row, discover_fn=lambda d, brute_force: (dict(found), []), probe_fn=probe)
        self.assertEqual(probed, ["www.example.com"])
        self.assertEqual((summary["hosts"], summary["new"], summary["probed"], summary["not_probed"]), (2, 2, 1, 1))
        hosts = {h.hostname: h for h in db.query(EasmHost).all()}
        self.assertTrue(hosts["www.example.com"].live)
        self.assertEqual(hosts["www.example.com"].title, "Shop")
        self.assertTrue(hosts["api.example.com"].probe_note.startswith("Not probed"))
        self.assertEqual(db.query(Asset).count(), 2)
        self.assertEqual(db.query(Notification).count(), 0)  # the first run is the baseline

        found["dev.example.com"] = {"ips": ["10.0.0.9"], "sources": ["ct"]}
        summary = easm.run_discovery(db, row, discover_fn=lambda d, brute_force: (dict(found), []), probe_fn=probe)
        self.assertEqual(summary["new_hosts"], ["dev.example.com"])
        note = db.query(Notification).one()
        self.assertEqual((note.username, note.kind), ("alice", "easm.new_hosts"))
        self.assertEqual(db.query(EasmHost).count(), 3)
        db.close()


class ComplianceTests(unittest.TestCase):
    def setUp(self):
        self.Session = make_db(TABLES)
        db = self.Session()
        now = datetime.now(timezone.utc)
        scan = Scan(scan_name="shop web", scan_type="web", tool="zap", status="completed",
                    target="https://shop.example.com", engine_metadata={}, result_summary={},
                    finished_at=now - timedelta(days=1))
        old = Scan(scan_name="old", scan_type="network", tool="openvas", status="completed", target="10.0.0.5",
                   engine_metadata={}, result_summary={}, finished_at=now - timedelta(days=200))
        db.add_all([scan, old])
        db.flush()
        meta = {"url": "https://shop.example.com/search"}
        db.add_all([
            Finding(scan_id=scan.id, title="SQL injection in search", category="web", source="zap", port=443,
                    protocol="tcp", state="open", severity="high", status="open", finding_metadata=meta),
            Finding(scan_id=scan.id, title="Missing Content-Security-Policy header", category="web", source="zap",
                    port=443, protocol="tcp", state="open", severity="medium", status="risk_accepted",
                    finding_metadata=meta),
        ])
        db.commit()
        self.scan_id = scan.id
        db.close()

    def test_control_statuses_and_score(self):
        db = self.Session()
        report = compliance_packs.evaluate(db, "owasp-top10-2021", targets=["shop.example.com"])
        status = {c["id"]: c["status"] for c in report["controls"]}
        self.assertEqual(status["A03"], "fail")
        self.assertEqual(status["A05"], "accepted_risk")
        self.assertEqual(status["A02"], "pass")
        self.assertEqual(status["A04"], "manual")
        s = report["summary"]
        self.assertEqual(s["score"], round(100 * (s["pass"] + s["accepted_risk"]) / (s["pass"] + s["fail"] + s["accepted_risk"])))
        self.assertEqual(len(report["scans"]), 1)  # the 200-day-old scan is outside the window
        self.assertIn("A03", compliance_packs.report_csv(report))
        self.assertTrue(compliance_packs.report_pdf(report).startswith(b"%PDF"))
        with self.assertRaises(KeyError):
            compliance_packs.evaluate(db, "made-up-pack")
        db.close()

    def test_network_controls_are_not_tested_without_network_scans(self):
        db = self.Session()
        report = compliance_packs.evaluate(db, "cis-controls-v8", days=30)
        tested_by = {c["id"]: (c["status"], c["tested_by"]) for c in report["controls"]}
        self.assertTrue(any(st == "not_tested" and "network" in kinds and "web" not in kinds
                            for st, kinds in tested_by.values()))
        db.close()

    def test_scheduled_scan_gets_its_compliance_summary(self):
        from app.services.scheduler import attach_compliance_reports

        db = self.Session()
        job = ScheduledScan(job_name="weekly shop", scan_type="web", tool="zap", target="https://shop.example.com",
                            created_by="alice", options={"compliance_pack": "owasp-top10-2021"})
        db.add(job)
        db.flush()
        scan = db.get(Scan, self.scan_id)
        scan.engine_metadata = {"compliance_pack": "owasp-top10-2021", "scheduled_job_id": str(job.id)}
        db.commit()
        self.assertEqual(attach_compliance_reports(db), 1)
        db.expire_all()
        summary = db.get(Scan, self.scan_id).engine_metadata["compliance"]
        self.assertEqual(summary["pack"], "owasp-top10-2021")
        self.assertIn("A03", summary["failing_controls"])
        note = db.query(Notification).one()
        self.assertEqual((note.username, note.kind), ("alice", "compliance.report"))
        self.assertEqual(attach_compliance_reports(db), 0)  # once per scan
        db.close()


class _Resp:
    def __init__(self, status, text="", headers=None):
        self.status_code, self.text, self.headers = status, text, headers or {}


GIT_CHECK = {"name": "Exposed .git", "severity": "high", "requests": [{"method": "GET", "path": "/.git/config"}],
             "matchers": [{"type": "status", "status": [200]}, {"type": "word", "words": ["[core]"]}],
             "remediation": "Block /.git."}

PLUGIN_CODE = textwrap.dedent('''
    from app.plugin_sdk import VaptPlugin, finding

    class Demo(VaptPlugin):
        name = "demo"
        version = "{version}"

        def check_web(self, url, ctx):
            return [finding("Demo issue", "low", url=url, evidence="seen")]

        def on_findings(self, findings, ctx):
            for f in findings:
                f.setdefault("metadata", {{}})["demo"] = True
            return findings
''')


class PluginTests(unittest.TestCase):
    def setUp(self):
        self.Session = make_db(TABLES)
        self.dir = Path(tempfile.mkdtemp())

    def _write(self, folder, code):
        (self.dir / folder).mkdir(exist_ok=True)
        (self.dir / folder / "plugin.py").write_text(code, encoding="utf-8")

    def test_http_check_validation(self):
        clean = plugins.validate_http_check(GIT_CHECK)
        self.assertEqual(clean["requests"][0]["path"], "/.git/config")
        bad = [
            {**GIT_CHECK, "requests": [{"path": "http://evil.example/"}]},
            {**GIT_CHECK, "requests": [{"path": "//evil.example/x"}]},
            {**GIT_CHECK, "requests": [{"path": "/x", "headers": {"Authorization": "Bearer x"}}]},
            {**GIT_CHECK, "requests": [{"path": "/x", "headers": {"X-A": "a\r\nHost: evil"}}]},
            {**GIT_CHECK, "requests": [{"path": "/x", "method": "DELETE"}]},
            {**GIT_CHECK, "matchers": [{"type": "regex", "regex": ["("]}]},
            {**GIT_CHECK, "severity": "apocalyptic"},
            {**GIT_CHECK, "requests": [{"path": "/x"}] * 6},
        ]
        for template in bad:
            with self.assertRaises(plugins.PluginError, msg=str(template)):
                plugins.validate_http_check(template)

    def test_http_check_matching(self):
        t = plugins.validate_http_check(GIT_CHECK)
        hit = plugins.run_http_check(t, "https://shop.example.com/",
                                     lambda m, u, **k: _Resp(200, "[core]\nbare = false"))
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["metadata"]["url"], "https://shop.example.com/.git/config")
        self.assertIn("HTTP 200", hit[0]["evidence"])
        self.assertEqual(plugins.run_http_check(t, "https://shop.example.com", lambda m, u, **k: _Resp(404, "[core]")), [])
        neg = plugins.validate_http_check({**GIT_CHECK, "matchers": [{"type": "word", "part": "header",
                                                                      "words": ["Strict-Transport-Security"],
                                                                      "negative": True}]})
        self.assertEqual(len(plugins.run_http_check(neg, "https://a.example", lambda m, u, **k: _Resp(200, "", {"Server": "x"}))), 1)
        self.assertEqual(plugins.run_http_check(
            neg, "https://a.example", lambda m, u, **k: _Resp(200, "", {"Strict-Transport-Security": "max-age=1"})), [])

    def test_plugin_http_stays_on_the_scanned_origin(self):
        call = plugins.scoped_http("https://shop.example.com/app", ["X-Session: abc"])
        with self.assertRaises(plugins.PluginError):
            call("GET", "https://evil.example/")
        with mock.patch("app.services.plugins.requests.request", return_value=_Resp(200)) as req:
            call("GET", "https://shop.example.com/robots.txt")
        kwargs = req.call_args.kwargs
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["headers"]["X-Session"], "abc")

    def test_python_plugins_need_approval_and_lose_it_when_changed(self):
        self._write("demo", PLUGIN_CODE.format(version="1.0"))
        self._write("broken", "this is not python")
        self._write("_skipped", PLUGIN_CODE.format(version="9"))
        db = self.Session()
        found = plugins.discover(db, self.dir)
        self.assertEqual(found["demo"], "loaded")
        self.assertTrue(found["broken"].startswith("error"))
        self.assertNotIn("_skipped", str(found))
        reg = db.query(PluginRegistration).filter_by(name="demo").one()
        self.assertFalse(reg.enabled)
        self.assertEqual(sorted(reg.capabilities), ["check_web", "on_findings"])

        scan = SimpleNamespace(id=uuid.uuid4(), status="running", engine_metadata={}, tool="zap", scan_type="web",
                               target="https://shop.example.com", tenant_id="default")
        self.assertEqual(plugins.run_scan_hooks(db, scan, []), [])  # nothing enabled yet

        # Enabling approves the exact file
        reg.enabled = True
        reg.config = {**reg.config, "approved_sha256": reg.config["sha256"]}
        db.commit()
        out = plugins.run_scan_hooks(db, scan, [{"title": "ZAP thing", "severity": "medium", "metadata": {}}])
        titles = sorted(f["title"] for f in out)
        self.assertEqual(titles, ["Demo issue", "ZAP thing"])
        demo = [f for f in out if f["title"] == "Demo issue"][0]
        self.assertEqual(demo["source"], "plugin:demo")
        self.assertTrue(all(f["metadata"].get("demo") for f in out))  # on_findings enriched everything
        self.assertTrue(scan.engine_metadata["plugin_checks_done"])
        again = plugins.run_scan_hooks(db, scan, [])
        self.assertEqual(again, [])  # active checks run once per scan

        # A changed file is disabled until re-approved
        self._write("demo", PLUGIN_CODE.format(version="2.0"))
        plugins.discover(db, self.dir)
        reg = db.query(PluginRegistration).filter_by(name="demo").one()
        self.assertFalse(reg.enabled)
        self.assertNotIn("approved_sha256", reg.config)
        # Even if someone flips the flag in the database, unapproved code does not run
        reg.enabled = True
        db.commit()
        scan2 = SimpleNamespace(**{**scan.__dict__, "engine_metadata": {}})
        self.assertEqual(plugins.run_scan_hooks(db, scan2, []), [])
        db.close()

    def test_failing_or_slow_hooks_never_cost_the_scan(self):
        self._write("bad", textwrap.dedent('''
            import time
            from app.plugin_sdk import VaptPlugin

            class Bad(VaptPlugin):
                name = "bad"

                def check_web(self, url, ctx):
                    raise RuntimeError("boom")

                def on_findings(self, findings, ctx):
                    time.sleep(5)
                    return []
        '''))
        db = self.Session()
        plugins.discover(db, self.dir)
        reg = db.query(PluginRegistration).filter_by(name="bad").one()
        reg.enabled = True
        reg.config = {**reg.config, "approved_sha256": hashlib.sha256((self.dir / "bad" / "plugin.py").read_bytes()).hexdigest()}
        db.commit()
        scan = SimpleNamespace(id=uuid.uuid4(), status="running", engine_metadata={}, tool="zap", scan_type="web",
                               target="https://shop.example.com", tenant_id="default")
        with mock.patch.object(plugins, "TIMEOUT", 1):
            out = plugins.run_scan_hooks(db, scan, [{"title": "kept", "severity": "low"}])
        self.assertEqual([f["title"] for f in out], ["kept"])
        db.commit()
        self.assertIn("timed out", db.query(PluginRegistration).filter_by(name="bad").one().config["last_error"])
        db.close()


class PluginApiTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, platform_router.router, extra_tables=TABLES)
        add_user(self.Session, "admin1", role="admin")
        add_user(self.Session, "ana", role="analyst")
        self.h = {"Authorization": "Bearer " + self.client.post(
            "/auth/login", data={"username": "admin1", "password": PW}).json()["access_token"]}
        self.ha = {"Authorization": "Bearer " + self.client.post(
            "/auth/login", data={"username": "ana", "password": PW}).json()["access_token"]}

    def test_http_check_lifecycle(self):
        body = {"name": "Exposed .git", "plugin_type": "http_check", "config": {k: v for k, v in GIT_CHECK.items() if k != "name"}}
        self.assertEqual(self.client.post("/platform/plugins", json=body, headers=self.ha).status_code, 403)
        made = self.client.post("/platform/plugins", json=body, headers=self.h)
        self.assertEqual(made.status_code, 200, made.text)
        pid = made.json()["id"]
        self.assertTrue(made.json()["enabled"])
        self.assertEqual(self.client.post("/platform/plugins", json=body, headers=self.h).status_code, 400)  # duplicate
        self.assertEqual(self.client.post("/platform/plugins", json={"name": "x", "plugin_type": "python",
                                                                     "entrypoint": "evil:Code"},
                                          headers=self.h).status_code, 400)
        bad = {**body, "name": "bad", "config": {**body["config"], "requests": [{"path": "https://evil.example/"}]}}
        self.assertEqual(self.client.post("/platform/plugins", json=bad, headers=self.h).status_code, 400)

        with mock.patch("app.services.plugins.requests.request", return_value=_Resp(200, "[core]")):
            tested = self.client.post(f"/platform/plugins/{pid}/test", json={"url": "https://shop.example.com"},
                                      headers=self.h)
        self.assertEqual(tested.status_code, 200, tested.text)
        self.assertTrue(tested.json()["matched"])

        off = self.client.post(f"/platform/plugins/{pid}/toggle", headers=self.h)
        self.assertFalse(off.json()["enabled"])
        self.assertEqual(self.client.post("/platform/plugins/not-a-uuid/toggle", headers=self.h).status_code, 404)
        self.assertEqual(self.client.delete(f"/platform/plugins/{pid}", headers=self.h).status_code, 200)
        self.assertEqual(self.client.get("/platform/plugins", headers=self.h).json(), [])


if __name__ == "__main__":
    unittest.main()
