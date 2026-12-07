"""DevSecOps pipeline ingest: severities, SARIF, de-duplication across runs, and the pass/fail gate."""
import unittest
from datetime import datetime, timedelta, timezone

import app.models.platform  # noqa: F401
import app.models.scan  # noqa: F401
import app.models.tenant  # noqa: F401
from app.models.finding import Finding
from app.routers import auth as auth_router
from app.routers import platform as platform_router
from app.services.pipeline_gate import normalize_severity
from tests.auth_testkit import add_user, make_client

TABLES = ["tenants", "scans", "findings", "assets", "finding_comments", "devsecops_hooks", "devsecops_events",
          "public_api_keys", "plugin_registrations"]
PW = "Correct-Horse-42!"


def sarif(results, rules=None, tool="Semgrep"):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": rules or []}}, "results": results}]}


class SeverityTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_severity("CRITICAL"), ("critical", True))
        self.assertEqual(normalize_severity("moderate"), ("medium", True))
        self.assertEqual(normalize_severity("error"), ("high", True))
        self.assertEqual(normalize_severity("9.8"), ("critical", True))
        self.assertEqual(normalize_severity(None, 5.0), ("medium", True))
        self.assertEqual(normalize_severity("bogus"), ("medium", False))
        self.assertEqual(normalize_severity(None), ("medium", True))


class PipelineGateTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, platform_router.router, platform_router.ingest_router,
                                                extra_tables=TABLES)
        add_user(self.Session, "admin1", role="admin")
        h = {"Authorization": "Bearer " + self.client.post(
            "/auth/login", data={"username": "admin1", "password": PW}).json()["access_token"]}
        made = self.client.post("/platform/devsecops/hooks", headers=h, json={
            "name": "web", "provider": "github", "project_name": "shop", "target_url": "https://shop.example"})
        self.assertEqual(made.status_code, 200, made.text)
        self.hook_id, self.secret = made.json()["id"], made.json()["secret"]

    def post(self, body, token=None):
        return self.client.post(f"/platform/devsecops/ingest/{self.hook_id}", json=body,
                                headers={"X-Hook-Token": token or self.secret})

    def findings(self):
        db = self.Session()
        try:
            return {f.title: f for f in db.query(Finding).all()}
        finally:
            db.close()

    def test_auth_and_validation(self):
        self.assertEqual(self.post({"findings": []}, token="wrong").status_code, 401)
        self.assertEqual(self.client.post("/platform/devsecops/ingest/not-a-uuid", json={},
                                          headers={"X-Hook-Token": self.secret}).status_code, 404)
        self.assertEqual(self.post({"findings": "nope"}).status_code, 400)
        self.assertEqual(self.post({"findings": [], "gate": {"fail_on": "sometimes"}}).status_code, 400)
        self.assertEqual(self.post({"runs": [{"tool": {"driver": "x"}, "results": []}]}).status_code, 400)
        r = self.post({"findings": [{"title": "t", "severity": "low", "cvss_score": "n/a", "cve_id": 123}]})
        self.assertEqual(r.status_code, 200, r.text)

    def test_gate_and_dedup_across_runs(self):
        run1 = {"tool": "trivy", "findings": [
            {"title": "Old openssl", "severity": "HIGH", "package": "openssl", "cve_id": "CVE-2024-0001"},
            {"title": "Old openssl", "severity": "high", "package": "openssl", "cve_id": "CVE-2024-0001"},
            {"title": "Verbose banner", "severity": "weird", "package": "nginx"},
        ]}
        r = self.post(run1)
        self.assertEqual(r.status_code, 200, r.text)
        gate = r.json()["gate"]
        self.assertFalse(gate["passed"])
        self.assertEqual((gate["new"], gate["duplicates_merged"], gate["blocking"]), (2, 1, 1))
        self.assertEqual(gate["open_by_severity"]["medium"], 1)  # "weird" -> medium, with a warning
        self.assertTrue(any("unrecognised severity" in w for w in gate["warnings"]))
        self.assertEqual(r.json()["status"], "failed")
        first_id = self.findings()["Old openssl"].id

        # Second run: openssl still there (same record), banner fixed, gate counts new only -> passes.
        r = self.post({"tool": "trivy", "gate": {"new_only": True}, "findings": [
            {"title": "Old openssl", "severity": "high", "package": "openssl", "cve_id": "CVE-2024-0001"}]})
        gate = r.json()["gate"]
        self.assertTrue(gate["passed"], gate)
        self.assertEqual((gate["new"], gate["still_open"], gate["fixed"]), (0, 1, 1))
        rows = self.findings()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows["Old openssl"].id, first_id)
        self.assertEqual(rows["Verbose banner"].status, "resolved")

        # Accepted risk does not fail the gate.
        db = self.Session()
        f = db.get(Finding, first_id)
        f.status, f.risk_expires_at = "risk_accepted", datetime.now(timezone.utc) + timedelta(days=30)
        db.commit()
        db.close()
        r = self.post({"tool": "trivy", "findings": [
            {"title": "Old openssl", "severity": "high", "package": "openssl", "cve_id": "CVE-2024-0001"},
            {"title": "Verbose banner", "severity": "low", "package": "nginx"}]})
        gate = r.json()["gate"]
        self.assertTrue(gate["passed"], gate)
        self.assertEqual((gate["reopened"], gate["suppressed"]), (1, 1))
        self.assertEqual(self.findings()["Verbose banner"].status, "open")
        self.assertEqual(self.findings()["Old openssl"].status, "risk_accepted")

        # A different tool on the same hook does not resolve trivy's findings.
        r = self.post({"tool": "gitleaks", "gate": {"fail_on": "none"}, "findings": []})
        self.assertEqual(r.json()["gate"]["fixed"], 0)
        self.assertEqual(self.findings()["Verbose banner"].status, "open")

    def test_sarif(self):
        rules = [{"id": "py.sqli", "shortDescription": {"text": "SQL injection"},
                  "properties": {"security-severity": "8.1"}, "help": {"text": "Use bound parameters."}},
                 {"id": "py.debug", "shortDescription": {"text": "Debug enabled"}, "defaultConfiguration": {"level": "note"}}]
        results = [
            {"ruleId": "py.sqli", "message": {"text": "query built from input"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 12}}}],
             "partialFingerprints": {"primaryLocationLineHash": "abc"}},
            {"ruleId": "py.debug", "message": {"text": "DEBUG=True"}},
            {"ruleId": "py.debug", "message": {"text": "ignored"}, "suppressions": [{"kind": "inSource"}]},
        ]
        r = self.post({"sarif": sarif(results, rules), "gate": {"fail_on": "critical"}})
        self.assertEqual(r.status_code, 200, r.text)
        gate = r.json()["gate"]
        self.assertTrue(gate["passed"])
        self.assertEqual(gate["new"], 2)
        rows = self.findings()
        self.assertEqual(rows["SQL injection"].severity, "high")
        self.assertEqual(rows["SQL injection"].source, "Semgrep")
        self.assertEqual(rows["SQL injection"].finding_metadata["location"], "app/db.py:12")
        self.assertEqual(rows["Debug enabled"].severity, "low")
        # The line moved but the fingerprint is the same -> still the same finding.
        results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 40
        gate = self.post(sarif(results[:1], rules)).json()["gate"]
        self.assertEqual((gate["new"], gate["still_open"], gate["fixed"]), (0, 1, 1))
        self.assertFalse(gate["passed"])  # default fail_on=high
        self.assertEqual(gate["blocking_findings"][0]["location"], "app/db.py:40")


class IngestWiringTests(unittest.TestCase):
    def test_real_app_accepts_the_hook_token_without_a_session(self):
        """main.py mounts every other /platform route behind sign-in; ingest must stay reachable for CI."""
        from unittest import mock

        from fastapi.testclient import TestClient

        from app.database import Base, get_db
        from app.services.platform import create_devsecops_hook
        from tests.auth_testkit import make_db

        with mock.patch.object(Base.metadata, "create_all"):  # main.py creates tables at import time
            from app.main import app
        Session = make_db(TABLES)
        db = Session()
        hook, secret = create_devsecops_hook(db, "ci", "github", "shop", "https://shop.example", {})
        db.close()

        def _db():
            s = Session()
            try:
                yield s
            finally:
                s.close()

        app.dependency_overrides[get_db] = _db
        self.addCleanup(app.dependency_overrides.pop, get_db, None)
        client = TestClient(app)
        r = client.post(f"/platform/devsecops/ingest/{hook.id}", json={"findings": []}, headers={"X-Hook-Token": secret})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["gate"]["passed"])
        self.assertEqual(client.post(f"/platform/devsecops/ingest/{hook.id}", json={}, headers={"X-Hook-Token": "x"}).status_code, 401)
        self.assertEqual(client.get("/platform/devsecops/hooks").status_code, 401)


if __name__ == "__main__":
    unittest.main()
