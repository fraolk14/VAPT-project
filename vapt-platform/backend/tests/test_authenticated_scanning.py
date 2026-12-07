"""Authenticated scanning: credential vault, web sign-in, SSH checks, header injection."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import app.models.credential  # noqa: F401
import app.models.scan  # noqa: F401
import app.models.scope  # noqa: F401
from app.models.credential import ScanCredential, SSHHostKey, WebAuthProfile
from app.routers import auth as auth_router
from app.routers import credentials as credentials_router
from app.routers import scan as scan_router
from app.services import credentialed_scan as cs
from app.services import web_pipeline as wp
from app.services.crypto import encrypt_secret
from app.services.web_auth import WebAuthError, build_context
from tests.auth_testkit import add_user, make_client, make_db

PW = "Correct-Horse-42!"
TABLES = ["scans", "scan_scopes", "platform_settings", "scan_credentials", "web_auth_profiles", "ssh_host_keys",
          "findings", "assets"]


class _LoginApp(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b'<form method="post"><input type="hidden" name="csrf" value="tok123"><input name="user"></form>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        if self.path == "/api/login":
            data = json.loads(raw)
            ok = data.get("email") == "alice" and data.get("pw") == "s3cret"
            self.send_response(200 if ok else 401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"data": {"token": "jwt-abc"}} if ok else {"error": "no"}).encode())
            return
        ok = "user=alice" in raw and "pass=s3cret" in raw and "csrf=tok123" in raw
        self.send_response(200)
        if ok:
            self.send_header("Set-Cookie", "session=xyz; Path=/")
        self.end_headers()
        self.wfile.write(b"Welcome alice" if ok else b"Bad login")


class WebSignInTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _LoginApp)
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _profile(self, **kw):
        return WebAuthProfile(name="app", target_origin=self.origin, exclude_regex=[], extra_fields={}, **kw)

    def test_form_login_collects_session_cookie_and_csrf(self):
        p = self._profile(method="form", login_url="/login", username="alice", secret=encrypt_secret("s3cret"),
                          username_field="user", password_field="pass", logged_in_regex="Welcome")
        ctx = build_context(p, self.origin + "/app")
        self.assertEqual(ctx.headers, ["Cookie: session=xyz"])
        bad = self._profile(method="form", login_url="/login", username="alice", secret=encrypt_secret("wrong"),
                            username_field="user", password_field="pass", logged_in_regex="Welcome")
        with self.assertRaises(WebAuthError):
            build_context(bad)

    def test_json_login_returns_bearer_token(self):
        p = self._profile(method="json", login_url="/api/login", username="alice", secret=encrypt_secret("s3cret"),
                          username_field="email", password_field="pw", token_path="data.token")
        self.assertEqual(build_context(p).headers, ["Authorization: Bearer jwt-abc"])

    def test_profile_is_bound_to_its_site(self):
        p = self._profile(method="basic", username="u", secret=encrypt_secret("p"))
        with self.assertRaises(WebAuthError):
            build_context(p, "https://other.example.com/")
        off_site = self._profile(method="form", login_url="https://evil.example.com/login", username="u",
                                 secret=encrypt_secret("p"))
        with self.assertRaises(WebAuthError):
            build_context(off_site)


class VaultApiTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router, credentials_router.router, scan_router.router,
                                                extra_tables=TABLES)
        add_user(self.Session, "root", role="admin")
        add_user(self.Session, "ana", role="analyst")
        self.tokens = {}

    def _h(self, user):
        if user not in self.tokens:
            self.tokens[user] = self.client.post("/auth/login", data={"username": user, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def test_secrets_are_encrypted_and_never_returned(self):
        body = {"name": "linux-ro", "kind": "ssh_password", "username": "scanner", "secret": "Hunter2-very-secret",
                "host_scope": "10.0.0.0/8"}
        self.assertEqual(self.client.post("/credentials/ssh", json=body, headers=self._h("ana")).status_code, 403)
        resp = self.client.post("/credentials/ssh", json=body, headers=self._h("root"))
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertNotIn("Hunter2", resp.text)
        listed = self.client.get("/credentials/ssh", headers=self._h("ana"))
        self.assertEqual(listed.status_code, 200)
        self.assertNotIn("Hunter2", listed.text)
        db = self.Session()
        stored = db.query(ScanCredential).one().secret
        db.close()
        self.assertTrue(stored.startswith("enc:v1:"))
        self.assertNotIn("Hunter2", stored)

        web = {"name": "portal", "method": "header", "target_origin": "https://portal.example.com/app",
               "headers": {"Authorization": "Bearer very-secret-token"}}
        resp = self.client.post("/credentials/web", json=web, headers=self._h("root"))
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["target_origin"], "https://portal.example.com")
        self.assertNotIn("very-secret-token", self.client.get("/credentials/web", headers=self._h("ana")).text)
        off = {**web, "method": "form", "login_url": "https://evil.example.com/login", "password": "x"}
        self.assertEqual(self.client.post("/credentials/web", json=off, headers=self._h("root")).status_code, 400)

    def test_scans_reject_unknown_credentials_and_foreign_profiles(self):
        with mock.patch("app.services.scope._resolve", return_value=[]), \
                mock.patch("app.services.scope._own_container_networks", return_value=[]), \
                mock.patch("app.routers.scan.enqueue_openvas_scan"), mock.patch("app.routers.scan.enqueue_zap_scan"):
            resp = self.client.post("/scans/network", json={"target": "203.0.113.5", "credential_ids": [
                "00000000-0000-0000-0000-000000000000"]}, headers=self._h("ana"))
            self.assertEqual(resp.status_code, 400)
            pid = self.client.post("/credentials/web", json={
                "name": "portal", "method": "basic", "target_origin": "https://portal.example.com",
                "username": "u", "password": "p"}, headers=self._h("root")).json()["id"]
            resp = self.client.post("/scans/web", json={"target": "https://shop.example.com", "auth_profile_id": pid},
                                    headers=self._h("ana"))
            self.assertEqual(resp.status_code, 400)
            self.assertIn("portal.example.com", resp.text)
            ok = self.client.post("/scans/web", json={"target": "https://portal.example.com/", "auth_profile_id": pid},
                                  headers=self._h("ana"))
            self.assertEqual(ok.status_code, 200, ok.text)


class SSHChecksTests(unittest.TestCase):
    def test_ecosystem_and_package_parsing(self):
        rel = cs.parse_os_release('ID=ubuntu\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\n')
        self.assertEqual(cs.osv_ecosystem(rel), "Ubuntu:22.04:LTS")
        self.assertEqual(cs.osv_ecosystem({"ID": "debian", "VERSION_ID": "12"}), "Debian:12")
        self.assertEqual(cs.osv_ecosystem({"ID": "alpine", "VERSION_ID": "3.19.1"}), "Alpine:v3.19")
        self.assertIsNone(cs.osv_ecosystem({"ID": "arch"}))
        dpkg = "libssl3:amd64\t3.0.2-0ubuntu1.10\topenssl\t3.0.2-0ubuntu1.10\nopenssl\t3.0.2-0ubuntu1.10\topenssl\t3.0.2-0ubuntu1.10\n"
        self.assertEqual(cs.parse_packages(dpkg, "Ubuntu:22.04:LTS"), [{"name": "openssl", "version": "3.0.2-0ubuntu1.10"}])
        self.assertEqual(cs.parse_packages("musl-1.2.4-r2\nbusybox-1.36.1-r15\n", "Alpine:v3.19"),
                         [{"name": "musl", "version": "1.2.4-r2"}, {"name": "busybox", "version": "1.36.1-r15"}])

    def test_config_findings(self):
        found = cs._config_findings("10.0.0.5", 22, "permitrootlogin yes\npasswordauthentication no\n", "644 root")
        titles = {f["title"] for f in found}
        self.assertIn("SSH allows direct root login", titles)
        self.assertIn("/etc/shadow is world-readable", titles)
        self.assertNotIn("SSH accepts password logins", titles)

    def test_host_key_trust_on_first_use(self):
        Session = make_db(TABLES)
        db = Session()
        key = mock.Mock()
        key.get_name.return_value = "ssh-ed25519"
        key.get_base64.return_value = "AAAA1"
        cs._check_host_key(db, "10.0.0.5", 22, key)
        cs._check_host_key(db, "10.0.0.5", 22, key)  # same key: fine
        self.assertEqual(db.query(SSHHostKey).count(), 1)
        key.get_base64.return_value = "BBBB2"
        with self.assertRaises(cs.HostKeyChanged):
            cs._check_host_key(db, "10.0.0.5", 22, key)
        db.close()

    def test_host_scope_and_first_working_credential(self):
        Session = make_db(TABLES)
        db = Session()
        wrong = ScanCredential(name="wrong", kind="ssh_password", username="a", secret=encrypt_secret("x"), port=22)
        scoped = ScanCredential(name="dmz", kind="ssh_password", username="b", secret=encrypt_secret("y"), port=22,
                                host_scope="192.168.50.0/24")
        good = ScanCredential(name="good", kind="ssh_password", username="c", secret=encrypt_secret("z"), port=22)
        db.add_all([wrong, scoped, good])
        db.commit()
        tried = []

        def fake_check(db_, cred, host, port):
            tried.append(cred.name)
            if cred.name != "good":
                raise RuntimeError("Authentication failed")
            return [cs._finding(host, port, "Vulnerable package: openssl", "medium", "e", "r", {})], {"os": "Ubuntu"}

        with mock.patch.object(cs, "check_host", side_effect=fake_check):
            findings, results = cs.run_credentialed_checks(db, [str(wrong.id), str(scoped.id), str(good.id)],
                                                           [("10.0.0.5", 22)])
        self.assertEqual(tried, ["wrong", "good"])  # the dmz credential is never offered outside its scope
        self.assertTrue(results[0]["authenticated"])
        self.assertEqual(results[0]["credential"], "good")
        self.assertEqual(findings[0]["source"], "authenticated")
        db.close()


class HeaderInjectionTests(unittest.TestCase):
    def test_tools_get_session_headers_only_while_set(self):
        captured = []

        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                return "", ""

        def fake_popen(cmd, **kw):
            captured.append(cmd)
            return FakeProc()

        with mock.patch.object(wp.subprocess, "Popen", side_effect=fake_popen):
            wp.set_thread_auth(["Cookie: session=xyz"], [r"logout"])
            wp._run(["nuclei", "-u", "https://a"], timeout=5)
            wp._run(["testssl.sh", "https://a"], timeout=5)
            wp.set_thread_auth(None)
            wp._run(["nuclei", "-u", "https://a"], timeout=5)
        self.assertEqual(captured[0][-2:], ["-H", "Cookie: session=xyz"])
        self.assertNotIn("-H", captured[1])
        self.assertNotIn("-H", captured[2])
        self.assertTrue(wp._excluded("https://a/logout", [r"logout"]))


if __name__ == "__main__":
    unittest.main()
