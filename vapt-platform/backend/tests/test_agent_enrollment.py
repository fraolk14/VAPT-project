import unittest

from app.models.agent import AgentDevice, AgentEnrollmentToken
from app.models.asset import Asset
from app.routers import agent as agent_router
from app.routers import auth as auth_router
from tests.auth_testkit import add_user, make_client

PW = "Correct-Horse-42!"


class EnrollmentTokenTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(
            auth_router.router, agent_router.router,
            extra_tables=["agent_devices", "agent_enrollment_tokens", "assets"],
        )
        add_user(self.Session, "root", role="admin")
        token = self.client.post("/auth/login", data={"username": "root", "password": PW}).json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}

    def test_tokens_are_stored_hashed_and_single_use(self):
        raw = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers).json()["token"]
        db = self.Session()
        stored = db.query(AgentEnrollmentToken).one().token
        db.close()
        self.assertNotIn(raw, stored)
        self.assertTrue(stored.startswith("sha256:"))
        first = self.client.post("/agent/enroll", json={"token": raw, "hostname": "pc-01"})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertTrue(first.json()["agent_key"])
        second = self.client.post("/agent/enroll", json={"token": raw, "hostname": "pc-02"})
        self.assertEqual(second.status_code, 400)

    def test_enrollment_records_the_address_the_agent_reports(self):
        raw = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers).json()["token"]
        # Through Docker the console sees the gateway (172.18.0.1); the agent reports its own addresses.
        r = self.client.post("/agent/enroll", headers={"X-Forwarded-For": "172.18.0.1"},
                             json={"token": raw, "hostname": "pc-03", "ip_addresses": ["172.31.16.1", "192.168.10.219"]})
        self.assertEqual(r.status_code, 200, r.text)
        db = self.Session()
        device_ip, asset_ip = db.query(AgentDevice).one().ip_address, db.query(Asset).one().ip_address
        db.close()
        self.assertEqual((device_ip, asset_ip), ("192.168.10.219", "192.168.10.219"))

    def test_older_agents_still_enroll(self):
        raw = self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers).json()["token"]
        r = self.client.post("/agent/enroll", json={"token": raw, "hostname": "pc-04", "ip_addresses": None})
        self.assertEqual(r.status_code, 200, r.text)

    def test_check_ins_with_empty_go_lists_are_accepted(self):
        """A Go agent sends an empty list as null; on Windows 11 without wmic, installed_patches always was."""
        payload = agent_router.CheckinRequest(
            agent_id="dev", collected_at="2026-12-09T10:54:00Z",
            asset={"hostname": "pc", "installed_patches": None, "ip_addresses": ["192.168.10.219"], "mac_addresses": None},
            software_inventory=None, misconfigurations=None, shadow_it_flags=None,
        )
        self.assertEqual((payload.asset.installed_patches, payload.asset.mac_addresses, payload.software_inventory), ([], [], []))
        self.assertEqual(agent_router.get_preferred_physical_ip(payload.asset.ip_addresses, "172.18.0.1"), "192.168.10.219")

    def test_stored_hash_cannot_be_used_as_token(self):
        self.client.post("/agent/tokens/generate", json={"ttl_hours": 2}, headers=self.headers)
        db = self.Session()
        stored = db.query(AgentEnrollmentToken).one().token
        db.close()
        self.assertEqual(self.client.post("/agent/enroll", json={"token": stored, "hostname": "pc"}).status_code, 400)



class InstallerScriptTests(unittest.TestCase):
    def setUp(self):
        self.client, _ = make_client(agent_router.router, extra_tables=["agent_devices", "agent_enrollment_tokens", "assets"])

    def test_script_verifies_binary_hash_and_pins_certificate(self):
        import os
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            binary = os.path.join(tmp, "vap-agent.exe")
            with open(binary, "wb") as handle:
                handle.write(b"MZ fake agent")
            with mock.patch.object(agent_router, "_agent_binary_path", return_value=binary),                     mock.patch.object(agent_router, "console_certificate_sha256", return_value="AB" * 32):
                agent_router._HASH_CACHE.clear()
                body = self.client.get("/agent/installer-script", params={
                    "token": "vap_tok_" + "a" * 32, "backend_url": "https://vap.example.test:18443"}).text
                plain = self.client.get("/agent/installer-script", params={
                    "backend_url": "http://vap.example.test:18080"}).text
                injected = self.client.get("/agent/installer-script", params={
                    "token": 'x"; Remove-Item C:\ -Recurse; "', "backend_url": 'https://a"; calc; "'}).text
        import hashlib
        self.assertIn(hashlib.sha256(b"MZ fake agent").hexdigest().upper(), body)
        self.assertIn("Get-FileHash", body)
        self.assertIn('$ServerCertSha256 = "' + "AB" * 32 + '"', body)
        self.assertIn("[VapCertPin]::Install", body)
        self.assertIn("icacls.exe", body)
        self.assertNotIn("[VapCertPin]::Install", plain)  # nothing to pin over HTTP
        self.assertIn("plain HTTP", plain)
        self.assertNotIn("Remove-Item C:", injected)
        self.assertNotIn("calc", injected)


CURRENT_AGENT = (b"MZ...VAP_AGENT_FEATURES=tls-pin;...build\tvcs.revision=2483e4e5351582152ef27b8f2aa435ee1c398920\n"
                 b"build\tvcs.time=2026-12-09T08:30:56Z\nbuild\tvcs.modified=false\n")
OUTDATED_AGENT = b"MZ...an agent built before certificate pinning..."


class ServedAgentTests(unittest.TestCase):
    """The console tells admins (and the install script) when the agent it hands out cannot enroll."""

    def setUp(self):
        import tempfile

        self.client, self.Session = make_client(
            auth_router.router, agent_router.router,
            extra_tables=["agent_devices", "agent_enrollment_tokens", "assets"],
        )
        add_user(self.Session, "root", role="admin")
        token = self.client.post("/auth/login", data={"username": "root", "password": PW}).json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def serve(self, content):
        import os
        from unittest import mock

        binary = None
        if content is not None:
            binary = os.path.join(self.tmp.name, f"agent-{len(content)}.exe")
            with open(binary, "wb") as handle:
                handle.write(content)
        agent_router._HASH_CACHE.clear()
        agent_router._INFO_CACHE.clear()
        patches = [mock.patch.object(agent_router, "_agent_binary_path", return_value=binary),
                   mock.patch.object(agent_router, "console_certificate_sha256", return_value="C4" * 32)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_enrollment_info_for_a_current_agent(self):
        self.serve(CURRENT_AGENT)
        info = self.client.get("/agent/enrollment-info", headers=self.headers).json()
        self.assertEqual(info["console_cert_sha256"], "C4" * 32)
        self.assertTrue(info["agent"]["supports_tls_pin"])
        self.assertEqual(info["agent"]["features"], ["tls-pin"])
        self.assertEqual(info["agent"]["commit"], "2483e4e5351582152ef27b8f2aa435ee1c398920")
        self.assertEqual(info["agent"]["commit_time"], "2026-12-09T08:30:56Z")
        self.assertIs(info["agent"]["uncommitted_changes"], False)
        self.assertEqual(info["warnings"], [])
        self.assertEqual(self.client.get("/agent/enrollment-info").status_code, 401)  # admins only

    def test_enrollment_info_warns_about_an_outdated_or_missing_agent(self):
        self.serve(OUTDATED_AGENT)
        info = self.client.get("/agent/enrollment-info", headers=self.headers).json()
        self.assertFalse(info["agent"]["supports_tls_pin"])
        self.assertEqual(info["agent"]["features"], [])
        self.assertIn("out of date", info["warnings"][0])
        self.serve(None)
        info = self.client.get("/agent/enrollment-info", headers=self.headers).json()
        self.assertIsNone(info["agent"])
        self.assertIn("no agent to hand out", info["warnings"][0])

    def test_install_script_refuses_an_outdated_agent_and_cleans_up_old_installs(self):
        params = {"token": "vap_tok_" + "a" * 32, "backend_url": "https://vap.example.test:18443"}
        self.serve(OUTDATED_AGENT)
        outdated = self.client.get("/agent/installer-script", params=params).text
        self.assertIn('throw "The agent this console serves is out of date', outdated)
        self.serve(CURRENT_AGENT)
        current = self.client.get("/agent/installer-script", params=params).text
        self.assertNotIn("out of date", current)
        self.assertTrue(current.startswith("#Requires -RunAsAdministrator"))
        self.assertIn("& sc.exe delete VAPAgent", current)  # an earlier service, wherever its .exe was
        self.assertIn('Remove-Item -Path "HKLM:\\SOFTWARE\\VAP\\Agent"', current)
        self.assertLess(current.index("sc.exe delete"), current.index('Set-ItemProperty -Path $RegPath -Name "TLSPinSHA256"'))
        self.assertIn("SkipCertificateCheck", current)  # PowerShell 7 download, still SHA-256 checked
        self.assertIn('--url "$BackendUrl" --token "$EnrollmentToken"', current)
        # An elevated prompt starts in System32, so the script says to run it by its full path.
        self.assertIn('-File "$env:USERPROFILE\\Downloads\\install-agent.ps1"', current)
        self.assertNotIn("-File .\\install-agent.ps1", current)

    def test_install_script_without_a_token_stops_before_changing_anything(self):
        self.serve(CURRENT_AGENT)
        script = self.client.get("/agent/installer-script", params={"backend_url": "https://vap.example.test:18443"}).text
        self.assertIn('$EnrollmentToken = "PASTE_ENROLLMENT_TOKEN_HERE"', script)
        guard = script.index("if ($EnrollmentToken -notmatch '^vap_tok_[0-9a-f]{32}$')")
        self.assertIn("has no enrollment token", script[guard:guard + 300])
        self.assertLess(guard, script.index("sc.exe delete"))  # the old agent is kept until there is a token
        self.assertLess(guard, script.index("New-Item"))

    def test_the_shipped_agent_can_pin_a_self_signed_console(self):
        """backend/bin/vap-agent.exe is what every console hands out: rebuild it (agent/build_agent.cmd)
        whenever the agent changes. An agent without tls-pin cannot enroll with a self-signed console."""
        import os

        shipped = os.path.join(os.path.dirname(__file__), "..", "bin", "vap-agent.exe")
        if not os.path.exists(shipped):
            self.skipTest("no agent binary in this checkout")
        with open(shipped, "rb") as handle:
            self.assertIn(b"VAP_AGENT_FEATURES=tls-pin", handle.read())


if __name__ == "__main__":
    unittest.main()
