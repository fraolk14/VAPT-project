import unittest

from app.models.agent import AgentEnrollmentToken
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


if __name__ == "__main__":
    unittest.main()
