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


if __name__ == "__main__":
    unittest.main()
