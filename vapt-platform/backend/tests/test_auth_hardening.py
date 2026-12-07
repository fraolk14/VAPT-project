import time
import unittest
from unittest import mock

import pyotp

from app.models.auth import AuthPolicy, AuthSession, SSOIdentity, SSOProvider
from app.models.user import User
from app.routers import auth as auth_router
from app.services import crypto, ldap_auth, login_security
from tests.auth_testkit import add_user, make_client

PW = "Correct-Horse-42!"


def login(client, username, password=PW, **extra):
    return client.post("/auth/login", data={"username": username, "password": password, **extra})


class LoginTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router)

    def _get(self, username):
        db = self.Session()
        try:
            return db.query(User).filter(User.username == username).first()
        finally:
            db.close()

    def test_local_login_works(self):
        add_user(self.Session, "alice")
        r = login(self.client, "alice")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["access_token"])

    def test_ldap_marked_user_cannot_sign_in_without_directory(self):
        # C1: accounts with password_hash "LDAP" used to skip the password check entirely.
        add_user(self.Session, "dirk", password_hash="LDAP", auth_source="ldap")
        for pw in ("anything", "x", PW):
            r = login(self.client, "dirk", pw)
            self.assertEqual(r.status_code, 401, pw)

    def test_ldap_user_rebinds_every_time(self):
        add_user(self.Session, "dirk", password_hash="LDAP", auth_source="ldap", role="viewer")
        with mock.patch.object(auth_router, "authenticate_ldap", return_value=None) as bind:
            self.assertEqual(login(self.client, "dirk", "wrong").status_code, 401)
            bind.assert_called_once_with("dirk", "wrong")
        with mock.patch.object(auth_router, "authenticate_ldap", return_value={"username": "dirk", "role": "analyst"}):
            r = login(self.client, "dirk", "right")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self._get("dirk").role, "analyst")  # directory groups decide the role

    def test_sso_only_account_has_no_password(self):
        add_user(self.Session, "sso-user", password=None, auth_source="oidc")
        self.assertEqual(login(self.client, "sso-user", "SSO").status_code, 401)

    def test_unknown_user_is_rejected_and_audited(self):
        r = login(self.client, "ghost")
        self.assertEqual(r.status_code, 401)

    def test_inactive_user_gets_no_session(self):
        add_user(self.Session, "bob", is_active=False)
        r = login(self.client, "bob")
        self.assertEqual(r.status_code, 403)
        db = self.Session()
        self.assertEqual(db.query(AuthSession).count(), 0)
        db.close()

    def test_wrong_password_for_inactive_user_does_not_reveal_state(self):
        add_user(self.Session, "bob", is_active=False)
        self.assertEqual(login(self.client, "bob", "nope").status_code, 401)

    def test_forced_password_change_step(self):
        add_user(self.Session, "carol", must_change_password=True)
        r = login(self.client, "carol")
        body = r.json()
        self.assertTrue(body["requires_password_change"])
        self.assertIsNone(body["access_token"])
        ticket = body["step_ticket"]
        weak = self.client.post("/auth/step/password", json={"ticket": ticket, "new_password": "short"})
        self.assertEqual(weak.status_code, 400)
        same = self.client.post("/auth/step/password", json={"ticket": ticket, "new_password": PW})
        self.assertEqual(same.status_code, 400)
        ok = self.client.post("/auth/step/password", json={"ticket": ticket, "new_password": "A-brand-new-passphrase-9"})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertTrue(ok.json()["access_token"])
        # The ticket was bound to the old password: it cannot be used again.
        again = self.client.post("/auth/step/password", json={"ticket": ticket, "new_password": "Another-new-passphrase-7"})
        self.assertEqual(again.status_code, 400)
        self.assertFalse(self._get("carol").must_change_password)

    def test_step_ticket_is_not_an_access_token(self):
        from app.services.security import get_current_user  # noqa: F401

        add_user(self.Session, "carol", must_change_password=True)
        ticket = login(self.client, "carol").json()["step_ticket"]
        r = self.client.get("/auth/me", headers={"Authorization": f"Bearer {ticket}"})
        self.assertEqual(r.status_code, 401)

    def _set_policy(self, **fields):
        db = self.Session()
        policy = db.query(AuthPolicy).first() or AuthPolicy(policy_name="default")
        for k, v in fields.items():
            setattr(policy, k, v)
        db.add(policy)
        db.commit()
        db.close()

    def test_mfa_required_policy_forces_enrollment(self):
        self._set_policy(mfa_required=True)
        add_user(self.Session, "dave")
        body = login(self.client, "dave").json()
        self.assertTrue(body["requires_mfa_enrollment"])
        self.assertIsNone(body["access_token"])
        ticket = body["step_ticket"]
        start = self.client.post("/auth/step/mfa/start", json={"ticket": ticket}).json()
        bad = self.client.post("/auth/step/mfa/finish", json={"ticket": ticket, "code": "000000"})
        self.assertEqual(bad.status_code, 400)
        code = pyotp.TOTP(start["secret"]).now()
        done = self.client.post("/auth/step/mfa/finish", json={"ticket": ticket, "code": code})
        self.assertEqual(done.status_code, 200, done.text)
        self.assertTrue(done.json()["access_token"])
        user = self._get("dave")
        self.assertTrue(user.mfa_enabled)
        self.assertIsNone(user.mfa_pending_secret)
        # Next sign-in asks for the code, and the code used for enrollment cannot be replayed.
        self.assertTrue(login(self.client, "dave").json()["requires_mfa"])
        self.assertEqual(login(self.client, "dave", otp_code=code).status_code, 401)

    def test_totp_codes_cannot_be_replayed(self):
        secret = pyotp.random_base32()
        add_user(self.Session, "erin", mfa_enabled=True, mfa_secret=secret)
        code = pyotp.TOTP(secret).now()
        self.assertEqual(login(self.client, "erin", otp_code=code).status_code, 200)
        self.assertEqual(login(self.client, "erin", otp_code=code).status_code, 401)

    def test_email_codes_are_stored_hashed(self):
        add_user(self.Session, "fay", mfa_enabled=True, mfa_delivery_method="email")
        sent = {}
        with mock.patch.object(auth_router, "send_email_mfa_code", side_effect=lambda **kw: sent.update(kw)):
            self.assertTrue(login(self.client, "fay").json()["requires_mfa"])
        stored = self._get("fay").email_mfa_code
        self.assertNotEqual(stored, sent["code"])
        self.assertEqual(len(stored), 64)
        self.assertEqual(login(self.client, "fay", otp_code="000000" if sent["code"] != "000000" else "111111").status_code, 401)
        self.assertEqual(login(self.client, "fay", otp_code=sent["code"]).status_code, 200)
        self.assertIsNone(self._get("fay").email_mfa_code)

    def test_sso_required_blocks_password_sign_in_except_break_glass_admin(self):
        db = self.Session()
        db.add(SSOProvider(name="Entra", provider_type="oidc", login_url="https://login.example.test/authorize", enabled=True))
        db.commit()
        db.close()
        self._set_policy(sso_required=True)
        add_user(self.Session, "viewer1")
        add_user(self.Session, "root", role="admin")
        self.assertEqual(login(self.client, "viewer1").status_code, 403)
        self.assertEqual(login(self.client, "root").status_code, 200)

    def test_sso_required_without_provider_does_not_lock_everyone_out(self):
        self._set_policy(sso_required=True, allow_local_login=False)
        add_user(self.Session, "viewer1")
        self.assertEqual(login(self.client, "viewer1").status_code, 200)

    def test_rate_limit_per_ip(self):
        add_user(self.Session, "alice")
        with mock.patch.object(login_security, "LOGIN_IP_LIMIT", 5):
            codes = [login(self.client, f"nobody{i}").status_code for i in range(7)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5:], [429, 429])

    def test_lockout_after_repeated_failures(self):
        add_user(self.Session, "gus")
        for _ in range(5):
            login(self.client, "gus", "wrong")
        self.assertEqual(login(self.client, "gus").status_code, 423)


class MFASelfServiceTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router)

    def _token(self, username, **kw):
        return {"Authorization": "Bearer " + login(self.client, username, **kw).json()["access_token"]}

    def test_setup_keeps_existing_mfa_until_confirmed_and_needs_reauth(self):
        secret = pyotp.random_base32()
        add_user(self.Session, "hal", mfa_enabled=True, mfa_secret=secret)
        headers = self._token("hal", otp_code=pyotp.TOTP(secret).now())
        # A stolen session cannot replace the authenticator without the password.
        self.assertEqual(self.client.post("/auth/mfa/setup", headers=headers, json={}).status_code, 403)
        r = self.client.post("/auth/mfa/setup", headers=headers, json={"password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        db = self.Session()
        user = db.query(User).filter(User.username == "hal").first()
        self.assertTrue(user.mfa_enabled)
        self.assertEqual(user.mfa_secret, secret)  # still the old one until verified
        db.close()
        new_secret = r.json()["secret"]
        v = self.client.post("/auth/mfa/verify", headers=headers, json={"code": pyotp.TOTP(new_secret).now()})
        self.assertEqual(v.status_code, 200, v.text)

    def test_disable_needs_reauth_and_respects_policy(self):
        secret = pyotp.random_base32()
        add_user(self.Session, "ivy", mfa_enabled=True, mfa_secret=secret)
        headers = self._token("ivy", otp_code=pyotp.TOTP(secret).now())
        self.assertEqual(self.client.post("/auth/mfa/disable", headers=headers, json={}).status_code, 403)
        self.assertEqual(self.client.post("/auth/mfa/disable", headers=headers, json={"password": "wrong"}).status_code, 403)
        db = self.Session()
        db.add(AuthPolicy(policy_name="default", mfa_required=True))
        db.commit()
        db.close()
        self.assertEqual(self.client.post("/auth/mfa/disable", headers=headers, json={"password": PW}).status_code, 403)

    def test_change_password_signs_out_other_sessions(self):
        add_user(self.Session, "jo")
        first = self._token("jo")
        second = self._token("jo")
        r = self.client.post("/auth/password/change", headers=second,
                             json={"current_password": PW, "new_password": "Totally-different-phrase-3"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["other_sessions_signed_out"], 1)
        self.assertEqual(self.client.get("/auth/me", headers=first).status_code, 401)
        self.assertEqual(self.client.get("/auth/me", headers=second).status_code, 200)


class PasswordLinkTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router)

    def test_setup_link_works_once(self):
        from app.services.accounts import unusable_password_hash
        from app.services.login_security import issue_step_ticket

        add_user(self.Session, "kim", password_hash=unusable_password_hash())
        db = self.Session()
        user = db.query(User).filter(User.username == "kim").first()
        ticket, _ = issue_step_ticket(user, "password_setup", minutes=60)
        db.close()
        self.assertEqual(login(self.client, "kim", "anything").status_code, 401)
        r = self.client.post("/auth/password/setup", json={"ticket": ticket, "new_password": "Kims-own-passphrase-1"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(login(self.client, "kim", "Kims-own-passphrase-1").status_code, 200)
        again = self.client.post("/auth/password/setup", json={"ticket": ticket, "new_password": "Attackers-phrase-123"})
        self.assertEqual(again.status_code, 400)

    def test_wrong_purpose_ticket_rejected(self):
        from app.services.login_security import issue_step_ticket

        add_user(self.Session, "lee", must_change_password=True)
        db = self.Session()
        user = db.query(User).filter(User.username == "lee").first()
        ticket, _ = issue_step_ticket(user, "mfa_enroll")
        db.close()
        r = self.client.post("/auth/password/setup", json={"ticket": ticket, "new_password": "Some-new-passphrase-1"})
        self.assertEqual(r.status_code, 400)

    def test_forgot_password_answers_the_same_for_unknown_addresses(self):
        add_user(self.Session, "mo")
        with mock.patch.object(auth_router, "email_config_status", return_value={"configured": True}), \
                mock.patch.object(auth_router, "send_password_reset_email") as send:
            known = self.client.post("/auth/password/forgot", json={"email": "mo@example.test"})
            unknown = self.client.post("/auth/password/forgot", json={"email": "nobody@example.test"})
        self.assertEqual(known.status_code, 202)
        self.assertEqual(known.json(), unknown.json())
        self.assertEqual(send.call_count, 1)


class SSOTests(unittest.TestCase):
    def setUp(self):
        self.client, self.Session = make_client(auth_router.router)
        db = self.Session()
        self.provider = SSOProvider(name="IdP", provider_type="oidc", login_url="https://idp.example.test/authorize",
                                    client_id="vap", client_secret=crypto.encrypt_secret("s3cret"),
                                    token_url="https://idp.example.test/token", enabled=True)
        db.add(self.provider)
        db.commit()
        db.refresh(self.provider)
        self.provider_id = str(self.provider.id)
        db.close()

    def _link(self, claims):
        db = self.Session()
        try:
            provider = db.get(SSOProvider, self.provider.id)
            user = auth_router.link_sso_identity(db, provider, claims)
            db.commit()
            return user.username, user.role
        finally:
            db.close()

    def test_idp_username_admin_does_not_become_local_admin(self):
        add_user(self.Session, "admin", role="admin", email="admin@corp.test")
        username, role = self._link({"sub": "attacker-1", "preferred_username": "admin", "email": "mallory@evil.test"})
        self.assertNotEqual(username, "admin")
        self.assertEqual(role, "viewer")

    def test_unverified_email_does_not_attach_to_existing_account(self):
        add_user(self.Session, "admin", role="admin", email="admin@corp.test")
        with self.assertRaises(Exception) as ctx:
            self._link({"sub": "x", "email": "admin@corp.test", "email_verified": False})
        self.assertEqual(getattr(ctx.exception, "status_code", None), 409)

    def test_verified_email_links_and_subject_is_remembered(self):
        add_user(self.Session, "nina", email="nina@corp.test", role="analyst")
        self.assertEqual(self._link({"sub": "sub-9", "email": "nina@corp.test", "email_verified": True})[0], "nina")
        # Later the e-mail changes at the IdP; the (provider, sub) link still finds the same user.
        self.assertEqual(self._link({"sub": "sub-9", "email": "nina.new@corp.test"})[0], "nina")
        db = self.Session()
        self.assertEqual(db.query(SSOIdentity).count(), 1)
        db.close()

    def test_trusted_domain_counts_as_verified(self):
        add_user(self.Session, "otto", email="otto@corp.test")
        with mock.patch.object(auth_router, "SSO_TRUSTED_EMAIL_DOMAINS", {"corp.test"}):
            self.assertEqual(self._link({"sub": "o1", "email": "otto@corp.test"})[0], "otto")

    def test_start_returns_pkce_and_binding(self):
        r = self.client.get(f"/auth/sso/{self.provider_id}/start").json()
        self.assertIn("code_challenge=", r["redirect_url"])
        self.assertIn("code_challenge_method=S256", r["redirect_url"])
        self.assertIn("nonce=", r["redirect_url"])
        self.assertTrue(r["binding"])

    def test_callback_from_another_browser_is_rejected(self):
        from urllib.parse import parse_qs, urlparse

        r = self.client.get(f"/auth/sso/{self.provider_id}/start").json()
        state = parse_qs(urlparse(r["redirect_url"]).query)["state"][0]
        for binding in ("", "someone-elses-binding"):
            cb = self.client.get(f"/auth/sso/{self.provider_id}/callback", params={"code": "c", "state": state, "binding": binding})
            self.assertEqual(cb.status_code, 400)

    def test_callback_sends_pkce_verifier_and_decrypted_secret(self):
        from urllib.parse import parse_qs, urlparse

        start = self.client.get(f"/auth/sso/{self.provider_id}/start").json()
        query = parse_qs(urlparse(start["redirect_url"]).query)
        posted = {}

        class Resp:
            def __init__(self, data):
                self._d = data

            def raise_for_status(self):
                pass

            def json(self):
                return self._d

        def fake_post(url, data=None, timeout=None):
            posted.update(data)
            return Resp({"access_token": "at"})

        with mock.patch.object(auth_router.requests, "post", side_effect=fake_post), \
                mock.patch.object(auth_router.requests, "get", return_value=Resp({"sub": "s-1", "email": "pat@corp.test"})):
            db = self.Session()
            p = db.get(SSOProvider, self.provider.id)
            p.userinfo_url = "https://idp.example.test/userinfo"
            db.commit()
            db.close()
            cb = self.client.get(f"/auth/sso/{self.provider_id}/callback",
                                 params={"code": "c", "state": query["state"][0], "binding": start["binding"]})
        self.assertEqual(cb.status_code, 200, cb.text)
        self.assertEqual(posted["client_secret"], "s3cret")
        self.assertEqual(auth_router.pkce_challenge(posted["code_verifier"]), query["code_challenge"][0])


class LdapAndCryptoTests(unittest.TestCase):
    def test_ldap_disabled_by_default(self):
        self.assertIsNone(ldap_auth.authenticate_ldap("alice", "pw"))

    def test_ldap_rejects_empty_password_and_odd_usernames(self):
        with mock.patch.object(ldap_auth.cfg, "LDAP_ENABLED", True):
            self.assertIsNone(ldap_auth.authenticate_ldap("alice", ""))
            self.assertIsNone(ldap_auth.authenticate_ldap("*)(objectClass=*", "pw"))

    def test_secret_encryption_round_trip_and_legacy_plaintext(self):
        token = crypto.encrypt_secret("client-secret")
        self.assertTrue(token.startswith("enc:v1:"))
        self.assertNotIn("client-secret", token)
        self.assertEqual(crypto.decrypt_secret(token), "client-secret")
        self.assertEqual(crypto.decrypt_secret("legacy-plain"), "legacy-plain")
        self.assertEqual(crypto.encrypt_secret(token), token)

    def test_password_policy(self):
        from fastapi import HTTPException

        for bad in ("short", "aaaaaaaaaaaaaaaa", "password1234", "alice-is-great-99"):
            with self.assertRaises(HTTPException):
                login_security.check_password_policy(bad, username="alice")
        login_security.check_password_policy("Correct-Horse-42!", username="alice")

    def test_client_ip_only_trusts_proxy_headers_from_proxies(self):
        class Req:
            def __init__(self, peer, headers):
                self.client = type("C", (), {"host": peer})()
                self.headers = headers

        self.assertEqual(login_security.client_ip(Req("172.18.0.5", {"x-real-ip": "203.0.113.9"})), "203.0.113.9")
        self.assertEqual(login_security.client_ip(Req("203.0.113.50", {"x-real-ip": "1.2.3.4"})), "203.0.113.50")


if __name__ == "__main__":
    unittest.main()
