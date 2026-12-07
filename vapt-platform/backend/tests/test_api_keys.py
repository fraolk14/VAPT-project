import unittest
from types import SimpleNamespace
from unittest import mock

from fastapi import HTTPException

from app.models.finding import AuditLog
from app.models.platform import PublicApiKey
from app.models.user import User
from app.services import security
from app.services.security import (
    api_key_path_blocked,
    authenticate_api_key,
    cap_role,
    enforce_roles,
    get_current_user,
    hash_api_key_secret,
)

SECRET = "vapt_abcdefghijklmnopqrstuvwxyz012345"


class _Query:
    def __init__(self, rows):
        self.rows = rows

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return self.rows[0] if self.rows else None


class FakeDB:
    """Just enough of a Session for authenticate_api_key: one key and one user."""

    def __init__(self, key=None, owner=None):
        self.key = key
        self.owner = owner
        self.added = []
        self.commits = 0
        self.info = {}  # Session.info: get_current_user scopes the session to the caller's tenant

    def query(self, model):
        if model is PublicApiKey:
            return _Query([self.key] if self.key else [])
        if model is User:
            return _Query([self.owner] if self.owner else [])
        raise AssertionError(f"unexpected query for {model}")

    def add(self, obj):
        self.added.append(obj)

    def commit(self):
        self.commits += 1


def _request(method="GET", path="/findings/"):
    return SimpleNamespace(method=method, url=SimpleNamespace(path=path), client=SimpleNamespace(host="127.0.0.1"),
                           headers={})


def _make(scope="viewer", owner_role="admin", enabled=True, owner_active=True, secret=SECRET):
    owner = User(id="owner-1", username="keyowner", email="o@example.test", password_hash="x", role=owner_role, is_active=owner_active)
    key = PublicApiKey(
        id="11111111-1111-1111-1111-111111111111",
        name="ci-bot",
        key_prefix=secret[:12],
        key_hash=hash_api_key_secret(secret),
        role_scope=scope,
        enabled=enabled,
        owner_user_id=owner.id,
    )
    return FakeDB(key=key, owner=owner)


class ApiKeyAuthTests(unittest.TestCase):
    def setUp(self):
        security._rate_windows.clear()
        security._last_touch.clear()

    def test_valid_key_authenticates_as_owner_and_audits(self):
        db = _make(scope="analyst", owner_role="admin")
        user = authenticate_api_key(db, SECRET, _request())
        self.assertEqual(user.username, "keyowner")
        self.assertEqual(user.api_key_role, "analyst")
        self.assertIsNotNone(db.key.last_used_at)
        audits = [row for row in db.added if isinstance(row, AuditLog)]
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].actor, "apikey:ci-bot")
        # The owner's stored role is untouched.
        self.assertEqual(user.role, "admin")

    def test_bearer_and_x_api_key_headers_route_to_key_auth(self):
        db = _make()
        self.assertEqual(get_current_user(_request(), token=SECRET, x_api_key=None, db=db).username, "keyowner")
        db = _make()
        self.assertEqual(get_current_user(_request(), token=None, x_api_key=SECRET, db=db).username, "keyowner")

    def test_missing_credentials_is_401(self):
        with self.assertRaises(HTTPException) as ctx:
            get_current_user(_request(), token=None, x_api_key=None, db=FakeDB())
        self.assertEqual(ctx.exception.status_code, 401)

    def test_wrong_secret_is_401(self):
        db = _make()
        wrong = SECRET[:12] + "x" * (len(SECRET) - 12)
        with self.assertRaises(HTTPException) as ctx:
            authenticate_api_key(db, wrong, _request())
        self.assertEqual(ctx.exception.status_code, 401)

    def test_unknown_prefix_is_401(self):
        with self.assertRaises(HTTPException) as ctx:
            authenticate_api_key(FakeDB(), SECRET, _request())
        self.assertEqual(ctx.exception.status_code, 401)

    def test_disabled_key_is_401(self):
        with self.assertRaises(HTTPException) as ctx:
            authenticate_api_key(_make(enabled=False), SECRET, _request())
        self.assertEqual(ctx.exception.status_code, 401)

    def test_inactive_owner_is_401(self):
        with self.assertRaises(HTTPException) as ctx:
            authenticate_api_key(_make(owner_active=False), SECRET, _request())
        self.assertEqual(ctx.exception.status_code, 401)

    def test_key_without_owner_is_401(self):
        db = _make()
        db.key.owner_user_id = None
        with self.assertRaises(HTTPException) as ctx:
            authenticate_api_key(db, SECRET, _request())
        self.assertEqual(ctx.exception.status_code, 401)

    def test_viewer_key_cannot_hit_analyst_or_admin_endpoints(self):
        user = authenticate_api_key(_make(scope="viewer", owner_role="admin"), SECRET, _request())
        enforce_roles(user, "admin", "analyst", "viewer")  # e.g. GET /findings/
        for roles in (("admin", "analyst"), ("admin",)):
            with self.assertRaises(HTTPException) as ctx:
                enforce_roles(user, *roles)
            self.assertEqual(ctx.exception.status_code, 403)

    def test_require_admin_dependency_rejects_capped_key(self):
        user = authenticate_api_key(_make(scope="analyst", owner_role="admin"), SECRET, _request())
        checker = security.require_admin
        # require_roles() returns a closure whose only dependency is the resolved user.
        with self.assertRaises(HTTPException) as ctx:
            checker(current_user=user)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_analyst_key_can_hit_analyst_endpoints_but_not_admin(self):
        user = authenticate_api_key(_make(scope="analyst", owner_role="admin"), SECRET, _request("POST", "/operations/monitoring/events"))
        enforce_roles(user, "admin", "analyst")
        with self.assertRaises(HTTPException):
            enforce_roles(user, "admin")

    def test_scope_never_exceeds_owner_role(self):
        user = authenticate_api_key(_make(scope="admin", owner_role="analyst"), SECRET, _request())
        self.assertEqual(user.api_key_role, "analyst")
        with self.assertRaises(HTTPException):
            enforce_roles(user, "admin")
        self.assertEqual(cap_role("auditor", "analyst"), "auditor")
        self.assertEqual(cap_role("admin", "viewer"), "viewer")
        self.assertEqual(cap_role("admin", "admin"), "admin")

    def test_keys_blocked_from_account_and_key_management(self):
        self.assertTrue(api_key_path_blocked("/auth/me/password"))
        self.assertTrue(api_key_path_blocked("/api/v1/auth/sessions"))
        self.assertTrue(api_key_path_blocked("/platform/api-keys"))
        self.assertFalse(api_key_path_blocked("/auth/me"))
        self.assertFalse(api_key_path_blocked("/findings/"))
        with self.assertRaises(HTTPException) as ctx:
            authenticate_api_key(_make(scope="admin"), SECRET, _request("POST", "/platform/api-keys"))
        self.assertEqual(ctx.exception.status_code, 403)

    def test_rate_limit_returns_429(self):
        with mock.patch.object(security, "API_KEY_RATE_LIMIT_PER_MINUTE", 2):
            security.check_api_key_rate_limit("k", now=100.0)
            security.check_api_key_rate_limit("k", now=101.0)
            with self.assertRaises(HTTPException) as ctx:
                security.check_api_key_rate_limit("k", now=102.0)
            self.assertEqual(ctx.exception.status_code, 429)
            security.check_api_key_rate_limit("k", now=161.0)  # window slid

    def test_read_usage_audit_is_throttled_but_writes_always_audited(self):
        db = _make()
        authenticate_api_key(db, SECRET, _request())
        authenticate_api_key(db, SECRET, _request())
        self.assertEqual(len(db.added), 1)
        authenticate_api_key(db, SECRET, _request("POST", "/scans/network"))
        self.assertEqual(len(db.added), 2)


if __name__ == "__main__":
    unittest.main()
