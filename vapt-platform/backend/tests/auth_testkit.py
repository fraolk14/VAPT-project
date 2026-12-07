"""Shared test fixture: the real routers on an in-memory SQLite database."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models.asset  # noqa: F401  (register tables)
import app.models.auth  # noqa: F401
import app.models.finding  # noqa: F401
import app.models.iam  # noqa: F401
import app.models.user  # noqa: F401
from app.database import Base, get_db
from app.services.login_security import reset_throttle
from app.services.security import hash_password

AUTH_TABLES = [
    "roles", "groups", "user_group_association", "users", "policies", "auth_sessions",
    "auth_policies", "sso_providers", "sso_identities", "audit_logs",
]


def make_db(extra_tables: list[str] | None = None):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    names = AUTH_TABLES + list(extra_tables or [])
    Base.metadata.create_all(engine, tables=[Base.metadata.tables[n] for n in names])
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def make_client(*routers, extra_tables: list[str] | None = None, prefix: str = ""):
    Session = make_db(extra_tables)
    app = FastAPI()
    for router in routers:
        app.include_router(router, prefix=prefix)

    def _db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _db
    reset_throttle()
    return TestClient(app), Session


_HASHES: dict[str, str] = {}


def pw_hash(password: str) -> str:
    if password not in _HASHES:
        _HASHES[password] = hash_password(password)
    return _HASHES[password]


def add_user(Session, username: str, *, password: str | None = "Correct-Horse-42!", role: str = "viewer", **fields):
    from app.models.user import User

    db = Session()
    user = User(username=username, email=fields.pop("email", f"{username}@example.test"), role=role,
                password_hash=fields.pop("password_hash", pw_hash(password) if password else "SSO"),
                auth_source=fields.pop("auth_source", "local"), **fields)
    db.add(user)
    db.commit()
    db.refresh(user)
    db.close()
    return user
