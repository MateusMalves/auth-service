from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base, get_db, make_engine
from app.main import create_app


def _build_client(session_factory):
    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app = create_app()
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    client.session_factory = session_factory
    return client


@pytest.fixture()
def make_client():
    """Factory: a TestClient on its own in-memory SQLite database."""
    engines = []

    def _make():
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        engines.append(engine)
        Base.metadata.create_all(engine)
        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        return _build_client(factory)

    yield _make
    for engine in engines:
        Base.metadata.drop_all(engine)


@pytest.fixture()
def client(make_client):
    with make_client() as test_client:
        yield test_client


@pytest.fixture()
def file_db(tmp_path):
    """File-backed SQLite (WAL) + session factory for real races.

    In-memory StaticPool shares one connection, which would hide the
    concurrency these tests exist to exercise.
    """
    engine = make_engine(f"sqlite:///{tmp_path}/auth-test.db")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    yield factory
    engine.dispose()


def register(client, email="ana@example.com", password="StrongPass123", role=None):
    body = {"email": email, "password": password}
    if role is not None:
        body["role"] = role
    return client.post("/auth/register", json=body)


def login(client, email="ana@example.com", password="StrongPass123"):
    return client.post("/auth/login", json={"email": email, "password": password})


def login_pair(client, email="ana@example.com", password="StrongPass123"):
    resp = login(client, email, password)
    assert resp.status_code == 200, resp.text
    return resp.json()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def promote_to_admin(client, email: str) -> str:
    """Flip a registered user to admin directly in the DB.

    There is intentionally no API for self-promotion; tests use the DB
    because the seed script is the normal way an admin first appears.
    Returns the user id.
    """
    from sqlalchemy import select, update

    from app.models import User

    db = client.session_factory()
    try:
        db.execute(update(User).where(User.email == email).values(role="admin"))
        db.commit()
        return db.execute(
            select(User.id).where(User.email == email)
        ).scalar_one()
    finally:
        db.close()
