"""Real-PostgreSQL integration tests.

Gated on TEST_DATABASE_URL, or DATABASE_URL when it points at
PostgreSQL (which is how CI runs: alembic upgrade head against
Postgres 16, then pytest). Locally without either, these skip.
They exercise what SQLite cannot prove: the refresh-rotation claim
against the real unique/FK constraints and concurrent rotation on
PostgreSQL row locking.
"""

import os
import threading
import uuid

import pytest
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

import app.services
from app.db import Base, make_engine
from tests.conftest import _build_client, login, login_pair, register


def _postgres_url() -> str | None:
    for var in ("TEST_DATABASE_URL", "DATABASE_URL"):
        url = os.getenv(var, "")
        if url.startswith(("postgresql://", "postgresql+")):
            return url
    return None


pytestmark = pytest.mark.postgres


@pytest.fixture()
def pg_client():
    url = _postgres_url()
    if url is None:
        pytest.skip("no PostgreSQL URL (TEST_DATABASE_URL/DATABASE_URL)")
    engine = make_engine(url)
    # CI already ran `alembic upgrade head`; create_all is a no-op there
    # and makes a local run against a fresh database work too.
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with _build_client(factory) as client:
        yield client
    engine.dispose()


def _unique_email(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}@example.com"


def test_postgres_full_auth_flow(pg_client):
    email = _unique_email("pg")
    assert register(pg_client, email=email).status_code == 201
    pair = login_pair(pg_client, email=email)
    refreshed = pg_client.post(
        "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
    )
    assert refreshed.status_code == 200, refreshed.text
    replay = pg_client.post(
        "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
    )
    assert replay.status_code == 401
    assert replay.json()["code"] == "refresh_token_reused"


def test_postgres_concurrent_refresh_single_winner(pg_client):
    email = _unique_email("race")
    assert register(pg_client, email=email).status_code == 201
    pair = login_pair(pg_client, email=email)
    factory = pg_client.session_factory
    results = []
    # Same claim-point barrier as the SQLite concurrency test: both
    # refreshes must reach the flush + conditional claim before either
    # can proceed (see REFRESH_CLAIM_BARRIER in app/services.py).
    app.services.REFRESH_CLAIM_BARRIER = threading.Barrier(2, timeout=10)

    def attempt():
        with _build_client(factory) as c:
            resp = c.post(
                "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
            )
            results.append(resp.status_code)

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        app.services.REFRESH_CLAIM_BARRIER = None
    assert sorted(results) == [200, 401], results


def test_postgres_audit_events_update_and_delete_rejected(pg_client):
    from sqlalchemy import delete, text, update

    from app.models import AuditEvent

    email = _unique_email("audit")
    assert register(pg_client, email=email).status_code == 201
    login_pair(pg_client, email=email)
    db = pg_client.session_factory()
    try:
        event_id = db.query(AuditEvent).first().id
        with pytest.raises(SQLAlchemyError):
            db.execute(
                update(AuditEvent)
                .where(AuditEvent.id == event_id)
                .values(detail="tampered")
            )
            db.commit()
        db.rollback()
        with pytest.raises(SQLAlchemyError):
            db.execute(delete(AuditEvent).where(AuditEvent.id == event_id))
            db.commit()
        db.rollback()
        assert db.get(AuditEvent, event_id) is not None
        triggers = {
            row[0]
            for row in db.execute(
                text(
                    "SELECT trigger_name FROM information_schema.triggers "
                    "WHERE event_object_table = 'audit_events'"
                )
            )
        }
        assert {"audit_events_no_update", "audit_events_no_delete"} <= triggers
    finally:
        db.close()


def test_postgres_duplicate_email_rejected_by_constraint(pg_client):
    email = _unique_email("dup")
    assert register(pg_client, email=email).status_code == 201
    assert register(pg_client, email=email).status_code == 409
    assert login(pg_client, email=email).status_code == 200
