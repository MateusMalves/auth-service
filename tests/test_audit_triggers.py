"""Audit-log triggers: UPDATE and DELETE on audit_events must be
rejected by the database (PostgreSQL and SQLite), not just avoided by
the application code."""

from __future__ import annotations

import pytest
from sqlalchemy import delete, text, update
from sqlalchemy.exc import SQLAlchemyError

from app.models import AuditEvent
from tests.conftest import login_pair, register


def _seed_event(client):
    assert register(client).status_code == 201
    login_pair(client)
    db = client.session_factory()
    try:
        event = db.query(AuditEvent).first()
        assert event is not None
        return event.id
    finally:
        db.close()


def test_audit_events_update_rejected_by_trigger(client):
    event_id = _seed_event(client)
    db = client.session_factory()
    try:
        with pytest.raises(SQLAlchemyError):
            db.execute(
                update(AuditEvent)
                .where(AuditEvent.id == event_id)
                .values(detail="tampered")
            )
            db.commit()
    finally:
        db.rollback()
        db.close()
    # The row is untouched.
    db = client.session_factory()
    try:
        assert db.query(AuditEvent).count() >= 1
        assert db.get(AuditEvent, event_id).detail != "tampered"
    finally:
        db.close()


def test_audit_events_delete_rejected_by_trigger(client):
    event_id = _seed_event(client)
    db = client.session_factory()
    try:
        with pytest.raises(SQLAlchemyError):
            db.execute(delete(AuditEvent).where(AuditEvent.id == event_id))
            db.commit()
    finally:
        db.rollback()
        db.close()
    db = client.session_factory()
    try:
        assert db.get(AuditEvent, event_id) is not None
    finally:
        db.close()


def test_audit_triggers_exist_in_database(client):
    _seed_event(client)
    db = client.session_factory()
    try:
        triggers = {
            row[0]
            for row in db.execute(
                text(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'trigger' AND tbl_name = 'audit_events'"
                )
            )
        }
    finally:
        db.close()
    assert {"audit_events_no_update", "audit_events_no_delete"} <= triggers
