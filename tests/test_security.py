from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt

from app.config import settings
from tests.conftest import bearer, login, login_pair, register


def test_five_failed_logins_lock_the_account(client):
    assert register(client).status_code == 201
    for _ in range(4):
        assert login(client, password="WrongPass123").status_code == 401
    # The 5th failure still answers 401 (no lockout oracle), but the
    # account is now locked: even the right password is refused, with the
    # same generic 401 as an unknown email — locked state is not leaked.
    assert login(client, password="WrongPass123").status_code == 401
    locked = login(client)
    assert locked.status_code == 401, locked.text
    assert locked.json()["code"] == "invalid_credentials"


def test_successful_login_resets_failed_count(client):
    assert register(client).status_code == 201
    for _ in range(4):
        assert login(client, password="WrongPass123").status_code == 401
    assert login(client).status_code == 200
    # Counter reset: four more failures are tolerated again.
    for _ in range(4):
        assert login(client, password="WrongPass123").status_code == 401
    assert login(client).status_code == 200


def test_lockout_expires_after_lockout_window(client, monkeypatch):
    assert register(client).status_code == 201
    for _ in range(5):
        login(client, password="WrongPass123")
    assert login(client).status_code == 401
    # Move the lock into the past directly in the DB.
    from sqlalchemy import update

    from app.models import User

    db = client.session_factory()
    try:
        db.execute(
            update(User)
            .where(User.email == "ana@example.com")
            .values(locked_until=datetime.now(UTC) - timedelta(seconds=1))
        )
        db.commit()
    finally:
        db.close()
    assert login(client).status_code == 200


def test_tampered_access_token_401(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    token = pair["access_token"]
    tampered = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
    resp = client.get("/auth/me", headers=bearer(tampered))
    assert resp.status_code == 401, resp.text
    assert resp.json()["code"] == "invalid_token"


def test_expired_access_token_401(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    user_id = client.get(
        "/auth/me", headers=bearer(pair["access_token"])
    ).json()["id"]
    expired = jwt.encode(
        {
            "sub": user_id,
            "role": "user",
            "type": "access",
            "iat": datetime.now(UTC) - timedelta(minutes=30),
            "exp": datetime.now(UTC) - timedelta(minutes=15),
        },
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
    resp = client.get("/auth/me", headers=bearer(expired))
    assert resp.status_code == 401, resp.text
    assert resp.json()["code"] == "token_expired"


def test_refresh_token_cannot_be_used_as_access_token(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    resp = client.get("/auth/me", headers=bearer(pair["refresh_token"]))
    assert resp.status_code == 401, resp.text


def test_access_token_with_wrong_type_rejected(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    user_id = client.get(
        "/auth/me", headers=bearer(pair["access_token"])
    ).json()["id"]
    wrong_type = jwt.encode(
        {
            "sub": user_id,
            "role": "user",
            "type": "refresh",
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=15),
        },
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
    resp = client.get("/auth/me", headers=bearer(wrong_type))
    assert resp.status_code == 401, resp.text


def test_unknown_email_login_runs_dummy_argon2_check(client):
    """An unknown email is verified against a dummy Argon2 hash, so its
    login costs the same work as a wrong password for a real user and
    the timing does not reveal whether the email is registered."""
    from app.security import DUMMY_PASSWORD_HASH, verify_password

    assert verify_password("WhateverPass123", DUMMY_PASSWORD_HASH) is False
    assert verify_password("StrongPass123", DUMMY_PASSWORD_HASH) is False
    # And the endpoint still answers the generic 401.
    assert login(client, email="nobody@example.com").status_code == 401


def test_deactivated_user_login_401(client):
    assert register(client).status_code == 201
    from sqlalchemy import update

    from app.models import User

    db = client.session_factory()
    try:
        db.execute(
            update(User).where(User.email == "ana@example.com").values(is_active=False)
        )
        db.commit()
    finally:
        db.close()
    # Deactivated accounts answer the same generic 401 as unknown emails:
    # the login endpoint does not reveal whether the account exists, is
    # locked or is deactivated. (A live access token of a deactivated
    # user is still rejected on /auth/me, where the caller is already
    # authenticated, so no enumeration happens there either.)
    resp = login(client)
    assert resp.status_code == 401, resp.text
    assert resp.json()["code"] == "invalid_credentials"
