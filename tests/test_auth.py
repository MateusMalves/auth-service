from __future__ import annotations

from tests.conftest import bearer, login, login_pair, promote_to_admin, register


def test_register_success_returns_user_without_password_hash(client):
    resp = register(client)
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["email"] == "ana@example.com"
    assert data["role"] == "user"
    assert data["is_active"] is True
    assert "password" not in data
    assert "password_hash" not in data
    assert data["id"]


def test_register_duplicate_email_conflicts(client):
    assert register(client).status_code == 201
    resp = register(client)
    assert resp.status_code == 409, resp.text
    assert resp.json()["code"] == "email_taken"


def test_register_duplicate_email_case_insensitive(client):
    assert register(client, email="Ana@Example.com").status_code == 201
    resp = register(client, email="ana@example.com")
    assert resp.status_code == 409, resp.text


def test_register_invalid_email_422(client):
    resp = register(client, email="not-an-email")
    assert resp.status_code == 422, resp.text


def test_register_weak_passwords_rejected(client):
    for i, (password, reason) in enumerate(
        [
            ("short1A", "too short"),
            ("allowercase123", "no uppercase"),
            ("ALLUPPERCASE123", "no lowercase"),
            ("NoDigitsHere", "no digit"),
            ("Password123", "common password"),
        ]
    ):
        resp = register(client, email=f"weak{i}@example.com", password=password)
        assert resp.status_code == 422, (reason, resp.text)
        assert resp.json()["code"] == "weak_password"


def test_login_success_returns_pair_and_me_works(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    assert pair["token_type"] == "bearer"
    assert pair["access_token"]
    assert pair["refresh_token"]
    assert pair["expires_in"] == 15 * 60
    me = client.get("/auth/me", headers=bearer(pair["access_token"]))
    assert me.status_code == 200, me.text
    assert me.json()["email"] == "ana@example.com"


def test_login_wrong_password_401_and_unknown_email_same_401(client):
    assert register(client).status_code == 201
    wrong = login(client, password="WrongPass123")
    assert wrong.status_code == 401, wrong.text
    assert wrong.json()["code"] == "invalid_credentials"
    unknown = login(client, email="nobody@example.com")
    assert unknown.status_code == 401, unknown.text
    # Same status and code: the endpoint does not reveal which emails exist.
    assert unknown.json()["code"] == "invalid_credentials"


def test_me_without_token_401(client):
    resp = client.get("/auth/me")
    assert resp.status_code == 401, resp.text


def test_refresh_rotates_and_old_token_dies(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    refreshed = client.post(
        "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
    )
    assert refreshed.status_code == 200, refreshed.text
    new_pair = refreshed.json()
    assert new_pair["refresh_token"] != pair["refresh_token"]
    assert new_pair["access_token"] != pair["access_token"]
    # The new pair works...
    me = client.get("/auth/me", headers=bearer(new_pair["access_token"]))
    assert me.status_code == 200
    # ...and the old refresh token is dead (rotated, not merely expired).
    replay = client.post(
        "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
    )
    assert replay.status_code == 401, replay.text
    assert replay.json()["code"] == "refresh_token_reused"


def test_refresh_reuse_revokes_the_whole_family(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    rotated = client.post(
        "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
    ).json()
    # Replaying the old token is reuse: the family (including the token
    # issued by the legitimate rotation) is revoked.
    replay = client.post(
        "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
    )
    assert replay.status_code == 401
    dead = client.post(
        "/auth/refresh", json={"refresh_token": rotated["refresh_token"]}
    )
    assert dead.status_code == 401, dead.text
    # The user can still log in with the password: a fresh family starts.
    assert login(client).status_code == 200


def test_refresh_unknown_token_401(client):
    resp = client.post("/auth/refresh", json={"refresh_token": "nope-not-a-token"})
    assert resp.status_code == 401, resp.text


def test_logout_revokes_only_that_token(client):
    assert register(client).status_code == 201
    pair_a = login_pair(client)
    pair_b = login_pair(client)
    resp = client.post("/auth/logout", json={"refresh_token": pair_a["refresh_token"]})
    assert resp.status_code == 204, resp.text
    dead = client.post(
        "/auth/refresh", json={"refresh_token": pair_a["refresh_token"]}
    )
    assert dead.status_code == 401
    # The other session survives: logout is per-token, not per-user.
    alive = client.post(
        "/auth/refresh", json={"refresh_token": pair_b["refresh_token"]}
    )
    assert alive.status_code == 200, alive.text


def test_logout_all_revokes_every_session(client):
    assert register(client).status_code == 201
    pair_a = login_pair(client)
    pair_b = login_pair(client)
    resp = client.post(
        "/auth/logout-all", headers=bearer(pair_a["access_token"])
    )
    assert resp.status_code == 204, resp.text
    for pair in (pair_a, pair_b):
        dead = client.post(
            "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
        )
        assert dead.status_code == 401, dead.text


def test_change_password_revokes_sessions_and_old_password_dies(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    resp = client.post(
        "/auth/change-password",
        headers=bearer(pair["access_token"]),
        json={
            "current_password": "StrongPass123",
            "new_password": "NewStrongPass456",
        },
    )
    assert resp.status_code == 204, resp.text
    assert login(client, password="StrongPass123").status_code == 401
    assert login(client, password="NewStrongPass456").status_code == 200
    dead = client.post(
        "/auth/refresh", json={"refresh_token": pair["refresh_token"]}
    )
    assert dead.status_code == 401


def test_change_password_wrong_current_401(client):
    assert register(client).status_code == 201
    pair = login_pair(client)
    resp = client.post(
        "/auth/change-password",
        headers=bearer(pair["access_token"]),
        json={
            "current_password": "WrongPass123",
            "new_password": "NewStrongPass456",
        },
    )
    assert resp.status_code == 401, resp.text
    assert login(client).status_code == 200


def test_admin_can_list_users_and_user_cannot(client):
    assert register(client, email="admin@example.com").status_code == 201
    # Self-registration never grants admin; promote directly in the DB.
    promote_to_admin(client, "admin@example.com")
    admin_pair = login_pair(client, email="admin@example.com")
    listing = client.get("/admin/users", headers=bearer(admin_pair["access_token"]))
    assert listing.status_code == 200, listing.text
    assert [u["email"] for u in listing.json()] == ["admin@example.com"]

    assert register(client, email="bob@example.com").status_code == 201
    bob_pair = login_pair(client, email="bob@example.com")
    forbidden = client.get("/admin/users", headers=bearer(bob_pair["access_token"]))
    assert forbidden.status_code == 403, forbidden.text
    assert forbidden.json()["code"] == "forbidden"


def test_admin_create_user_with_role_and_deactivate(client):
    assert register(client, email="admin@example.com").status_code == 201
    promote_to_admin(client, "admin@example.com")
    admin_pair = login_pair(client, email="admin@example.com")
    headers = bearer(admin_pair["access_token"])
    created = client.post(
        "/admin/users",
        headers=headers,
        json={
            "email": "carol@example.com",
            "password": "CarolPass123",
            "role": "admin",
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["role"] == "admin"

    carol_pair = login_pair(client, email="carol@example.com", password="CarolPass123")
    deactivated = client.patch(
        f"/admin/users/{created.json()['id']}",
        headers=headers,
        json={"is_active": False},
    )
    assert deactivated.status_code == 200, deactivated.text
    assert deactivated.json()["is_active"] is False
    # Deactivated: login refused and live access tokens rejected.
    assert login(
        client, email="carol@example.com", password="CarolPass123"
    ).status_code == 403
    me = client.get("/auth/me", headers=bearer(carol_pair["access_token"]))
    assert me.status_code == 401, me.text
    dead = client.post(
        "/auth/refresh", json={"refresh_token": carol_pair["refresh_token"]}
    )
    assert dead.status_code == 401

    reactivated = client.patch(
        f"/admin/users/{created.json()['id']}",
        headers=headers,
        json={"is_active": True},
    )
    assert reactivated.status_code == 200
    assert login(
        client, email="carol@example.com", password="CarolPass123"
    ).status_code == 200


def test_admin_cannot_deactivate_self(client):
    assert register(client, email="admin@example.com").status_code == 201
    admin_id = promote_to_admin(client, "admin@example.com")
    admin_pair = login_pair(client, email="admin@example.com")
    resp = client.patch(
        f"/admin/users/{admin_id}",
        headers=bearer(admin_pair["access_token"]),
        json={"is_active": False},
    )
    assert resp.status_code == 422, resp.text
    assert resp.json()["code"] == "cannot_deactivate_self"


def test_audit_events_visible_to_admin(client):
    assert register(client).status_code == 201
    login_pair(client)
    assert login(client, password="WrongPass123").status_code == 401
    promote_to_admin(client, "ana@example.com")
    admin_pair = login_pair(client)
    events = client.get(
        "/admin/audit-events", headers=bearer(admin_pair["access_token"])
    )
    assert events.status_code == 200, events.text
    types = {e["event_type"] for e in events.json()}
    assert {"user_registered", "login_success", "login_failed"} <= types
