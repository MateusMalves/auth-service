from __future__ import annotations

import threading

from tests.conftest import _build_client, login, login_pair, register


def _client_for(factory):
    return _build_client(factory)


def test_concurrent_register_same_email_single_winner(file_db):
    results = []
    barrier = threading.Barrier(2, timeout=10)

    def attempt():
        barrier.wait()
        with _client_for(file_db) as c:
            results.append(register(c).status_code)

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [201, 409]


def test_concurrent_refresh_single_winner_and_family_revoked(file_db):
    with _client_for(file_db) as c:
        assert register(c).status_code == 201
        pair = login_pair(c)
        refresh_token = pair["refresh_token"]

    results = []
    # Barrier: both threads must arrive before either fires, so the race
    # is actually exercised instead of depending on thread scheduling.
    barrier = threading.Barrier(2, timeout=10)

    def attempt():
        barrier.wait()
        with _client_for(file_db) as c:
            resp = c.post("/auth/refresh", json={"refresh_token": refresh_token})
            results.append((resp.status_code, resp.json()))

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    statuses = sorted(status for status, _ in results)
    assert statuses == [200, 401], results
    # Strict reuse detection: the loser revokes the whole family, so the
    # winner's freshly issued token is dead too. Documented behaviour.
    winner_token = next(
        body["refresh_token"] for status, body in results if status == 200
    )
    with _client_for(file_db) as c:
        dead = c.post("/auth/refresh", json={"refresh_token": winner_token})
        assert dead.status_code == 401, dead.text
        # Password login still works: a fresh family starts.
        assert login(c).status_code == 200


def test_concurrent_failed_logins_lock_once(file_db):
    with _client_for(file_db) as c:
        assert register(c).status_code == 201

    barrier = threading.Barrier(5, timeout=10)

    def attempt():
        barrier.wait()
        with _client_for(file_db) as c:
            login(c, password="WrongPass123")

    threads = [threading.Thread(target=attempt) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with _client_for(file_db) as c:
        # Locked accounts answer the same generic 401 as unknown emails
        # and wrong passwords (no lockout oracle); the lock is enforced
        # internally, so even the right password is refused.
        locked = login(c)
        assert locked.status_code == 401, locked.text
        assert locked.json()["code"] == "invalid_credentials"
