# auth-service

Authentication service in Python: email/password registration with a
password policy, short-lived JWT access tokens, rotating opaque refresh
tokens with reuse detection, login lockout, role-based admin endpoints
and an append-only audit log.

Built with **FastAPI + SQLAlchemy 2.0 + Alembic + PostgreSQL**
(SQLite for local development and tests).

## What it demonstrates

- **JWT access tokens** (HS256, 15 min) validated on every request, with
  the user's `is_active` flag re-checked against the database — so
  deactivating a user kills live access tokens immediately.
- **Rotating refresh tokens**: only the SHA-256 of each opaque token is
  stored. Rotation is claimed with a conditional `UPDATE ... WHERE
  replaced_by_id IS NULL AND revoked_at IS NULL`, so exactly one of two
  concurrent refreshes wins. Presenting an already-rotated or revoked
  token is treated as theft/replay: the whole token family is revoked.
- **Login lockout**: 5 failed logins lock the account for 15 minutes
  (configurable). Unknown email, wrong password, locked account and
  deactivated account all return the same generic 401
  (`invalid_credentials`), so the endpoint cannot enumerate registered
  emails or distinguish locked/deactivated accounts from nonexistent
  ones. An unknown email is verified against a dummy Argon2 hash, so
  its response time is similar to a wrong password for a real user.
- **Password policy**: ≥ 10 characters, upper + lower + digit, and a
  small denylist of common passwords. Hashing is Argon2.
- **RBAC**: self-registration always creates a `user`; admins can create
  users with roles, list users, deactivate/reactivate them, and read the
  audit log.
- **Audit log**: append-only table (`audit_events`) recording
  registrations, logins, failures, lockouts, refreshes, reuse detection,
  logouts and admin actions. Immutability is enforced by database
  triggers (PostgreSQL and SQLite, Alembic migration `0002`): `UPDATE`
  and `DELETE` on `audit_events` are rejected by the database, not just
  avoided by the application.
- **Revocation scope**: `logout-all` and `change-password` revoke
  refresh tokens immediately, but access tokens (JWTs) already issued
  stay valid until they expire (15 minutes) — a deliberate short-lived
  token design, not a bug. The one exception is deactivation: a
  deactivated user's live access tokens are rejected at once, because
  every request re-checks `is_active` against the database.

## Endpoints

| Method | Path | Auth | Description |
| ------ | ---- | ---- | ----------- |
| POST | `/auth/register` | — | Register (always role `user`) |
| POST | `/auth/login` | — | Returns access + refresh tokens |
| POST | `/auth/refresh` | — | Rotate refresh token |
| POST | `/auth/logout` | — | Revoke one refresh token |
| POST | `/auth/logout-all` | Bearer | Revoke all sessions |
| POST | `/auth/change-password` | Bearer | Change password, revokes sessions |
| GET | `/auth/me` | Bearer | Current user |
| GET | `/admin/users` | Admin | List users |
| POST | `/admin/users` | Admin | Create user with a role |
| PATCH | `/admin/users/{id}` | Admin | Activate / deactivate |
| GET | `/admin/audit-events` | Admin | Audit log |

OpenAPI docs: `/docs` when the server is running.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
alembic upgrade head
uvicorn app.main:app --reload   # http://localhost:8000
```

With PostgreSQL via Compose (port 8007, Postgres on 5437):

```bash
docker compose up --build
```

Seed a demo admin (`admin@example.com` / `Admin123456`) and user
(`ana@example.com` / `User123456`) — demo credentials only:

```bash
python -m scripts.seed
```

Override the seed passwords with `AUTH_SEED_ADMIN_PASSWORD` and
`AUTH_SEED_USER_PASSWORD`.

## Configuration

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `DATABASE_URL` | `sqlite:///./auth_service.db` | SQLAlchemy URL |
| `AUTH_JWT_SECRET` | `dev-only-change-me-in-production` | HS256 signing secret |
| `AUTH_ACCESS_TOKEN_MINUTES` | `15` | Access token lifetime |
| `AUTH_REFRESH_TOKEN_DAYS` | `7` | Refresh token lifetime |
| `AUTH_MAX_FAILED_LOGINS` | `5` | Failures before lockout |
| `AUTH_LOCKOUT_MINUTES` | `15` | Lockout duration |

## Tests

```bash
pytest -q
```

The suite runs on in-memory SQLite by default (file-backed SQLite for
the concurrency tests). Tests marked `postgres` run only when
`TEST_DATABASE_URL` (or a PostgreSQL `DATABASE_URL`) is set — CI runs
them against Postgres 16, including the concurrent-refresh race.

## Limitations (honest)

- **Strict refresh rotation, no grace window.** If a client fires two
  refreshes with the same token concurrently, the loser triggers reuse
  detection and the whole family is revoked — the winner's fresh token
  dies too, and the user must log in again. Clients must serialize
  refreshes (one in-flight refresh at a time).
- **Single symmetric JWT secret (HS256).** No key rotation, no JWKS,
  no asymmetric signing. The default secret is a documented demo value;
  set `AUTH_JWT_SECRET` to a long random value in any real deployment.
- **No email verification or password reset flow.** Registration does
  not confirm the email address, and there is no forgot-password flow.
- **Lockout is per-account, not per-IP.** A distributed brute force
  across many accounts is not mitigated — and because the lockout is
  per-account, anyone who knows (or guesses) an email can deliberately
  lock that account by firing 5 wrong passwords, a denial-of-service
  against the legitimate owner. There is no per-IP rate limiting to
  blunt this; adding IP-based throttling / CAPTCHA is the fix, not
  weakening the lockout.
- **The audit log is append-only by database trigger** (PostgreSQL and
  SQLite): `UPDATE`/`DELETE` on `audit_events` are rejected. What the
  triggers do not cover is a privileged database user dropping the
  triggers themselves, or tampering outside the application database.
- **No rate limiting middleware** beyond the account lockout.
- **Docker Compose was not executed on this machine**; the Compose file
  is provided as a convenience and validated only by inspection.
