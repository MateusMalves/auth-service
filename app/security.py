from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.config import settings

_hasher = PasswordHasher()

# Hash of a random password that is never stored anywhere else and can
# never be supplied by a caller. Verifying an unknown email against it
# costs the same Argon2 work as verifying a real user's wrong password,
# so the login timing does not reveal whether the email is registered.
_DUMMY_PASSWORD = secrets.token_urlsafe(32)
DUMMY_PASSWORD_HASH = _hasher.hash(_DUMMY_PASSWORD)

# Small denylist for the most abused passwords; the length/complexity
# rules in services.py do the rest. This is a demo denylist, not a
# breached-password database (that would need an external check).
COMMON_PASSWORDS = frozenset(
    {
        "password",
        "password1",
        "password123",
        "1234567890",
        "12345678910",
        "qwerty12345",
        "letmein123",
        "admin12345",
        "welcome123",
        "iloveyou123",
    }
)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        # A malformed stored hash must fail closed, never crash login.
        return False


def create_access_token(*, user_id: str, role: str) -> tuple[str, datetime]:
    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=settings.access_token_minutes)
    payload = {
        "sub": user_id,
        "role": role,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": expires_at,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm), (
        expires_at
    )


def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "exp", "type"]},
    )


def generate_refresh_token() -> tuple[str, str]:
    """Return (raw_token, sha256_hex). Only the hash is ever stored."""
    raw = secrets.token_urlsafe(32)
    return raw, hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
