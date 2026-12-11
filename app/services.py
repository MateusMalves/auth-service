from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AuditEvent, RefreshToken, Role, User
from app.security import (
    COMMON_PASSWORDS,
    DUMMY_PASSWORD_HASH,
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


# Test-only synchronization hook for the refresh race.
# When a test sets REFRESH_CLAIM_BARRIER to a threading.Barrier, every
# refresh that reaches the conditional claim waits on it first — after
# preparing (db.add) its successor row, immediately before the flush +
# conditional claim UPDATE. That guarantees all concurrent refreshes
# for the same token have actually arrived at the dispute point before
# any of them can claim it, so the race is real and deterministic
# instead of depending on thread scheduling.
# NOTE on placement: the wait is deliberately BEFORE db.flush(), not
# after it. A flushed-but-uncommitted successor holds SQLite's single
# write lock, so a second thread waiting after its own flush could
# never reach the barrier — the first thread waits for the barrier
# while the second waits for the lock (circular wait / deadlock).
# Waiting before the flush avoids that while keeping the hook at the
# claim step: flush and claim are one indivisible step after the wait.
# Production behaviour is unchanged: the hook is None by default and
# the wait is skipped entirely.
REFRESH_CLAIM_BARRIER: threading.Barrier | None = None


def _now() -> datetime:
    return datetime.now(UTC)


def _audit(
    db: Session, *, user_id: str | None, event_type: str, detail: str | None = None
) -> None:
    db.add(
        AuditEvent(
            user_id=user_id, event_type=event_type, detail=detail, created_at=_now()
        )
    )


def validate_password(password: str) -> None:
    """Reject weak passwords with a specific reason (422, not a generic 400)."""
    problems = []
    if len(password) < 10:
        problems.append("at least 10 characters")
    if not any(c.islower() for c in password):
        problems.append("a lowercase letter")
    if not any(c.isupper() for c in password):
        problems.append("an uppercase letter")
    if not any(c.isdigit() for c in password):
        problems.append("a digit")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("not a commonly used password")
    if problems:
        raise AuthError(
            422,
            "weak_password",
            "Password must contain " + ", ".join(problems) + ".",
        )


def _issue_pair(db: Session, user: User) -> dict:
    """Create a fresh refresh token and access token for a user.

    Caller owns the transaction: this only adds the row, it never commits,
    so login/refresh stay atomic with their audit events.
    """
    access_token, expires_at = create_access_token(user_id=user.id, role=user.role)
    raw_refresh, token_hash = generate_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            family_id=str(uuid.uuid4()),
            token_hash=token_hash,
            expires_at=_now() + timedelta(days=settings.refresh_token_days),
            created_at=_now(),
        )
    )
    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in": settings.access_token_minutes * 60,
        "expires_at": expires_at.isoformat(),
    }


def _revoke_family(db: Session, family_id: str, now: datetime) -> None:
    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.family_id == family_id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )


def _revoke_all_user_tokens(db: Session, user_id: str, now: datetime) -> None:
    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == user_id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )


def register_user(
    db: Session, *, email: str, password: str, role: str = Role.user
) -> User:
    validate_password(password)
    if role not in (Role.user, Role.admin):
        raise AuthError(422, "invalid_role", "Role must be 'user' or 'admin'.")
    user = User(
        email=email.strip().lower(),
        password_hash=hash_password(password),
        role=role,
        created_at=_now(),
        updated_at=_now(),
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise AuthError(409, "email_taken", "Email is already registered.") from None
    _audit(db, user_id=user.id, event_type="user_registered", detail=f"role={role}")
    db.commit()
    db.refresh(user)
    return user


def authenticate(db: Session, *, email: str, password: str) -> dict:
    """Login. Unknown email, wrong password, locked account and
    deactivated account all return the same generic 401, so the endpoint
    cannot be used to enumerate registered emails or to distinguish
    locked/deactivated accounts from nonexistent ones. The lockout and
    deactivation are still enforced — and audited — internally; only the
    response hides the reason. Timing is kept similar across paths: an
    unknown email is verified against a dummy Argon2 hash, and a locked
    or deactivated account still goes through the real password check
    before being refused."""
    now = _now()
    user = db.execute(
        select(User).where(User.email == email.strip().lower())
    ).scalar_one_or_none()
    if user is None:
        # Same Argon2 cost as a wrong password for a real user.
        verify_password(password, DUMMY_PASSWORD_HASH)
        _audit(db, user_id=None, event_type="login_failed", detail="unknown email")
        db.commit()
        raise AuthError(401, "invalid_credentials", "Invalid email or password.")
    password_ok = verify_password(password, user.password_hash)
    if user.locked_until is not None and user.locked_until > now:
        _audit(db, user_id=user.id, event_type="login_failed", detail="account locked")
        db.commit()
        raise AuthError(401, "invalid_credentials", "Invalid email or password.")
    if not user.is_active:
        _audit(
            db, user_id=user.id, event_type="login_failed", detail="account inactive"
        )
        db.commit()
        raise AuthError(401, "invalid_credentials", "Invalid email or password.")
    if not password_ok:
        db.execute(
            update(User)
            .where(User.id == user.id)
            .values(failed_login_count=User.failed_login_count + 1)
        )
        db.flush()
        db.refresh(user)
        if user.failed_login_count >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_count = 0
            _audit(
                db,
                user_id=user.id,
                event_type="account_locked",
                detail=f"{settings.max_failed_logins} failed logins",
            )
        else:
            _audit(db, user_id=user.id, event_type="login_failed")
        db.commit()
        raise AuthError(401, "invalid_credentials", "Invalid email or password.")
    user.failed_login_count = 0
    user.locked_until = None
    pair = _issue_pair(db, user)
    _audit(db, user_id=user.id, event_type="login_success")
    db.commit()
    return pair


def refresh_tokens(db: Session, *, raw_refresh_token: str) -> dict:
    """Rotate a refresh token.

    Strict rotation with reuse detection: presenting a token that was
    already rotated or revoked means the token was stolen or replayed, so
    the whole family is revoked and the client must log in again. There is
    deliberately no grace window — a client must never fire two refreshes
    for the same token concurrently (see README, Limitations).
    """
    now = _now()
    token = db.execute(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(raw_refresh_token)
        )
    ).scalar_one_or_none()
    if token is None:
        raise AuthError(401, "invalid_refresh_token", "Invalid refresh token.")
    if token.expires_at <= now:
        raise AuthError(401, "refresh_token_expired", "Refresh token expired.")
    if token.revoked_at is not None or token.replaced_by_id is not None:
        _revoke_family(db, token.family_id, now)
        _audit(
            db,
            user_id=token.user_id,
            event_type="refresh_token_reuse_detected",
            detail=f"family={token.family_id}",
        )
        db.commit()
        raise AuthError(
            401,
            "refresh_token_reused",
            "Refresh token was already used; all sessions revoked.",
        )
    user = db.get(User, token.user_id)
    if user is None or not user.is_active:
        raise AuthError(401, "invalid_refresh_token", "Invalid refresh token.")
    # Insert the successor FIRST: replaced_by_id is a foreign key to this
    # table, so the row it points at must exist before the claim UPDATE.
    new_id = str(uuid.uuid4())
    raw_new, new_hash = generate_refresh_token()
    db.add(
        RefreshToken(
            id=new_id,
            user_id=user.id,
            family_id=token.family_id,
            token_hash=new_hash,
            expires_at=now + timedelta(days=settings.refresh_token_days),
            created_at=now,
        )
    )
    # Test-only hook (see REFRESH_CLAIM_BARRIER): both concurrent
    # refreshes must be here, successor prepared, before either flushes
    # and claims. Placed before flush, not after — see the hook comment.
    if REFRESH_CLAIM_BARRIER is not None:
        REFRESH_CLAIM_BARRIER.wait(timeout=10)
    db.flush()
    # Conditional claim: only the first concurrent refresh wins the row.
    # The loser sees rowcount 0 and falls into the reuse path below; its
    # just-inserted successor is revoked with the rest of the family.
    result = db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.id == token.id,
            RefreshToken.replaced_by_id.is_(None),
            RefreshToken.revoked_at.is_(None),
        )
        .values(replaced_by_id=new_id)
    )
    if result.rowcount == 0:
        db.expire(token)
        _revoke_family(db, token.family_id, now)
        _audit(
            db,
            user_id=token.user_id,
            event_type="refresh_token_reuse_detected",
            detail=f"family={token.family_id} (concurrent refresh)",
        )
        db.commit()
        raise AuthError(
            401,
            "refresh_token_reused",
            "Refresh token was already used; all sessions revoked.",
        )
    access_token, expires_at = create_access_token(user_id=user.id, role=user.role)
    _audit(db, user_id=user.id, event_type="token_refreshed")
    db.commit()
    return {
        "access_token": access_token,
        "refresh_token": raw_new,
        "token_type": "bearer",
        "expires_in": settings.access_token_minutes * 60,
        "expires_at": expires_at.isoformat(),
    }


def logout(db: Session, *, raw_refresh_token: str) -> None:
    """Revoke one refresh token. Unknown tokens still return success so the
    endpoint cannot be used to probe for valid tokens."""
    token = db.execute(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(raw_refresh_token)
        )
    ).scalar_one_or_none()
    if token is not None and token.revoked_at is None:
        token.revoked_at = _now()
        _audit(db, user_id=token.user_id, event_type="logout")
        db.commit()


def logout_all(db: Session, *, user: User) -> None:
    _revoke_all_user_tokens(db, user.id, _now())
    _audit(db, user_id=user.id, event_type="logout_all")
    db.commit()


def change_password(
    db: Session, *, user: User, current_password: str, new_password: str
) -> None:
    if not verify_password(current_password, user.password_hash):
        raise AuthError(401, "invalid_credentials", "Current password is wrong.")
    validate_password(new_password)
    user.password_hash = hash_password(new_password)
    user.updated_at = _now()
    # A password change invalidates every session everywhere.
    _revoke_all_user_tokens(db, user.id, _now())
    _audit(db, user_id=user.id, event_type="password_changed")
    db.commit()


def list_users(db: Session, *, limit: int = 50, offset: int = 0) -> list[User]:
    return list(
        db.execute(
            select(User).order_by(User.created_at, User.id).limit(limit).offset(offset)
        ).scalars()
    )


def set_user_active(db: Session, *, admin: User, user_id: str, is_active: bool) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise AuthError(404, "user_not_found", "User not found.")
    if user.id == admin.id and not is_active:
        raise AuthError(
            422, "cannot_deactivate_self", "Admins cannot deactivate themselves."
        )
    user.is_active = is_active
    user.updated_at = _now()
    if not is_active:
        # Deactivation kills sessions immediately; access tokens are also
        # rejected because get_current_user re-checks is_active per request.
        _revoke_all_user_tokens(db, user.id, _now())
    _audit(
        db,
        user_id=admin.id,
        event_type="user_deactivated" if not is_active else "user_reactivated",
        detail=f"target={user.id}",
    )
    db.commit()
    db.refresh(user)
    return user


def list_audit_events(
    db: Session, *, limit: int = 100, offset: int = 0
) -> list[AuditEvent]:
    return list(
        db.execute(
            select(AuditEvent)
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(limit)
            .offset(offset)
        ).scalars()
    )
