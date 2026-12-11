"""Seed one admin and one regular user (demo credentials only).

Usage: python -m scripts.seed   (run after `alembic upgrade head`)

Passwords come from AUTH_SEED_ADMIN_PASSWORD / AUTH_SEED_USER_PASSWORD
or fall back to the documented demo values. Change them immediately in
any shared environment; this script is for local demos.
"""

from __future__ import annotations

import os

from sqlalchemy import select

from app.db import SessionLocal
from app.models import User
from app.services import register_user

ADMIN_EMAIL = "admin@example.com"
USER_EMAIL = "ana@example.com"


def main() -> None:
    db = SessionLocal()
    try:
        existing = {
            email
            for (email,) in db.execute(select(User.email)).all()
        }
        if ADMIN_EMAIL not in existing:
            register_user(
                db,
                email=ADMIN_EMAIL,
                password=os.getenv("AUTH_SEED_ADMIN_PASSWORD", "Admin123456"),
                role="admin",
            )
            print(f"created admin {ADMIN_EMAIL}")
        if USER_EMAIL not in existing:
            register_user(
                db,
                email=USER_EMAIL,
                password=os.getenv("AUTH_SEED_USER_PASSWORD", "User123456"),
                role="user",
            )
            print(f"created user {USER_EMAIL}")
        print("seed done")
    finally:
        db.close()


if __name__ == "__main__":
    main()
