from __future__ import annotations

import os


class Settings:
    def __init__(self) -> None:
        self.database_url: str = os.getenv(
            "DATABASE_URL", "sqlite:///./auth_service.db"
        )
        # Demo-grade default. Set AUTH_JWT_SECRET to a long random value in
        # any real deployment; the default exists only so the service and
        # the test suite run without extra setup.
        self.jwt_secret: str = os.getenv(
            "AUTH_JWT_SECRET", "dev-only-change-me-in-production"
        )
        self.jwt_algorithm: str = "HS256"
        self.access_token_minutes: int = int(
            os.getenv("AUTH_ACCESS_TOKEN_MINUTES", "15")
        )
        self.refresh_token_days: int = int(
            os.getenv("AUTH_REFRESH_TOKEN_DAYS", "7")
        )
        # Failed logins before the account locks, and for how long.
        self.max_failed_logins: int = int(os.getenv("AUTH_MAX_FAILED_LOGINS", "5"))
        self.lockout_minutes: int = int(os.getenv("AUTH_LOCKOUT_MINUTES", "15"))
        if self.access_token_minutes <= 0:
            raise ValueError("AUTH_ACCESS_TOKEN_MINUTES must be > 0")
        if self.refresh_token_days <= 0:
            raise ValueError("AUTH_REFRESH_TOKEN_DAYS must be > 0")
        if self.max_failed_logins <= 0:
            raise ValueError("AUTH_MAX_FAILED_LOGINS must be > 0")
        if self.lockout_minutes <= 0:
            raise ValueError("AUTH_LOCKOUT_MINUTES must be > 0")


settings = Settings()
