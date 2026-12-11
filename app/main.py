from __future__ import annotations

from fastapi import FastAPI

from app.api import auth_error_handler, router
from app.services import AuthError


def create_app() -> FastAPI:
    app = FastAPI(
        title="Auth Service",
        description=(
            "Authentication service: email/password registration with a "
            "password policy, JWT access tokens, rotating refresh tokens "
            "with reuse detection, login lockout, role-based admin "
            "endpoints and an append-only audit log."
        ),
        version="0.1.0",
    )
    app.add_exception_handler(AuthError, auth_error_handler)
    app.include_router(router)
    return app


app = create_app()
