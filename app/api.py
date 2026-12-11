from __future__ import annotations

import jwt
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Role, User
from app.schemas import (
    AdminCreateUserRequest,
    AuditEventResponse,
    ChangePasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    SetActiveRequest,
    TokenPairResponse,
    UserResponse,
)
from app.security import decode_access_token
from app.services import (
    AuthError,
    authenticate,
    change_password,
    list_audit_events,
    list_users,
    logout,
    logout_all,
    refresh_tokens,
    register_user,
    set_user_active,
)

router = APIRouter()
_bearer = HTTPBearer(auto_error=False)


def auth_error_handler(request: Request, exc: AuthError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status,
        content={"detail": exc.message, "code": exc.code},
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise AuthError(401, "missing_token", "Missing bearer token.")
    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise AuthError(401, "token_expired", "Access token expired.") from None
    except jwt.InvalidTokenError:
        raise AuthError(401, "invalid_token", "Invalid access token.") from None
    if payload.get("type") != "access":
        raise AuthError(401, "invalid_token", "Token is not an access token.")
    user = db.get(User, payload.get("sub"))
    if user is None:
        raise AuthError(401, "invalid_token", "Invalid access token.")
    # Re-checked on every request, so deactivation kills live access tokens.
    if not user.is_active:
        raise AuthError(401, "account_inactive", "Account is deactivated.")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != Role.admin:
        raise AuthError(403, "forbidden", "Admin role required.")
    return user


@router.post("/auth/register", response_model=UserResponse, status_code=201)
def register(body: RegisterRequest, db: Session = Depends(get_db)):
    return register_user(db, email=body.email, password=body.password)


@router.post("/auth/login", response_model=TokenPairResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    return authenticate(db, email=body.email, password=body.password)


@router.post("/auth/refresh", response_model=TokenPairResponse)
def refresh(body: RefreshRequest, db: Session = Depends(get_db)):
    return refresh_tokens(db, raw_refresh_token=body.refresh_token)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout_one(body: LogoutRequest, db: Session = Depends(get_db)):
    logout(db, raw_refresh_token=body.refresh_token)
    return None


@router.post("/auth/logout-all", status_code=status.HTTP_204_NO_CONTENT)
def logout_everywhere(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    logout_all(db, user=user)
    return None


@router.post("/auth/change-password", status_code=status.HTTP_204_NO_CONTENT)
def change_password_route(
    body: ChangePasswordRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    change_password(
        db,
        user=user,
        current_password=body.current_password,
        new_password=body.new_password,
    )
    return None


@router.get("/auth/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)):
    return user


@router.get("/admin/users", response_model=list[UserResponse])
def admin_list_users(
    limit: int = 50,
    offset: int = 0,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return list_users(db, limit=min(limit, 100), offset=offset)


@router.post("/admin/users", response_model=UserResponse, status_code=201)
def admin_create_user(
    body: AdminCreateUserRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return register_user(db, email=body.email, password=body.password, role=body.role)


@router.patch("/admin/users/{user_id}", response_model=UserResponse)
def admin_set_active(
    user_id: str,
    body: SetActiveRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return set_user_active(db, admin=admin, user_id=user_id, is_active=body.is_active)


@router.get("/admin/audit-events", response_model=list[AuditEventResponse])
def admin_audit_events(
    limit: int = 100,
    offset: int = 0,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return list_audit_events(db, limit=min(limit, 200), offset=offset)
