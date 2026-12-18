"""Authentication API routes.

Endpoints:
- POST /api/v1/auth/login
- POST /api/v1/auth/logout
- GET /api/v1/auth/me
- POST /api/v1/auth/password/change

All sensitive inputs are submitted in validated request bodies — never
URL query parameters. Query-string credential submission is rejected by
FastAPI because the parameters expect a JSON body.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.schemas import (
    ChangePasswordRequest,
    ChangePasswordResponse,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    MeResponse,
)
from tacticfoundry.auth.dependencies import CurrentUser, get_session_token
from tacticfoundry.auth.rate_limiter import (
    clear_rate_limit,
    is_rate_limited,
    record_failed_login,
)
from tacticfoundry.auth.service import (
    authenticate_user,
    create_session,
    hash_password,
    revoke_session,
    validate_composite_token,
    verify_password,
)
from tacticfoundry.core.config import settings
from tacticfoundry.db.models import AuditEvent, Session as DBSessionModel, User
from tacticfoundry.db.models.base import utc_now

router = APIRouter(prefix="/auth", tags=["auth"])


def _audit_event(
    db: Session,
    actor_id: str | None,
    action: str,
    target: str | None,
    outcome: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: str | None = None,
) -> None:
    """Record an audit event without logging credentials or secrets."""
    event = AuditEvent(
        actor_id=actor_id,
        action=action,
        target=target,
        outcome=outcome,
        details=details,
        ip_address=ip_address,
        user_agent=user_agent,
        created_at=utc_now(),
    )
    db.add(event)
    db.commit()


@router.post("/login", status_code=status.HTTP_200_OK, response_model=LoginResponse)
def login(
    response: Response,
    request: Request,
    db: DBSession,
    credentials: LoginRequest,
):
    """Authenticate a user and create a session.

    Credentials must be submitted as a JSON body. Query-string submission
    is rejected with 422 Unprocessable Entity.

    Sets an HttpOnly session cookie on success. Generic failure message
    on invalid credentials to avoid user enumeration.
    """
    client_host = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    # Rate limiting: check before any authentication work
    identifier = f"{client_host}:{credentials.username}"
    if is_rate_limited(identifier):
        record_failed_login(identifier)
        _audit_event(
            db,
            actor_id=None,
            action="auth.login",
            target=credentials.username,
            outcome="failure",
            ip_address=client_host,
            user_agent=user_agent,
            details="rate_limited",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
        )

    user = authenticate_user(
        db,
        username=credentials.username,
        password=credentials.password,
        ip_address=client_host,
        user_agent=user_agent,
    )
    if user is None:
        record_failed_login(identifier)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    db_session, raw_token = create_session(
        db,
        user,
        ip_address=client_host,
        user_agent=user_agent,
    )

    # Clear rate limit on successful authentication
    clear_rate_limit(identifier)

    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite=settings.session_cookie_samesite,
        path="/",
        max_age=settings.session_ttl_seconds,
    )

    return {
        "status": "ok",
        "user": {
            "id": str(user.id),
            "username": user.username,
            "email": user.email,
        },
    }


@router.post("/logout", status_code=status.HTTP_200_OK, response_model=LogoutResponse)
def logout(
    response: Response,
    request: Request,
    db: DBSession,
    current_user: CurrentUser,
):
    """Revoke the current session and clear the session cookie."""
    token = get_session_token(request)
    if token:
        now = datetime.now(timezone.utc)
        sessions = (
            db.query(DBSessionModel)
            .filter(
                DBSessionModel.user_id == current_user.id,
                DBSessionModel.is_revoked == False,  # noqa: E712
                DBSessionModel.expires_at > now,
            )
            .all()
        )
        for s in sessions:
            if validate_composite_token(db, token, s):
                revoke_session(db, s)
                break

    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite=settings.session_cookie_samesite,
    )

    return {"status": "ok"}


@router.get("/me", status_code=status.HTTP_200_OK, response_model=MeResponse)
def me(current_user: CurrentUser):
    """Return the authenticated user's profile."""
    return {
        "id": str(current_user.id),
        "username": current_user.username,
        "email": current_user.email,
        "full_name": current_user.full_name,
        "is_active": current_user.is_active,
        "is_superuser": current_user.is_superuser,
    }


@router.post(
    "/password/change",
    status_code=status.HTTP_200_OK,
    response_model=ChangePasswordResponse,
)
def change_password(
    request: Request,
    db: DBSession,
    current_user: CurrentUser,
    payload: ChangePasswordRequest,
):
    """Change the authenticated user's password.

    Verifies the current password before accepting the new one.
    Revokes all other sessions after a successful change.
    """
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid current password",
        )

    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from current password",
        )

    current_user.password_hash = hash_password(payload.new_password)
    db.commit()

    # Revoke all sessions except the current one
    now = datetime.now(timezone.utc)
    token = get_session_token(request)
    sessions = (
        db.query(DBSessionModel)
        .filter(
            DBSessionModel.user_id == current_user.id,
            DBSessionModel.is_revoked == False,  # noqa: E712
            DBSessionModel.expires_at > now,
        )
        .all()
    )
    for s in sessions:
        if token and validate_composite_token(db, token, s):
            continue  # keep current session
        revoke_session(db, s)

    # Audit
    _audit_event(
        db,
        actor_id=str(current_user.id),
        action="auth.password_change",
        target=str(current_user.id),
        outcome="success",
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )

    return {"status": "ok"}
