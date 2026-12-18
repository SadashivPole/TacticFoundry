"""Authentication API routes.

Endpoints:
- POST /api/v1/auth/login
- POST /api/v1/auth/logout
- GET /api/v1/auth/me
- POST /api/v1/auth/password/change
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.auth.dependencies import CurrentUser, get_session_token, oauth2_scheme
from tacticfoundry.auth.service import (
    authenticate_user,
    create_session,
    generate_session_token,
    hash_session_token,
    revoke_all_user_sessions,
    revoke_session,
)
from tacticfoundry.core.config import settings
from tacticfoundry.core.permissions import has_permission
from tacticfoundry.db.models import AuditEvent, Session as DBSessionModel, User
from tacticfoundry.db.models.base import utc_now

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(dict):
    """Login request body (validated inline)."""

    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password


@router.post("/login", status_code=status.HTTP_200_OK)
def login(
    response: Response,
    request: Request,
    db: DBSession,
    username: str,
    password: str,
):
    """Authenticate a user and create a session.

    Sets an HttpOnly session cookie on success. Generic failure message
    on invalid credentials to avoid user enumeration.
    """
    # Rate limiting is enforced by middleware (see security module).
    # Here we perform authentication.
    user = authenticate_user(
        db,
        username=username,
        password=password,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    db_session, raw_token = create_session(
        db,
        user,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )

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


@router.post("/logout", status_code=status.HTTP_200_OK)
def logout(
    response: Response,
    request: Request,
    db: DBSession,
    current_user: CurrentUser,
):
    """Revoke the current session and clear the session cookie."""
    token = get_session_token(request)
    if token:
        # Find the session by verifying against stored hashes
        now = datetime.now(timezone.utc)
        sessions = (
            db.query(DBSessionModel)
            .filter(DBSessionModel.user_id == current_user.id,
                    DBSessionModel.is_revoked == False,  # noqa: E712
                    DBSessionModel.expires_at > now)
            .all()
        )
        for s in sessions:
            from tacticfoundry.auth.service import validate_session_hash

            if validate_session_hash(db, token, s.token_hash):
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


@router.get("/me", status_code=status.HTTP_200_OK)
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


@router.post("/password/change", status_code=status.HTTP_200_OK)
def change_password(
    request: Request,
    db: DBSession,
    current_user: CurrentUser,
    current_password: str,
    new_password: str,
):
    """Change the authenticated user's password.

    Verifies the current password before accepting the new one.
    Revokes all other sessions after a successful change.
    """
    from tacticfoundry.auth.service import hash_password, verify_password

    if not verify_password(current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid current password",
        )

    if len(new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters",
        )

    current_user.password_hash = hash_password(new_password)
    db.commit()

    # Revoke all sessions except the current one
    now = datetime.now(timezone.utc)
    token = get_session_token(request)
    sessions = (
        db.query(DBSessionModel)
        .filter(DBSessionModel.user_id == current_user.id,
                DBSessionModel.is_revoked == False,  # noqa: E712
                DBSessionModel.expires_at > now)
        .all()
    )
    for s in sessions:
        from tacticfoundry.auth.service import validate_session_hash

        if token and validate_session_hash(db, token, s.token_hash):
            continue  # keep current session
        revoke_session(db, s)

    # Audit
    db.add(
        AuditEvent(
            actor_id=current_user.id,
            action="auth.password_change",
            target=str(current_user.id),
            outcome="success",
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            created_at=utc_now(),
        )
    )
    db.commit()

    return {"status": "ok"}
