"""Authentication dependencies — current user and permission enforcement.

Enforced on the backend; frontend-only permission checks are never trusted.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.auth.service import validate_session_hash
from tacticfoundry.core.config import settings
from tacticfoundry.core.permissions import get_permissions_for_role
from tacticfoundry.db.models import Session as DBSessionModel
from tacticfoundry.db.models import Role, User, UserRole

# OAuth2 scheme for API documentation; session cookies are used in practice.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


def get_session_token(request: Request) -> str | None:
    """Extract the session token from the HttpOnly session cookie."""
    return request.cookies.get(settings.session_cookie_name)


def get_current_user(
    db: DBSession,
    request: Request,
    token: str | None = Depends(oauth2_scheme),
) -> User:
    """Return the authenticated user for the request, or raise 401.

    Session token is read from the HttpOnly cookie (or bearer token for
    API clients). The raw token is verified against stored hashes; raw
    tokens are never stored or compared directly to stored data.
    """
    session_token = get_session_token(request) or token
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = datetime.now(timezone.utc)
    candidate_sessions = (
        db.query(DBSessionModel)
        .filter(DBSessionModel.is_revoked == False,  # noqa: E712
                DBSessionModel.expires_at > now)
        .all()
    )

    db_session = None
    for s in candidate_sessions:
        if validate_session_hash(db, session_token, s.token_hash):
            db_session = s
            break

    if db_session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.query(User).filter(User.id == db_session.user_id).first()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    return user


def require_permission(permission: str):
    """Dependency factory: require the current user to have a permission.

    Aggregates permissions across all of the user's roles. Deny by default.
    """

    def permission_checker(
        current_user: Annotated[User, Depends(get_current_user)],
        db: DBSession,
    ) -> User:
        user_roles = (
            db.query(Role)
            .join(UserRole, UserRole.role_id == Role.id)
            .filter(UserRole.user_id == current_user.id)
            .all()
        )
        user_permissions: set[str] = set()
        for role in user_roles:
            user_permissions.update(get_permissions_for_role(role.name))
        if permission not in user_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission required: {permission}",
            )
        return current_user

    return permission_checker


CurrentUser = Annotated[User, Depends(get_current_user)]
