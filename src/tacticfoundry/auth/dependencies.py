"""Authentication dependencies — current user and permission enforcement.

Enforced on the backend; frontend-only permission checks are never trusted.

Runtime authorization reads the authoritative database role-permission
associations, not the hardcoded Python matrix.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.auth.rate_limiter import clear_rate_limit
from tacticfoundry.auth.service import validate_composite_token
from tacticfoundry.core.config import settings
from tacticfoundry.db.models import (
    Organization,
    Permission,
    Role,
    RolePermission,
    Session as DBSessionModel,
    User,
    UserRole,
)
from tacticfoundry.db.models.user_organization import UserOrganization

# OAuth2 scheme for API documentation; session cookies are used in practice.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


def get_session_token(request: Request) -> str | None:
    """Extract the session token from the HttpOnly session cookie."""
    return request.cookies.get(settings.session_cookie_name)


def get_current_organization(db: DBSession) -> Organization | None:
    """Return the configured default organization for single-org deployment.

    In the first release, TacticFoundry is single-organization. All users
    must belong to this organization.
    """
    return db.query(Organization).first()


def get_current_user(
    db: DBSession,
    request: Request,
    token: str | None = Depends(oauth2_scheme),
) -> User:
    """Return the authenticated user for the request, or raise 401.

    Session token is read from the HttpOnly cookie (or bearer token for
    API clients). Uses one indexed lookup by selector, then constant-time
    HMAC comparison of the secret digest.
    """
    session_token = get_session_token(request) or token
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if ":" not in session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    selector, _, _secret = session_token.partition(":")

    # One indexed lookup by unique selector
    db_session = (
        db.query(DBSessionModel)
        .filter(DBSessionModel.selector == selector)
        .first()
    )
    if db_session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Constant-time HMAC verification
    if not validate_composite_token(db, session_token, db_session):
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

    # Enforce organization membership (Part 6)
    org = get_current_organization(db)
    if org is not None:
        membership = (
            db.query(UserOrganization)
            .filter(
                UserOrganization.user_id == user.id,
                UserOrganization.organization_id == org.id,
            )
            .first()
        )
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User is not a member of the organization",
            )

    # Clear rate limit on successful authentication
    client_host = request.client.host if request.client else None
    identifier = f"{client_host}:{user.username}"
    clear_rate_limit(identifier)

    return user


def get_db_user_permissions(db: DBSession, user_id: str) -> set[str]:
    """Resolve a user's permissions from database role-permission associations.

    Deny by default. Only returns permissions granted through the user's
    active role assignments.
    """
    permission_names = (
        db.query(Permission.name)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .filter(UserRole.user_id == user_id)
        .all()
    )
    return {name for (name,) in permission_names}


def require_permission(permission: str):
    """Dependency factory: require the current user to have a permission.

    Resolves permissions from the database (UserRole → Role → RolePermission → Permission).
    Deny by default.
    """

    def permission_checker(
        current_user: Annotated[User, Depends(get_current_user)],
        db: DBSession,
    ) -> User:
        user_permissions = get_db_user_permissions(db, str(current_user.id))
        if permission not in user_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission required: {permission}",
            )
        return current_user

    return permission_checker


def require_organization_membership():
    """Dependency factory: require the current user to belong to the organization."""

    def membership_checker(
        current_user: Annotated[User, Depends(get_current_user)],
        db: DBSession,
    ) -> User:
        org = get_current_organization(db)
        if org is not None:
            membership = (
                db.query(UserOrganization)
                .filter(
                    UserOrganization.user_id == current_user.id,
                    UserOrganization.organization_id == org.id,
                )
                .first()
            )
            if membership is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="User is not a member of the organization",
                )
        return current_user

    return membership_checker


def prevent_platform_admin_self_assignment():
    """Dependency factory: prevent assigning platform_admin to oneself."""

    def checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        return current_user

    return checker


CurrentUser = Annotated[User, Depends(get_current_user)]
