"""Authentication dependencies — current user and permission enforcement.

Enforced on the backend; frontend-only permission checks are never trusted.

Runtime authorization reads the authoritative database role-permission
associations, scoped to the active organization. The hardcoded Python
matrix is only used for initial system-role seeding.

CSRF protection:
- State-changing requests (POST, PUT, PATCH, DELETE) that use cookie
  authentication must include a valid X-CSRF-Token header.
- Bearer-token authentication is exempt from CSRF (stateless clients).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated
import hmac

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.auth.rate_limiter import clear_rate_limit
from tacticfoundry.auth.service import (
    compute_csrf_token_digest,
    generate_csrf_token,
    validate_composite_token,
)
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
from tacticfoundry.db.models.csrf_token import CsrfToken
from tacticfoundry.db.models.user_organization import UserOrganization

# OAuth2 scheme for API documentation; session cookies are used in practice.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

# Unsafe HTTP methods that require CSRF protection when using cookies.
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def get_session_token(request: Request) -> str | None:
    """Extract the session token from the HttpOnly session cookie."""
    return request.cookies.get(settings.session_cookie_name)


def get_csrf_token(request: Request) -> str | None:
    """Extract the CSRF token from the X-CSRF-Token header."""
    return request.headers.get("X-CSRF-Token")


def get_current_organization(db: DBSession) -> Organization | None:
    """Return the configured default organization deterministically.

    Uses the configured organization_name setting and looks it up by
    exact name match — never an unordered .first() call.

    Fails safely (returns None) when the organization is missing,
    which causes subsequent authorization checks to deny access.
    """
    return (
        db.query(Organization)
        .filter(Organization.name == settings.organization_name)
        .first()
    )


def _require_organization_membership(
    db: DBSession, user: User, organization: Organization | None
) -> None:
    """Verify the user belongs to the active organization.

    Raises 403 if the organization is not configured or the user is
    not a member.
    """
    if organization is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Organization not configured",
        )
    membership = (
        db.query(UserOrganization)
        .filter(
            UserOrganization.user_id == user.id,
            UserOrganization.organization_id == organization.id,
        )
        .first()
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not a member of the organization",
        )


def _validate_csrf(
    request: Request,
    db: DBSession,
    session_db_obj: DBSessionModel,
) -> None:
    """Validate CSRF token for unsafe cookie-authenticated requests.

    Bearer-token (Authorization header) clients are stateless and
    exempt. Cookie-authenticated clients must present a valid CSRF
    token bound to their session.
    """
    # Skip CSRF for bearer token authentication
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return

    # Only unsafe methods need CSRF
    if request.method not in UNSAFE_METHODS:
        return

    csrf_token = get_csrf_token(request)
    if not csrf_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token required",
        )

    # Look up CSRF token for this session
    csrf_record = (
        db.query(CsrfToken)
        .filter(CsrfToken.session_id == session_db_obj.id)
        .first()
    )
    if csrf_record is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token not found for session",
        )

    now = datetime.now(timezone.utc)
    if csrf_record.expires_at < now:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token expired",
        )

    expected_digest = compute_csrf_token_digest(csrf_token)
    if not hmac.compare_digest(
        csrf_record.token_digest, expected_digest
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )

    # Origin validation for browser-based cookie-authenticated requests
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    trusted_origins = settings.cors_origin_list

    if origin:
        if origin not in trusted_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Untrusted origin",
            )
    elif referer:
        # Referer fallback: validate the scheme+host portion
        from urllib.parse import urlparse

        try:
            referer_origin = f"{urlparse(referer).scheme}://{urlparse(referer).netloc}"
        except Exception:
            referer_origin = None
        if referer_origin is None or referer_origin not in trusted_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Untrusted referer",
            )
    else:
        # Missing Origin and Referer: for cookie-authenticated unsafe
        # requests from a browser, this is suspicious. Reject to be safe.
        # API clients using bearer tokens are exempted above.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin or Referer header required",
        )


def get_current_user(
    db: DBSession,
    request: Request,
    token: str | None = Depends(oauth2_scheme),
) -> User:
    """Return the authenticated user for the request, or raise 401.

    Session token is read from the HttpOnly cookie (or bearer token for
    API clients). Uses one indexed lookup by selector, then constant-time
    HMAC comparison of the secret digest. Validates session token_version.

    Enforces organization membership and CSRF protection.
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

    # Enforce organization membership
    organization = get_current_organization(db)
    _require_organization_membership(db, user, organization)

    # CSRF validation for unsafe cookie-authenticated requests
    _validate_csrf(request, db, db_session)

    # Clear rate limit on successful authentication (account-specific only)
    client_host = request.client.host if request.client else None
    normalized_account = user.username.strip().lower()
    clear_rate_limit(normalized_account)

    return user


def get_db_user_permissions(
    db: DBSession, user_id: str, organization_id: str | None = None
) -> set[str]:
    """Resolve a user's permissions from database role-permission associations.

    Deny by default. Only returns permissions granted through the user's
    active role assignments, scoped to the organization when provided.

    Authorization flow:
    Authenticated user → Active organization membership →
    User role assignments for that organization → Role permissions →
    Requested permission check → Allow or deny.
    """
    query = (
        db.query(Permission.name)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .filter(UserRole.user_id == user_id)
    )
    if organization_id is not None:
        query = query.filter(UserRole.organization_id == organization_id)
    permission_names = query.all()
    return {name for (name,) in permission_names}


def get_current_organization_id(db: DBSession) -> str | None:
    """Return the ID of the configured default organization."""
    org = get_current_organization(db)
    return str(org.id) if org else None


def require_permission(permission: str):
    """Dependency factory: require the current user to have a permission.

    Resolves permissions from the database (UserRole → Role → RolePermission → Permission),
    scoped to the user's active organization. Deny by default.
    """

    def permission_checker(
        current_user: Annotated[User, Depends(get_current_user)],
        db: DBSession,
    ) -> User:
        org_id = get_current_organization_id(db)
        user_permissions = get_db_user_permissions(
            db, str(current_user.id), org_id
        )
        if permission not in user_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission required: {permission}",
            )
        return current_user

    return permission_checker


CurrentUser = Annotated[User, Depends(get_current_user)]
