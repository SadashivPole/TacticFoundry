"""Authentication API routes.

Endpoints:
- POST /api/v1/auth/login
- POST /api/v1/auth/logout
- GET /api/v1/auth/me
- POST /api/v1/auth/password/change
- GET /api/v1/auth/csrf-token

All sensitive inputs are submitted in validated request bodies — never
URL query parameters. Query-string credential submission is rejected by
FastAPI because the parameters expect a JSON body.

CSRF protection:
- Login, logout, password change, and all unsafe cookie-authenticated
  requests require a valid X-CSRF-Token header (except login, which
  creates the session and CSRF token).
- The CSRF token is returned in the login response and must be stored
  by the client (e.g., in a cookie or memory) and submitted with
  subsequent unsafe requests.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.schemas import (
    ChangePasswordRequest,
    ChangePasswordResponse,
    CsrfTokenResponse,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    MeResponse,
)
from tacticfoundry.auth.dependencies import (
    CurrentUser,
    get_csrf_token,
    get_session_token,
    oauth2_scheme,
    require_permission,
)
from tacticfoundry.auth.rate_limiter import (
    cleanup_expired_buckets,
    clear_rate_limit,
    get_max_blocked_until,
    is_rate_limited,
    record_failed_login,
)
from tacticfoundry.auth.service import (
    authenticate_user,
    compute_csrf_token_digest,
    compute_secret_digest,
    create_csrf_token,
    create_session,
    generate_csrf_token,
    hash_password,
    revoke_session,
    validate_composite_token,
    verify_password,
)
from tacticfoundry.core.config import settings
from tacticfoundry.db.models import AuditEvent, CsrfToken, Session as DBSessionModel, User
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


def _set_session_cookie(
    response: Response, raw_token: str
) -> None:
    """Set the HttpOnly session cookie."""
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite=settings.session_cookie_samesite,
        path="/",
        max_age=settings.session_ttl_seconds,
    )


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

    On success, sets an HttpOnly session cookie and returns a CSRF token
    in the response body. The client must submit the CSRF token with
    subsequent unsafe requests via the X-CSRF-Token header.
    """
    client_host = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    # Rate limiting: check before any authentication work
    # Use separate IP and account identifiers for independent bucket tracking
    normalized_account = credentials.username.strip().lower()
    if is_rate_limited(client_host, normalized_account):
        # Already rate-limited — do not increment or extend any bucket.
        # Compute Retry-After from the active blocking deadline.
        blocked_until = get_max_blocked_until(client_host, normalized_account)
        retry_after = None
        if blocked_until is not None:
            retry_after = int(
                (blocked_until - datetime.now(timezone.utc)).total_seconds()
            )
        if retry_after is None or retry_after <= 0:
            retry_after = settings.login_rate_limit_block_seconds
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
        headers = {}
        if retry_after is not None and retry_after > 0:
            headers["Retry-After"] = str(retry_after)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
            headers=headers,
        )

    user = authenticate_user(
        db,
        username=credentials.username,
        password=credentials.password,
        ip_address=client_host,
        user_agent=user_agent,
    )
    if user is None:
        record_failed_login(client_host, normalized_account)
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

    # Create CSRF token bound to this session
    csrf_token = create_csrf_token(db, db_session)

    # Clear rate limit on successful authentication (account-specific only)
    clear_rate_limit(normalized_account)

    _set_session_cookie(response, raw_token)

    return {
        "status": "ok",
        "user": {
            "id": str(user.id),
            "username": user.username,
            "email": user.email,
        },
        "csrf_token": csrf_token,
    }


@router.post("/logout", status_code=status.HTTP_200_OK, response_model=LogoutResponse)
def logout(
    response: Response,
    request: Request,
    db: DBSession,
    current_user: CurrentUser,
    token: str | None = Depends(oauth2_scheme),
):
    """Revoke the current session and clear the session cookie.

    Supports both session-cookie and Bearer-token authentication.
    If both cookie and Bearer credentials are present, the request is
    rejected as ambiguous.
    """
    session_cookie = get_session_token(request)
    bearer_token = token

    has_cookie = session_cookie is not None
    has_bearer = bearer_token is not None

    # Reject ambiguous simultaneous cookie and Bearer credentials.
    if has_cookie and has_bearer:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Ambiguous authentication: provide either a session cookie or a Bearer token, not both",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Determine which token to use for revocation.
    auth_token = session_cookie if has_cookie else bearer_token

    if auth_token:
        selector, _, _secret = auth_token.partition(":")
        db_session = (
            db.query(DBSessionModel)
            .filter(DBSessionModel.selector == selector)
            .first()
        )
        if (
            db_session
            and db_session.user_id == current_user.id
            and validate_composite_token(db, auth_token, db_session)
        ):
            revoke_session(db, db_session)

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


@router.post("/csrf-token", status_code=status.HTTP_200_OK, response_model=CsrfTokenResponse)
def rotate_csrf_token(
    request: Request,
    db: DBSession,
    current_user: CurrentUser,
):
    """Rotate CSRF token for the current session.

    Requires cookie authentication and a valid existing CSRF token
    (validated by get_current_user via _validate_csrf for unsafe methods).

    Atomically replaces the CSRF token bound to the session:
    - Locks the session row with SELECT FOR UPDATE
    - Revalidates the submitted CSRF token under the lock
    - Deletes the existing CSRF token record
    - Creates a new CSRF token
    - Commits as one transaction

    GET requests return 405 Method Not Allowed (POST-only route).
    """
    session_token = get_session_token(request)
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    selector, _, _ = session_token.partition(":")

    # Lock the session row to prevent concurrent rotation races.
    db_session = (
        db.query(DBSessionModel)
        .filter(DBSessionModel.selector == selector)
        .with_for_update()
        .first()
    )
    if db_session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session",
        )

    # Revalidate the submitted CSRF token under the lock.
    csrf_token_value = get_csrf_token(request)
    if not csrf_token_value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token required",
        )

    csrf_record = (
        db.query(CsrfToken)
        .filter(CsrfToken.session_id == db_session.id)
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

    expected_digest = compute_csrf_token_digest(csrf_token_value)
    if not hmac.compare_digest(
        csrf_record.token_digest, expected_digest
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )

    # Verify the locked session belongs to the authenticated user.
    if db_session.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Session does not belong to authenticated user",
        )

    # Atomically replace: delete old CSRF record, insert new one,
    # commit exactly once while still holding the session row lock.
    db.delete(csrf_record)

    raw_token = generate_csrf_token()
    token_digest = compute_csrf_token_digest(raw_token)
    new_csrf_record = CsrfToken(
        session_id=db_session.id,
        token_digest=token_digest,
        expires_at=utc_now()
        + timedelta(seconds=settings.session_ttl_seconds),
    )
    db.add(new_csrf_record)
    db.commit()

    return {"csrf_token": raw_token}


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
    Requires CSRF token.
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
