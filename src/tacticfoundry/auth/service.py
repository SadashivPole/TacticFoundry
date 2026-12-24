"""Authentication service — password hashing, session management, verification.

Security design:
- Passwords hashed with Argon2id via passlib; never stored plaintext.
- Session tokens use selector/secret + HMAC-SHA256 with a pepper.
  - selector: indexed lookup key (not secret)
  - secret: high-entropy secret, HMAC digest stored
  - Never store raw session secrets; never use Argon2 for session tokens.
- Sessions are server-side revocable (is_revoked flag + expires_at).
- Rate limiting tracks failed attempts per (IP, username) in the database.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from passlib.context import CryptContext
from sqlalchemy.orm import Session

from tacticfoundry.core.config import settings
from tacticfoundry.db.base import SessionLocal
from tacticfoundry.db.models import (
    AuditEvent,
    LoginAttempt,
    Session as DBSession,
    User,
)
from tacticfoundry.db.models.base import utc_now

# Argon2id is the recommended modern password hashing algorithm (PHC winner).
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    return pwd_context.verify(plain_password, hashed_password)


def validate_password_strength(password: str) -> bool:
    """Validate password meets minimum strength requirements."""
    if len(password) < 8:
        return False
    if len(password) > 128:
        return False
    return True


# --- Session management (selector/secret + HMAC-SHA256) ---


def generate_session_selector() -> str:
    """Generate a cryptographically random session selector (lookup key)."""
    return secrets.token_urlsafe(32)


def generate_session_secret() -> str:
    """Generate a high-entropy session secret."""
    return secrets.token_urlsafe(32)


def make_composite_token(selector: str, secret: str) -> str:
    """Combine selector and secret into the token returned to the client."""
    return f"{selector}:{secret}"


def compute_secret_digest(secret: str, pepper: str | None = None) -> str:
    """Compute HMAC-SHA256(secret, pepper) for storage.

    The pepper is a server-side secret that must be rotated deliberately.
    """
    p = pepper or settings.session_token_pepper
    return hmac.new(p.encode("utf-8"), secret.encode("utf-8"), hashlib.sha256).hexdigest()


def create_session(
    db: Session,
    user: User,
    ttl_seconds: int | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[DBSession, str]:
    """Create a server-side session for a user.

    Returns the DB session object and the raw composite token (returned to
    the caller once; only selector + secret_digest are stored).
    """
    ttl = ttl_seconds or settings.session_ttl_seconds
    expires_at = utc_now() + timedelta(seconds=ttl)

    selector = generate_session_selector()
    secret = generate_session_secret()
    secret_digest = compute_secret_digest(secret)
    composite_token = make_composite_token(selector, secret)

    db_session = DBSession(
        user_id=user.id,
        selector=selector,
        secret_digest=secret_digest,
        expires_at=expires_at,
        is_revoked=False,
        token_version=settings.session_token_version,
    )
    db.add(db_session)
    db.commit()
    db.refresh(db_session)

    _audit(
        db,
        actor=user,
        action="session.create",
        target=str(user.id),
        outcome="success",
        ip_address=ip_address,
        user_agent=user_agent,
    )

    return db_session, composite_token


def get_session_by_selector(db: Session, selector: str) -> DBSession | None:
    """Look up a session by its indexed, unique selector."""
    return db.query(DBSession).filter(DBSession.selector == selector).first()


def validate_composite_token(
    db: Session, composite_token: str, session: DBSession | None = None
) -> DBSession | None:
    """Validate a composite session token against one indexed lookup.

    Steps:
    1. Parse selector:secret from the composite token.
    2. Look up session by selector (indexed, unique — O(1)).
    3. Compute HMAC-SHA256(secret, pepper) and compare with constant-time.
    4. Check expiry and revocation.

    Returns the session if valid, None otherwise.
    """
    if ":" not in composite_token:
        return None

    selector, _, secret = composite_token.partition(":")
    if not selector or not secret:
        return None

    if session is None:
        session = get_session_by_selector(db, selector)
    if session is None:
        return None

    expected_digest = compute_secret_digest(secret)
    if not hmac.compare_digest(session.secret_digest, expected_digest):
        return None

    # Token version check: sessions created before a pepper rotation
    # have an older token_version and are invalidated.
    if session.token_version != settings.session_token_version:
        return None

    if session.is_revoked:
        return None

    now = utc_now()
    if session.expires_at < now:
        return None

    return session


def revoke_session(db: Session, session: DBSession) -> None:
    """Revoke (logout) a single session."""
    session.is_revoked = True
    db.commit()


def revoke_all_user_sessions(db: Session, user_id: str) -> int:
    """Revoke all sessions for a user. Returns count revoked."""
    sessions = db.query(DBSession).filter(DBSession.user_id == user_id).all()
    count = 0
    now = utc_now()
    for s in sessions:
        if not s.is_revoked and s.expires_at > now:
            s.is_revoked = True
            count += 1
    if count:
        db.commit()
    return count


# --- Authentication ---


def authenticate_user(
    db: Session,
    username: str,
    password: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> User | None:
    """Authenticate a user by username and password.

    Returns the user on success, None on failure. Always returns None
    (never raises) for invalid credentials to avoid leaking whether the
    username exists. Rate limiting is enforced by the caller.
    """
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        # Still hash something to avoid timing differences
        verify_password(password, hash_password("dummy"))
        _audit(
            db,
            actor=None,
            action="auth.login",
            target=username,
            outcome="failure",
            ip_address=ip_address,
            user_agent=user_agent,
            details="unknown_user",
        )
        return None

    if not user.is_active:
        _audit(
            db,
            actor=user,
            action="auth.login",
            target=str(user.id),
            outcome="failure",
            ip_address=ip_address,
            user_agent=user_agent,
            details="inactive_user",
        )
        return None

    if not verify_password(password, user.password_hash):
        _audit(
            db,
            actor=user,
            action="auth.login",
            target=str(user.id),
            outcome="failure",
            ip_address=ip_address,
            user_agent=user_agent,
            details="wrong_password",
        )
        return None

    _audit(
        db,
        actor=user,
        action="auth.login",
        target=str(user.id),
        outcome="success",
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return user


# --- Audit ---


def _audit(
    db: Session,
    actor: User | None,
    action: str,
    target: str | None,
    outcome: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: str | None = None,
) -> None:
    """Record an authentication audit event without logging credentials."""
    event = AuditEvent(
        actor_id=actor.id if actor else None,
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


# --- CSRF token management ---


def generate_csrf_token() -> str:
    """Generate an unpredictable CSRF token."""
    return secrets.token_urlsafe(32)


def compute_csrf_token_digest(csrf_token: str, pepper: str | None = None) -> str:
    """Compute HMAC-SHA256(csrf_token, csrf_secret_key) for storage."""
    import hashlib
    import hmac

    p = pepper or settings.csrf_secret_key
    return hmac.new(p.encode("utf-8"), csrf_token.encode("utf-8"), hashlib.sha256).hexdigest()


def create_csrf_token(
    db: Session,
    session_db_obj: DBSession,
    ttl_seconds: int | None = None,
) -> str:
    """Create a CSRF token bound to a session.

    Returns the raw CSRF token (returned to client once). Only the
    digest is stored.
    """
    from datetime import timedelta

    from tacticfoundry.db.models.csrf_token import CsrfToken

    ttl = ttl_seconds or settings.session_ttl_seconds
    expires_at = utc_now() + timedelta(seconds=ttl)

    raw_token = generate_csrf_token()
    token_digest = compute_csrf_token_digest(raw_token)

    csrf_record = CsrfToken(
        session_id=session_db_obj.id,
        token_digest=token_digest,
        expires_at=expires_at,
    )
    db.add(csrf_record)
    db.commit()

    return raw_token


def validate_csrf_token(
    db: Session,
    raw_token: str,
    session_db_obj: DBSession,
) -> bool:
    """Validate a CSRF token against the stored digest for a session."""
    from tacticfoundry.db.models.csrf_token import CsrfToken

    csrf_record = (
        db.query(CsrfToken)
        .filter(CsrfToken.session_id == session_db_obj.id)
        .first()
    )
    if csrf_record is None:
        return False

    now = utc_now()
    if csrf_record.expires_at < now:
        return False

    expected_digest = compute_csrf_token_digest(raw_token)
    return hmac.compare_digest(csrf_record.token_digest, expected_digest)


# --- Session version rotation ---


def rotate_sessions_on_pepper_change(db: Session, new_token_version: int) -> int:
    """Invalidate all sessions by incrementing token_version when the pepper rotates.

    All existing sessions become invalid because their secret_digest was
    computed with the old pepper. Returns the count of sessions updated.
    """
    sessions = db.query(DBSession).filter(DBSession.is_revoked == False).all()  # noqa: E712
    count = 0
    for s in sessions:
        s.token_version = new_token_version
        count += 1
    if count:
        db.commit()
    return count
