"""Authentication service — password hashing, session management, verification.

Security design:
- Passwords hashed with Argon2id via passlib; never stored plaintext.
- Session tokens are cryptographically random (secrets.token_urlsafe).
- Session token hashes stored, never raw tokens.
- Sessions are server-side revocable (is_revoked flag + expires_at).
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from passlib.context import CryptContext
from sqlalchemy.orm import Session

from tacticfoundry.core.config import settings
from tacticfoundry.db.base import SessionLocal
from tacticfoundry.db.models import AuditEvent, Session as DBSession, User
from tacticfoundry.db.models.base import utc_now

# Argon2id is the recommended modern password hashing algorithm (PHC winner).
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    return pwd_context.verify(plain_password, hashed_password)


def generate_session_token() -> str:
    """Generate a cryptographically random session token."""
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    """Hash a session token for storage — never store raw tokens."""
    return pwd_context.hash(token)


def create_session(
    db: Session,
    user: User,
    ttl_seconds: int | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[DBSession, str]:
    """Create a server-side session for a user.

    Returns the DB session object and the raw session token (returned to
    the caller once, then only the hash is stored).
    """
    ttl = ttl_seconds or settings.session_ttl_seconds
    expires_at = utc_now() + timedelta(seconds=ttl)
    raw_token = generate_session_token()
    token_hash = hash_session_token(raw_token)

    db_session = DBSession(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expires_at,
        is_revoked=False,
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

    return db_session, raw_token


def get_session_by_token_hash(db: Session, token_hash: str) -> DBSession | None:
    """Look up a session by its stored token hash."""
    return (
        db.query(DBSession)
        .filter(DBSession.token_hash == token_hash)
        .first()
    )


def validate_session(db: Session, raw_token: str) -> DBSession | None:
    """Validate a raw session token against stored hashes.

    Iterates candidate sessions for the token's hash prefix match, then
    verifies with passlib. Returns the session if valid and not expired
    or revoked.
    """
    # Lookup by exact hash won't work for raw token; we hash the raw token
    # and compare against stored hashes. Since we can't reverse the hash,
    # we fetch sessions for the implied user context via caller.
    # Simpler: caller passes token_hash; this function verifies the raw
    # token against a specific stored hash.
    raise NotImplementedError("Use validate_session_hash instead")


def validate_session_hash(db: Session, raw_token: str, token_hash: str) -> DBSession | None:
    """Verify a raw session token against a specific stored token hash.

    Returns the session if the token matches, is not expired, and is not revoked.
    """
    if not pwd_context.verify(raw_token, token_hash):
        return None

    session = get_session_by_token_hash(db, token_hash)
    if session is None:
        return None
    if session.is_revoked:
        return None
    if session.expires_at < utc_now():
        return None
    return session


def revoke_session(db: Session, session: DBSession) -> None:
    """Revoke (logout) a session."""
    session.is_revoked = True
    db.commit()


def revoke_all_user_sessions(db: Session, user_id: str) -> int:
    """Revoke all sessions for a user. Returns count revoked."""
    sessions = db.query(DBSession).filter(DBSession.user_id == user_id).all()
    count = 0
    for s in sessions:
        if not s.is_revoked:
            s.is_revoked = True
            count += 1
    if count:
        db.commit()
    return count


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
    username exists.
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
    """Record an authentication audit event."""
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
