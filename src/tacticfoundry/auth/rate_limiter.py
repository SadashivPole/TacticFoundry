"""Login rate limiting.

Tracks failed authentication attempts per (IP, username) identifier in
the database, so limiting works across multiple application workers.

Does not trust X-Forwarded-For; uses the direct client IP from the
transport layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from tacticfoundry.core.config import settings
from tacticfoundry.db.base import SessionLocal
from tacticfoundry.db.models import LoginAttempt
from tacticfoundry.db.models.base import utc_now


def _client_identifier(client_host: str | None, username: str) -> str:
    """Build a rate-limiting identifier from client IP and username.

    Uses only the direct client IP — never X-Forwarded-For, which is
    easily spoofed.
    """
    ip = client_host or "unknown"
    return f"{ip}:{username}"


def is_rate_limited(identifier: str) -> bool:
    """Return True if the identifier is currently rate-limited."""
    db = SessionLocal()
    try:
        attempt = db.query(LoginAttempt).filter(LoginAttempt.identifier == identifier).first()
        if attempt is None:
            return False

        now = utc_now()

        # If the window has expired, reset and allow
        if attempt.window_start + timedelta(minutes=15) < now:
            return False

        # If blocked until a future time, still limited
        if attempt.blocked_until is not None and attempt.blocked_until > now:
            return True

        # Check count against threshold
        return attempt.attempt_count >= settings.login_rate_limit_per_minute
    finally:
        db.close()


def record_failed_login(identifier: str) -> None:
    """Record a failed login attempt and potentially block the identifier."""
    db = SessionLocal()
    try:
        now = utc_now()
        attempt = (
            db.query(LoginAttempt)
            .filter(LoginAttempt.identifier == identifier)
            .first()
        )

        if attempt is None:
            attempt = LoginAttempt(
                identifier=identifier,
                attempt_count=1,
                window_start=now,
                blocked_until=None,
            )
            db.add(attempt)
            db.commit()
            return

        # If window expired, reset
        if attempt.window_start + timedelta(minutes=15) < now:
            attempt.attempt_count = 1
            attempt.window_start = now
            attempt.blocked_until = None
            db.commit()
            return

        attempt.attempt_count += 1

        # Block if threshold exceeded
        if attempt.attempt_count >= settings.login_rate_limit_per_minute:
            attempt.blocked_until = now + timedelta(minutes=15)

        db.commit()
    finally:
        db.close()


def clear_rate_limit(identifier: str) -> None:
    """Clear rate-limit state for an identifier (called on successful login)."""
    db = SessionLocal()
    try:
        attempt = (
            db.query(LoginAttempt)
            .filter(LoginAttempt.identifier == identifier)
            .first()
        )
        if attempt is not None:
            db.delete(attempt)
            db.commit()
    finally:
        db.close()
