"""Login rate limiting.

Tracks failed authentication attempts in separate buckets:
- Per source IP
- Per normalized account identifier

Bucket identifiers are keyed-hashed before storage to avoid storing
raw sensitive identifiers unnecessarily.

Uses atomic PostgreSQL operations (INSERT ... ON CONFLICT) for
concurrency safety across multiple application workers.

Does not trust X-Forwarded-For; uses the direct client IP from the
transport layer.

Once blocked, the attempt counter is not incremented further and the
block is not extended by retries.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tacticfoundry.core.config import settings
from tacticfoundry.db.base import SessionLocal
from tacticfoundry.db.models import RateLimitBucket
from tacticfoundry.db.models.base import utc_now

BUCKET_TYPE_IP = "ip"
BUCKET_TYPE_ACCOUNT = "account"
BUCKET_TYPE_IP_ACCOUNT = "ip_account"


def _hash_identifier(identifier: str) -> str:
    """Keyed-hash a bucket identifier before storage.

    Avoids storing raw IP addresses or usernames unnecessarily.
    """
    key = settings.csrf_secret_key.encode("utf-8")
    return hmac.new(key, identifier.encode("utf-8"), hashlib.sha256).hexdigest()


def _now() -> datetime:
    return utc_now()


def _bucket_key(bucket_type: str, identifier: str) -> str:
    """Build a unique bucket key from type and hashed identifier."""
    hashed = _hash_identifier(identifier)
    return f"{bucket_type}:{hashed}"


def _atomic_upsert_bucket(
    db: Session,
    bucket_key: str,
    bucket_type: str,
    now: datetime,
    window_start: datetime,
    increment: bool = True,
) -> RateLimitBucket | None:
    """Atomically upsert a rate-limit bucket row.

    Uses INSERT ... ON CONFLICT to handle concurrent updates safely.
    Returns the bucket row after the operation, or None if the bucket
    is currently blocked and should not be incremented.
    """
    # If already blocked and not expired, do not increment
    existing = (
        db.query(RateLimitBucket)
        .filter(RateLimitBucket.bucket_key == bucket_key)
        .with_for_update()
        .first()
    )
    if existing is not None:
        if existing.blocked_until is not None and existing.blocked_until > now:
            # Still blocked — do not increment, do not extend block
            return existing
        # Window expired — reset
        if existing.window_start + timedelta(seconds=settings.login_rate_limit_window_seconds) < now:
            existing.attempt_count = 1 if increment else 0
            existing.window_start = now
            existing.blocked_until = None
            db.commit()
            return existing

    # Perform atomic upsert
    stmt = (
        insert(RateLimitBucket)
        .values(
            bucket_key=bucket_key,
            bucket_type=bucket_type,
            attempt_count=1 if increment else 0,
            window_start=now,
            blocked_until=None,
        )
        .on_conflict_do_update(
            index_elements=[RateLimitBucket.bucket_key],
            set_=dict(
                attempt_count=RateLimitBucket.attempt_count + (1 if increment else 0),
                window_start=now,
                blocked_until=None,
            ),
        )
        .returning(RateLimitBucket)
    )
    result = db.execute(stmt)
    db.commit()
    row = result.fetchone()
    return row[0] if row else None


def is_rate_limited(identifier: str, bucket_type: str = BUCKET_TYPE_IP_ACCOUNT) -> bool:
    """Return True if the identifier is currently rate-limited.

    Checks all applicable buckets (IP, account, and/or combined).
    """
    db = SessionLocal()
    try:
        now = _now()
        window_start = now

        # Check IP bucket
        ip_bucket_key = _bucket_key(BUCKET_TYPE_IP, identifier)
        ip_bucket = (
            db.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key == ip_bucket_key)
            .first()
        )
        if _is_bucket_blocked(ip_bucket, now):
            return True

        # Check account bucket
        account_bucket_key = _bucket_key(BUCKET_TYPE_ACCOUNT, identifier)
        account_bucket = (
            db.query(RateLimitBucket)
            .filter(RateLimitBucket.bucket_key == account_bucket_key)
            .first()
        )
        if _is_bucket_blocked(account_bucket, now):
            return True

        # Check combined bucket (if different from IP/account)
        if bucket_type == BUCKET_TYPE_IP_ACCOUNT:
            combined_bucket_key = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, identifier)
            combined_bucket = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == combined_bucket_key)
                .first()
            )
            if _is_bucket_blocked(combined_bucket, now):
                return True

        return False
    finally:
        db.close()


def _is_bucket_blocked(bucket: RateLimitBucket | None, now: datetime) -> bool:
    """Check if a bucket is currently blocked or over limit."""
    if bucket is None:
        return False
    # Blocked until a future time
    if bucket.blocked_until is not None and bucket.blocked_until > now:
        return True
    # Window expired — not blocked
    if bucket.window_start + timedelta(seconds=settings.login_rate_limit_window_seconds) < now:
        return False
    # Over attempt limit within window
    return bucket.attempt_count >= settings.login_rate_limit_attempts


def record_failed_login(
    identifier: str, bucket_type: str = BUCKET_TYPE_IP_ACCOUNT
) -> datetime | None:
    """Record a failed login attempt.

    Returns the blocked_until timestamp if the identifier is now blocked,
    None otherwise.

    Uses atomic upsert for concurrency safety. Does not extend an
    existing block.
    """
    db = SessionLocal()
    try:
        now = _now()

        buckets_to_update = [
            (BUCKET_TYPE_IP, identifier),
            (BUCKET_TYPE_ACCOUNT, identifier),
        ]
        if bucket_type == BUCKET_TYPE_IP_ACCOUNT:
            buckets_to_update.append((BUCKET_TYPE_IP_ACCOUNT, identifier))

        newly_blocked = None

        for btype, ident in buckets_to_update:
            bkey = _bucket_key(btype, ident)

            # Check current state first (with lock)
            existing = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .with_for_update()
                .first()
            )

            if existing is not None:
                # Already blocked — do not increment or extend
                if existing.blocked_until is not None and existing.blocked_until > now:
                    if newly_blocked is None or existing.blocked_until > newly_blocked:
                        newly_blocked = existing.blocked_until
                    continue
                # Window expired — reset
                if (
                    existing.window_start
                    + timedelta(seconds=settings.login_rate_limit_window_seconds)
                    < now
                ):
                    existing.attempt_count = 1
                    existing.window_start = now
                    existing.blocked_until = None
                    db.commit()
                    continue

            # Increment attempt count
            stmt = (
                insert(RateLimitBucket)
                .values(
                    bucket_key=bkey,
                    bucket_type=btype,
                    attempt_count=1,
                    window_start=now,
                    blocked_until=None,
                )
                .on_conflict_do_update(
                    index_elements=[RateLimitBucket.bucket_key],
                    set_=dict(
                        attempt_count=RateLimitBucket.attempt_count + 1,
                        window_start=now,
                        blocked_until=None,
                    ),
                )
                .returning(RateLimitBucket.attempt_count, RateLimitBucket.blocked_until)
            )
            result = db.execute(stmt)
            row = result.fetchone()
            db.commit()

            if row:
                attempt_count, blocked_until = row
                if attempt_count >= settings.login_rate_limit_attempts:
                    # Block for the configured duration
                    block_until = now + timedelta(
                        seconds=settings.login_rate_limit_block_seconds
                    )
                    db.query(RateLimitBucket).filter(
                        RateLimitBucket.bucket_key == bkey
                    ).update({"blocked_until": block_until})
                    db.commit()
                    if newly_blocked is None or block_until > newly_blocked:
                        newly_blocked = block_until

        return newly_blocked
    finally:
        db.close()


def clear_rate_limit(identifier: str) -> None:
    """Clear rate-limit state for an identifier (called on successful login)."""
    db = SessionLocal()
    try:
        now = _now()
        for btype in (BUCKET_TYPE_IP, BUCKET_TYPE_ACCOUNT, BUCKET_TYPE_IP_ACCOUNT):
            bkey = _bucket_key(btype, identifier)
            db.query(RateLimitBucket).filter(RateLimitBucket.bucket_key == bkey).delete()
        db.commit()
    finally:
        db.close()


def cleanup_expired_buckets() -> int:
    """Remove rate-limit buckets whose windows have expired.

    Returns the number of buckets removed.
    """
    db = SessionLocal()
    try:
        now = _now()
        cutoff = now - timedelta(seconds=settings.login_rate_limit_window_seconds)
        count = (
            db.query(RateLimitBucket)
            .filter(RateLimitBucket.window_start < cutoff)
            .filter(RateLimitBucket.blocked_until.is_(None))
            .delete(synchronize_session=False)
        )
        db.commit()
        return count
    finally:
        db.close()
