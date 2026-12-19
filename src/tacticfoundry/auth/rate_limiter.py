"""Login rate limiting.

Tracks failed authentication attempts in separate buckets:
- Per source IP
- Per normalized account identifier
- Optional combined IP/account bucket

Bucket identifiers are keyed-hashed before storage using a dedicated
RATE_LIMIT_KEY (never CSRF_SECRET_KEY) to avoid storing raw sensitive
identifiers unnecessarily.

Uses atomic PostgreSQL operations for concurrency safety across
multiple application workers. All bucket updates for a single failed
authentication event occur within one database transaction to ensure
transactional consistency — no partial bucket updates.

Does not trust X-Forwarded-For; uses the direct client IP from the
transport layer.

Once blocked, the attempt counter is not incremented further and the
block is not extended by retries.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac

from sqlalchemy.orm import Session

from tacticfoundry.core.config import settings
from tacticfoundry.db.base import SessionLocal
from tacticfoundry.db.models import RateLimitBucket
from tacticfoundry.db.models.base import utc_now

BUCKET_TYPE_IP = "ip"
BUCKET_TYPE_ACCOUNT = "account"
BUCKET_TYPE_IP_ACCOUNT = "ip_account"

# Lock acquisition order: IP, account, combined — consistent across all
# code paths to prevent deadlocks.
_BUCKET_ORDER = (
    BUCKET_TYPE_IP,
    BUCKET_TYPE_ACCOUNT,
    BUCKET_TYPE_IP_ACCOUNT,
)


def _normalize_ip(client_ip: str | None) -> str:
    """Normalize a client IP address for bucket key computation."""
    return (client_ip or "unknown").strip().lower()


def _normalize_account(account_identifier: str) -> str:
    """Normalize an account identifier (username/email) for bucket key computation."""
    return account_identifier.strip().lower()


def _hash_identifier(rate_limit_key: str, identifier: str) -> str:
    """Keyed-hash a bucket identifier before storage.

    Uses HMAC-SHA256 with the dedicated RATE_LIMIT_KEY.
    Avoids storing raw IP addresses or usernames unnecessarily.
    """
    key = rate_limit_key.encode("utf-8")
    return hmac.new(key, identifier.encode("utf-8"), hashlib.sha256).hexdigest()


def _bucket_key(bucket_type: str, identifier_hash: str) -> str:
    """Build a unique bucket key from type and hashed identifier."""
    return f"{bucket_type}:{identifier_hash}"


def _now() -> datetime:
    return utc_now()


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


def _upsert_bucket_in_txn(
    db: Session,
    bucket_key: str,
    bucket_type: str,
    now: datetime,
    increment: bool = True,
) -> RateLimitBucket | None:
    """Atomically upsert a rate-limit bucket row within an open transaction.

    Uses SELECT ... FOR UPDATE for concurrency safety across workers.
    Assumes the caller holds an open transaction and will commit/rollback.
    Returns the bucket row after the operation, or None if the bucket
    is currently blocked and should not be incremented.

    The INSERT ... ON CONFLICT path obeys the same rules as the existing-row
    path: never clear a future blocked_until, never increment an actively
    blocked bucket, never extend an active lockout, and preserve window_start
    during an active attempt window. Reset window_start only when the previous
    window has actually expired.
    """
    existing = (
        db.query(RateLimitBucket)
        .filter(RateLimitBucket.bucket_key == bucket_key)
        .with_for_update()
        .first()
    )

    if existing is not None:
        # Already blocked — do not increment, do not extend block
        if existing.blocked_until is not None and existing.blocked_until > now:
            return None
        # Window expired — reset
        if (
            existing.window_start
            + timedelta(seconds=settings.login_rate_limit_window_seconds)
            < now
        ):
            existing.attempt_count = 1 if increment else 0
            existing.window_start = now
            existing.blocked_until = None
            return existing
        # Within window, not blocked — increment below
    else:
        # No existing row — create via INSERT ... ON CONFLICT for atomicity.
        # Multiple workers can reach this path simultaneously. The conflict
        # update must obey lockout and fixed-window rules.
        from sqlalchemy import and_, case
        from sqlalchemy.dialects.postgresql import insert

        window_expired = (
            RateLimitBucket.window_start
            + timedelta(seconds=settings.login_rate_limit_window_seconds)
            < now
        )
        is_blocked = and_(
            RateLimitBucket.blocked_until.isnot(None),
            RateLimitBucket.blocked_until > now,
        )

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
                    attempt_count=case(
                        (is_blocked, RateLimitBucket.attempt_count),
                        (window_expired, 1 if increment else 0),
                        else_=RateLimitBucket.attempt_count + (1 if increment else 0),
                    ),
                    window_start=case(
                        (is_blocked, RateLimitBucket.window_start),
                        (window_expired, now),
                        else_=RateLimitBucket.window_start,
                    ),
                    blocked_until=case(
                        (is_blocked, RateLimitBucket.blocked_until),
                        (window_expired, None),
                        else_=RateLimitBucket.blocked_until,
                    ),
                ),
            )
            .returning(RateLimitBucket)
        )
        result = db.execute(stmt)
        row = result.fetchone()
        if row is None:
            return None
        bucket = row[0]

        # Defensive: if the bucket is blocked after upsert, signal rollback.
        if bucket.blocked_until is not None and bucket.blocked_until > now:
            return None

        return bucket

    # Increment attempt count in memory; committed by caller
    existing.attempt_count += 1 if increment else 0
    return existing


def is_rate_limited(
    client_ip: str | None,
    normalized_account_identifier: str,
) -> bool:
    """Return True if the client IP or account is currently rate-limited.

    Checks all three buckets independently:
    - IP bucket
    - Account bucket
    - Combined IP+account bucket

    Any blocked bucket results in rate limiting.

    Uses a read-only session with FOR UPDATE locks for consistency
    with concurrent writers.
    """
    db = SessionLocal()
    try:
        now = _now()

        ip_hash = _hash_identifier(settings.rate_limit_key, _normalize_ip(client_ip))
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(normalized_account_identifier)
        )
        combined_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip(client_ip) + _normalize_account(normalized_account_identifier),
        )

        for bucket_type, ident_hash in (
            (BUCKET_TYPE_IP, ip_hash),
            (BUCKET_TYPE_ACCOUNT, account_hash),
            (BUCKET_TYPE_IP_ACCOUNT, combined_hash),
        ):
            bkey = _bucket_key(bucket_type, ident_hash)
            bucket = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .with_for_update()
                .first()
            )
            if _is_bucket_blocked(bucket, now):
                return True

        return False
    finally:
        db.close()


def record_failed_login(
    client_ip: str | None,
    normalized_account_identifier: str,
) -> datetime | None:
    """Record a failed login attempt.

    Increments all three buckets (IP, account, combined) atomically
    within a single database transaction. Returns the blocked_until
    timestamp if the identifier is now blocked, None otherwise.

    If any bucket is already actively blocked, no bucket's attempt
    count is incremented, no window_start is changed, and no
    blocked_until is extended. The existing blocked_until of the most
    restrictive bucket is returned for Retry-After calculation.

    Does not extend an existing block. If any bucket update fails,
    the entire transaction is rolled back — no partial bucket updates.
    """
    db = SessionLocal()
    try:
        now = _now()

        ip_hash = _hash_identifier(settings.rate_limit_key, _normalize_ip(client_ip))
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(normalized_account_identifier)
        )
        combined_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip(client_ip) + _normalize_account(normalized_account_identifier),
        )

        bucket_specs = (
            (BUCKET_TYPE_IP, ip_hash),
            (BUCKET_TYPE_ACCOUNT, account_hash),
            (BUCKET_TYPE_IP_ACCOUNT, combined_hash),
        )

        any_blocked = False
        max_blocked_until = None
        newly_blocked = None

        # Process buckets in consistent lock order to prevent deadlocks.
        for bucket_type, ident_hash in bucket_specs:
            bkey = _bucket_key(bucket_type, ident_hash)
            bucket = _upsert_bucket_in_txn(db, bkey, bucket_type, now, increment=True)

            if bucket is None:
                # Bucket is actively blocked — read existing blocked_until.
                existing = (
                    db.query(RateLimitBucket)
                    .filter(RateLimitBucket.bucket_key == bkey)
                    .first()
                )
                if (
                    existing is not None
                    and existing.blocked_until is not None
                    and existing.blocked_until > now
                ):
                    any_blocked = True
                    if (
                        max_blocked_until is None
                        or existing.blocked_until > max_blocked_until
                    ):
                        max_blocked_until = existing.blocked_until
                continue

            # Check if this increment crossed the threshold
            if bucket.attempt_count >= settings.login_rate_limit_attempts:
                block_until = now + timedelta(
                    seconds=settings.login_rate_limit_block_seconds
                )
                bucket.blocked_until = block_until
                if newly_blocked is None or block_until > newly_blocked:
                    newly_blocked = block_until

        if any_blocked:
            # Roll back all increments — we must not modify any bucket
            # when any applicable bucket is already blocked.
            db.rollback()
            return max_blocked_until

        db.commit()
        return newly_blocked
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def clear_rate_limit(normalized_account_identifier: str) -> None:
    """Clear rate-limit state for an account identifier.

    Called on successful authentication. Clears only the account bucket
    for the given account. IP-wide protection is preserved (other
    accounts sharing the same IP retain their IP bucket state).
    Combined buckets expire naturally via their window TTL and are not
    explicitly cleared here because the IP is not known at call time.
    """
    db = SessionLocal()
    try:
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(normalized_account_identifier)
        )
        account_bkey = _bucket_key(BUCKET_TYPE_ACCOUNT, account_hash)
        db.query(RateLimitBucket).filter(
            RateLimitBucket.bucket_key == account_bkey
        ).delete()
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_max_blocked_until(
    client_ip: str | None,
    normalized_account_identifier: str,
) -> datetime | None:
    """Return the max blocked_until across all buckets, or None if not blocked.

    Read-only — does not modify any rate-limit state. Used to compute
    an accurate Retry-After value for already-blocked requests.
    """
    db = SessionLocal()
    try:
        now = _now()
        max_blocked = None

        ip_hash = _hash_identifier(settings.rate_limit_key, _normalize_ip(client_ip))
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(normalized_account_identifier)
        )
        combined_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip(client_ip) + _normalize_account(normalized_account_identifier),
        )

        for ident_hash in (ip_hash, account_hash, combined_hash):
            bkey = _bucket_key("", ident_hash)  # bucket_type not needed for lookup
            # Look up each bucket type separately
            for bucket_type in (BUCKET_TYPE_IP, BUCKET_TYPE_ACCOUNT,
                                BUCKET_TYPE_IP_ACCOUNT):
                bkey_t = _bucket_key(bucket_type, ident_hash)
                bucket = (
                    db.query(RateLimitBucket)
                    .filter(RateLimitBucket.bucket_key == bkey_t)
                    .first()
                )
                if (
                    bucket is not None
                    and bucket.blocked_until is not None
                    and bucket.blocked_until > now
                ):
                    if max_blocked is None or bucket.blocked_until > max_blocked:
                        max_blocked = bucket.blocked_until

        return max_blocked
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
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
