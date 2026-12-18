"""Rate-limit bucket model.

Tracks failed authentication attempts in separate buckets:
- Per source IP
- Per normalized account identifier
- Optional combined IP/account bucket

Bucket identifiers are keyed-hashed before storage to avoid storing
raw sensitive identifiers unnecessarily.

Uses atomic PostgreSQL operations for concurrency safety across
multiple application workers.
"""

from __future__ import annotations

from datetime import datetime
import uuid

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from tacticfoundry.db.models.base import Base, TimestampMixin, utc_now


class RateLimitBucket(Base, TimestampMixin):
    __tablename__ = "rate_limit_buckets"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Keyed-hash of the bucket identifier (e.g., HMAC-SHA256 of IP+pepper)
    bucket_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True, unique=True)
    # Bucket type: "ip", "account", or "ip_account"
    bucket_type: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    blocked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        # One row per bucket key; upsert on new attempts within window
    )
