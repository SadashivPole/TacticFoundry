"""Module K: Threat Intelligence.

Threat indicators (IOCs) — IP addresses, domains, file hashes, URLs — with
confidence scores and source attribution. Used to match against ingested
events for detection enrichment.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    DateTime,
    Index,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from tacticfoundry.db.models.base import Base, TimestampMixin, UUIDMixin, utc_now


class ThreatIndicator(Base, TimestampMixin, UUIDMixin):
    """A threat indicator (IOC) from a threat intelligence feed."""

    __tablename__ = "threat_indicators"

    # Indicator type: ip, domain, hash, url, email, etc.
    indicator_type: Mapped[str] = mapped_column(
        String(50), nullable=False, index=True
    )

    # The indicator value (e.g., "1.2.3.4", "evil.com", "sha256:...")
    value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)

    # Confidence score (0-100)
    confidence: Mapped[int] = mapped_column(nullable=False, default=50)

    # Source of the intelligence (e.g., "internal", "alienvault", "abuse.ch")
    source: Mapped[str] = mapped_column(String(100), nullable=False, index=True)

    # First time this indicator was observed
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    # Last time this indicator was observed
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    # Optional expiration time — after this, the indicator is stale
    expired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Whether the indicator is currently active
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    # Arbitrary metadata (tags, MITRE mapping, reference URLs, etc.)
    meta_data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    __table_args__ = (
        Index("ix_threat_indicators_type_value", "indicator_type", "value", unique=True),
        Index("ix_threat_indicators_active", "active"),
    )
