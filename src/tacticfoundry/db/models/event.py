"""OCSF-aligned event ingestion models.

Implements Module E: Telemetry Ingestion & Normalization.
Events are stored as raw JSON with OCSF-aligned typed columns for querying.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    Index,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from tacticfoundry.db.models.base import Base, TimestampMixin, UUIDMixin, utc_now


class Event(Base, TimestampMixin, UUIDMixin):
    """OCSF-aligned ingested security event.

    Stores raw event JSON in `data` column with OCSF-aligned typed columns
    for efficient querying. Immutable after insert — events are append-only.
    """

    __tablename__ = "events"

    # OCSF core fields
    event_type_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    event_type_name: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    category_uid: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    category_name: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    class_uid: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    class_name: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    severity_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    severity_name: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)
    activity_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    activity_name: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)

    # Event time (when the event occurred, not when ingested)
    event_time: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    # Source identifier (e.g., "splunk", "sentinel", "qualys", "manual")
    source: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)

    # Source-specific identifier for deduplication
    source_event_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)

    # Raw event data as JSON (OCSF or source schema)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)

    # Normalized OCSF event data (after normalization step)
    normalized_data: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )

    # Normalization status: pending / normalized / failed
    normalization_status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="pending", index=True
    )

    # Actor (user/identity associated with the event)
    actor_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True, index=True
    )
    actor_username: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Observer (the system that collected/detected the event)
    observer_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    observer_version: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # Ingestion metadata
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    ingested_by: Mapped[str | None] = mapped_column(String(255), nullable=True)

    __table_args__ = (
        Index("ix_events_source_event_time", "source", "event_time"),
        Index("ix_events_normalization_status", "normalization_status"),
    )


class EventMapping(Base, TimestampMixin, UUIDMixin):
    """Normalization mapping from a source event schema to OCSF.

    Defines how events from a specific source are mapped to OCSF fields.
    Used by the normalization layer to convert raw events to OCSF format.
    """

    __tablename__ = "event_mappings"

    source: Mapped[str] = mapped_column(String(100), nullable=False, index=True, unique=True)
    source_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    mapping_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    mapping_data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    is_active: Mapped[bool] = mapped_column(nullable=False, default=True)

    __table_args__ = (
        Index("ix_event_mappings_source_active", "source", "is_active"),
    )


class Outbox(Base, TimestampMixin, UUIDMixin):
    """Durable outbox for publishing events to downstream systems.

    Events are written to the outbox in the same transaction as the event
    itself, ensuring atomicity. A separate consumer publishes outbox
    entries to external systems (SIEM connectors, etc.) with retry logic.
    """

    __tablename__ = "outbox"

    event_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    destination: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="pending", index=True
    )  # pending / published / failed / dead_letter
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    next_retry_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    __table_args__ = (
        Index("ix_outbox_status_next_retry", "status", "next_retry_at"),
    )
