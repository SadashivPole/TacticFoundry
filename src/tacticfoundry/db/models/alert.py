"""Module H: Alert & Incident Management.

Alerts are raised when detection rules fire against ingested events.
Incidents group related alerts for investigation and response.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tacticfoundry.db.models.base import Base, TimestampMixin, UUIDMixin, utc_now


class Alert(Base, TimestampMixin, UUIDMixin):
    """An alert raised when a detection rule fires against event data.

    Alerts are immutable facts — once created they are updated only to
    change investigation status (acknowledge, resolve, mark false positive).
    """

    __tablename__ = "alerts"

    # Human-readable alert title
    title: Mapped[str] = mapped_column(String(255), nullable=False, index=True)

    # Alert description
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Severity: low, medium, high, critical
    severity: Mapped[str] = mapped_column(String(50), nullable=False, index=True)

    # Alert status: new, acknowledged, resolved, closed, false_positive
    status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="new", index=True
    )

    # Source of the alert: detection_rule, manual, siem
    source: Mapped[str] = mapped_column(String(50), nullable=False, index=True)

    # Optional FK to the detection rule that triggered this alert
    source_rule_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("detection_rules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Optional FK to the event that triggered this alert
    source_event_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("events.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Time the underlying condition was first observed
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    # Time the underlying condition was last observed
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    # Number of times the same condition was observed (dedup count)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    # Investigation fields
    acknowledged_by: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    resolved_by: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Optional incident this alert belongs to
    incident_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Arbitrary metadata (tags, MITRE mapping, SIEM alert IDs, etc.)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Relationships
    detection_rule = relationship("DetectionRule", lazy="selectin")
    event = relationship("Event", lazy="selectin")
    incident = relationship("Incident", lazy="selectin", back_populates="alerts")

    __table_args__ = (
        Index("ix_alerts_status_severity", "status", "severity"),
        Index("ix_alerts_source_rule", "source", "source_rule_id"),
    )


class Incident(Base, TimestampMixin, UUIDMixin):
    """An incident grouping one or more related alerts for investigation.

    Incidents track the investigation lifecycle from open to closed.
    """

    __tablename__ = "incidents"

    # Human-readable incident title
    title: Mapped[str] = mapped_column(String(255), nullable=False, index=True)

    # Incident description
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Severity: low, medium, high, critical
    severity: Mapped[str] = mapped_column(String(50), nullable=False, index=True)

    # Incident status: open, investigating, resolved, closed
    status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="open", index=True
    )

    # Optional analyst assigned to the incident
    assigned_to: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True, index=True
    )

    # Time the incident was opened
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    # Time the incident was closed
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Arbitrary metadata
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Relationships
    alerts = relationship("Alert", lazy="selectin", back_populates="incident")
