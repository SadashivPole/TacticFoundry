"""
Module G: Detection & Correlation Engine — database models.

Stores correlation rules and correlation match results.
Correlation is detection-only: it produces evidence and matched-event
references but does not create alerts, incidents, or response actions
(those are Modules H, I, and J).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, Boolean
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from tacticfoundry.db.models.base import Base, TimestampMixin, UUIDMixin, utc_now


class CorrelationRule(Base, TimestampMixin, UUIDMixin):
    """Stored correlation rule definition.

    Defines an ordered event sequence to match within a configurable time
    window, grouped by common attributes, with severity and MITRE context.
    """

    __tablename__ = "correlation_rules"

    rule_id: Mapped[str] = mapped_column(
        String(255), nullable=False, unique=True, index=True
    )  # Human-readable rule identifier
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(50), nullable=False, default="medium")
    mitre_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    mitre_technique_sub: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # Correlation window (seconds)
    timeframe_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)

    # Protection against unbounded event processing
    max_events: Mapped[int] = mapped_column(Integer, nullable=False, default=10000)

    # Grouping fields (e.g. ["actor_username", "source_ip"])
    group_by_fields: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)

    # Ordered sequence of match steps (JSON)
    sequence: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)

    # If True, any condition in a step matches; else all must match
    match_any: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    tags: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    references: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)

    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    owner_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True, index=True
    )


class CorrelationResult(Base, TimestampMixin, UUIDMixin):
    """Stored correlation match result (evidence record).

    Records each time a correlation rule matches. Contains matched-event
    references and evaluation evidence. Append-only — results are never
    updated, only inserted.
    """

    __tablename__ = "correlation_results"

    correlation_rule_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("correlation_rules.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    matched: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Matched event references (list of event IDs and summaries)
    matched_events: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB, nullable=True)

    # Correlation evidence (window, groups, timestamps, etc.)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    matched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    groups_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    severity: Mapped[str] = mapped_column(String(50), nullable=False, default="medium")
    mitre_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)

