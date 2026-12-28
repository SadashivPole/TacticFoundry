"""Module L: AI-Assisted Investigation.

AI-generated investigation suggestions stored for analyst review.
The actual LLM integration is pluggable; this module stores the
suggestions and their lifecycle (pending → accepted/rejected).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tacticfoundry.db.models.base import Base, TimestampMixin, UUIDMixin, utc_now


class AISuggestion(Base, TimestampMixin, UUIDMixin):
    """An AI-generated investigation suggestion for an incident or alert."""

    __tablename__ = "ai_suggestions"

    # Incident this suggestion relates to
    incident_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    # Alert this suggestion relates to (optional)
    alert_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    # Type of suggestion: triage, enrichment, containment, etc.
    suggestion_type: Mapped[str] = mapped_column(
        String(100), nullable=False, index=True
    )

    # AI-generated content (summary, recommended actions, etc.)
    content: Mapped[str] = mapped_column(Text, nullable=False)

    # Confidence score (0.0 to 1.0)
    confidence: Mapped[float] = mapped_column(nullable=False, default=0.5)

    # Status: pending, accepted, rejected
    status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="pending", index=True
    )

    # Arbitrary metadata (model name, token count, prompt, etc.)
    meta_data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Relationships
    incident = relationship("Incident", lazy="selectin")
    alert = relationship("Alert", lazy="selectin")

    __table_args__ = (
        Index("ix_ai_suggestions_status", "status"),
        Index("ix_ai_suggestions_incident_status", "incident_id", "status"),
    )
