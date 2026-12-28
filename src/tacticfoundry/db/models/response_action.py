"""Module J: Controlled Response Automation.

Response actions are approval-gated operations executed against incidents
(e.g., block IP, isolate host, disable user). Each action tracks its
lifecycle from request → approval → execution → result.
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


class ResponseAction(Base, TimestampMixin, UUIDMixin):
    """A controlled response action tied to an incident.

    Lifecycle: pending → approved → executed (or failed).
    Execution requires approval; approved_by and executed_at are set
    by the approval/execution steps respectively.
    """

    __tablename__ = "response_actions"

    # Incident this action responds to
    incident_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Type of response action: block_ip, isolate_host, disable_user, etc.
    action_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)

    # Action parameters (target IP, host ID, user ID, etc.)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Current lifecycle status
    status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="pending", index=True
    )

    # User who approved the action
    approved_by: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # When the action was executed
    executed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Execution result / output
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    # Error message if execution failed
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Relationship
    incident = relationship("Incident", lazy="selectin")

    __table_args__ = (
        Index("ix_response_actions_status", "status"),
        Index("ix_response_actions_incident_status", "incident_id", "status"),
    )
