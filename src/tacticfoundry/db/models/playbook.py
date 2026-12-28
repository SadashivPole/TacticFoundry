"""Module I: Security Response Playbook Engine.

Declarative investigation playbooks — a playbook is an ordered list of
investigation/response steps that can be executed against an incident.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import Boolean, DateTime, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tacticfoundry.db.models.base import Base, TimestampMixin, UUIDMixin, utc_now


class Playbook(Base, TimestampMixin, UUIDMixin):
    """A declarative security response playbook.

    Steps are stored as JSON — each step is a dict with an action type and
    parameters. Playbooks are executed against incidents by Module J.
    """

    __tablename__ = "playbooks"

    title: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Ordered list of step dicts, e.g. [{"action": "enrich_ip", "params": {...}}]
    steps: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    __table_args__ = (Index("ix_playbooks_enabled", "enabled"),)
