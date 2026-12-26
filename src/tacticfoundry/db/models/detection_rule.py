"""Detection rule model.

Implements Module C: Detection-as-Code CI/CD — Detection rule management.

Detection rules are authored as declarative YAML (Sigma format or native
TacticFoundry schema) and stored in the database with metadata for
versioning, enabled/disabled state, and MITRE ATT&CK mapping.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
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


class DetectionRule(Base, TimestampMixin, UUIDMixin):
    """A detection rule authored for detection engineering.

    Rules can be written in Sigma format or TacticFoundry's native
    detection schema. Each rule has a unique rule_id, a status
    (draft, active, disabled, deprecated), and optional MITRE ATT&CK
    tactic/technique mapping.
    """

    __tablename__ = "detection_rules"

    # Unique rule identifier (e.g., "T1059.003", "sigma_windows_ps_base64")
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)

    # Human-readable rule name
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)

    # Rule description
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Rule author
    author: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Rule source: "sigma", "native", "manual"
    source: Mapped[str] = mapped_column(String(50), nullable=False, default="native", index=True)

    # Rule status: draft, active, disabled, deprecated
    status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="draft", index=True
    )

    # MITRE ATT&CK tactic (e.g., "execution", "persistence")
    mitre_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)

    # MITRE ATT&CK technique (e.g., "T1059", "Command and Scripting Interpreter")
    mitre_technique: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)

    # MITRE ATT&CK technique sub-technique (e.g., "T1059.003")
    mitre_technique_sub: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)

    # Detection logic (Sigma YAML or native JSON schema)
    detection: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)

    # Related detection content references
    references: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)

    # Tags for categorization and filtering
    tags: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)

    # False positive rate estimate (0.0 to 1.0)
    false_positive_rate: Mapped[float | None] = mapped_column(nullable=True)

    # Severity: low, medium, high, critical
    severity: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)

    # Owner (user who created the rule)
    owner_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True, index=True
    )

    # Whether the rule is enabled for evaluation
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, index=True
    )

    # Evaluation schedule (cron expression or interval)
    schedule: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # Last evaluation timestamp
    last_evaluated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Number of times the rule has fired
    fire_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (
        Index("ix_detection_rules_status_enabled", "status", "is_enabled"),
        Index("ix_detection_rules_mitre", "mitre_tactic", "mitre_technique"),
        Index("ix_detection_rules_severity", "severity"),
    )
