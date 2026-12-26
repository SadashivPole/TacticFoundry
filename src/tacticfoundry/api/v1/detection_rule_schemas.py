"""Pydantic request/response schemas for detection rule API.

All sensitive inputs are submitted in validated request bodies — never
URL query parameters.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

# --- Reusable constrained string types ---
RuleIdStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
NameStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
SourceStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]
StatusStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]
SeverityStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]


class DetectionRuleCreate(BaseModel):
    """Request to create a new detection rule."""

    rule_id: RuleIdStr = Field(
        description="Unique rule identifier (e.g., 'T1059.003', 'sigma_windows_ps_base64')"
    )
    name: NameStr = Field(description="Human-readable rule name")
    description: str | None = Field(default=None, description="Rule description")
    author: str | None = Field(default=None, description="Rule author", max_length=255)
    source: SourceStr = Field(
        default="native",
        description="Rule source: 'sigma', 'native', 'manual'",
    )
    status: StatusStr = Field(
        default="draft",
        description="Rule status: 'draft', 'active', 'disabled', 'deprecated'",
    )
    mitre_tactic: str | None = Field(default=None, description="MITRE ATT&CK tactic", max_length=100)
    mitre_technique: str | None = Field(default=None, description="MITRE ATT&CK technique", max_length=100)
    mitre_technique_sub: str | None = Field(default=None, description="MITRE ATT&CK sub-technique", max_length=100)
    detection: dict[str, Any] = Field(description="Detection logic (Sigma YAML or native JSON schema)")
    references: list[str] | None = Field(default=None, description="Related detection content references")
    tags: list[str] | None = Field(default=None, description="Tags for categorization and filtering")
    false_positive_rate: float | None = Field(
        default=None,
        description="False positive rate estimate (0.0 to 1.0)",
        ge=0.0,
        le=1.0,
    )
    severity: SeverityStr | None = Field(default=None, description="Severity: 'low', 'medium', 'high', 'critical'")
    owner_id: UUID | None = Field(default=None, description="Owner user ID")
    is_enabled: bool = Field(default=True, description="Whether the rule is enabled for evaluation")
    schedule: str | None = Field(default=None, description="Evaluation schedule (cron expression or interval)", max_length=100)


class DetectionRuleUpdate(BaseModel):
    """Request to update an existing detection rule."""

    name: NameStr | None = Field(default=None, description="Human-readable rule name")
    description: str | None = Field(default=None, description="Rule description")
    author: str | None = Field(default=None, description="Rule author", max_length=255)
    source: SourceStr | None = Field(default=None, description="Rule source")
    status: StatusStr | None = Field(default=None, description="Rule status")
    mitre_tactic: str | None = Field(default=None, description="MITRE ATT&CK tactic", max_length=100)
    mitre_technique: str | None = Field(default=None, description="MITRE ATT&CK technique", max_length=100)
    mitre_technique_sub: str | None = Field(default=None, description="MITRE ATT&CK sub-technique", max_length=100)
    detection: dict[str, Any] | None = Field(default=None, description="Detection logic")
    references: list[str] | None = Field(default=None, description="Related detection content references")
    tags: list[str] | None = Field(default=None, description="Tags for categorization and filtering")
    false_positive_rate: float | None = Field(
        default=None,
        description="False positive rate estimate (0.0 to 1.0)",
        ge=0.0,
        le=1.0,
    )
    severity: SeverityStr | None = Field(default=None, description="Severity")
    owner_id: UUID | None = Field(default=None, description="Owner user ID")
    is_enabled: bool | None = Field(default=None, description="Whether the rule is enabled")
    schedule: str | None = Field(default=None, description="Evaluation schedule", max_length=100)


class DetectionRuleResponse(BaseModel):
    """Full detection rule response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    rule_id: str

    @field_validator("id", mode="before")
    @classmethod
    def _id_to_str(cls, v):
        return str(v)
    name: str
    description: str | None
    author: str | None
    source: str
    status: str
    mitre_tactic: str | None
    mitre_technique: str | None
    mitre_technique_sub: str | None
    detection: dict[str, Any]
    references: list[str] | None
    tags: list[str] | None
    false_positive_rate: float | None
    severity: str | None
    owner_id: UUID | None
    is_enabled: bool
    schedule: str | None
    last_evaluated_at: datetime | None
    fire_count: int
    created_at: datetime
    updated_at: datetime


class DetectionRuleListResponse(BaseModel):
    """Paginated list of detection rules."""

    rules: list[DetectionRuleResponse]
    total: int
    limit: int
    offset: int
