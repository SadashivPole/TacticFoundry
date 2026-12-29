"""
Pydantic request/response schemas for the Module G correlation API.

All sensitive inputs are submitted in validated request bodies — never
URL query parameters.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from tacticfoundry.detection.correlation import MAX_RULES_PER_REQUEST, MAX_SEQUENCE_STEPS
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator


# --- Reusable constrained string types ---

CorrelationIdStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
NameStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
SeverityStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]
TacticStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class CorrelationStep(BaseModel):
    """A single step in a correlation sequence."""

    step_id: str = Field(description="Unique step identifier within the rule")
    match_conditions: dict[str, Any] | None = Field(
        default=None,
        description="Field-based match conditions (supports Sigma operators: contains, startswith, endswith, contains_all, contains_any)",
    )
    match_any: bool = Field(
        default=False,
        description="If True, any condition matches; else all conditions must match",
    )
    detection: dict[str, Any] | None = Field(
        default=None,
        description="Optional Sigma-style detection logic evaluated via the detection evaluator",
    )
    required: bool = Field(default=True, description="Whether this step is required for the sequence")


class CorrelationRuleCreate(BaseModel):
    """Request to create a new correlation rule.

    Unexpected fields (e.g. caller-supplied owner_id) are rejected with
    HTTP 422. Ownership is always assigned server-side from current_user.id.
    """

    model_config = ConfigDict(extra="forbid")

    rule_id: CorrelationIdStr = Field(description="Unique correlation rule identifier")
    name: NameStr = Field(description="Human-readable rule name")
    description: str | None = Field(default=None, description="Rule description")
    severity: SeverityStr = Field(default="medium", description="Severity: low, medium, high, critical")
    mitre_tactic: TacticStr | None = Field(default=None, description="MITRE ATT&CK tactic")
    mitre_technique: str | None = Field(default=None, description="MITRE ATT&CK technique", max_length=100)
    mitre_technique_sub: str | None = Field(default=None, description="MITRE ATT&CK sub-technique", max_length=100)
    timeframe_seconds: int = Field(
        default=300, ge=1, le=86400, description="Correlation time window in seconds"
    )
    max_events: int = Field(
        default=10000, ge=1, le=1000000, description="Maximum events to evaluate (protection against unbounded processing)"
    )
    group_by_fields: list[str] | None = Field(
        default=None,
        description="Event attributes to group by (e.g. actor_username, source_ip)",
    )
    sequence: list[CorrelationStep] = Field(
        description="Ordered sequence of correlation steps",
        max_length=MAX_SEQUENCE_STEPS,
    )
    match_any: bool = Field(default=False, description="If True, any step condition matches; else all must match")
    tags: list[str] | None = Field(default=None, description="Tags for categorization")
    references: list[str] | None = Field(default=None, description="Related detection content references")
    is_enabled: bool = Field(default=True, description="Whether the rule is active")

    @field_validator("sequence")
    @classmethod
    def _require_at_least_one_required_step(cls, v):
        """Ensure at least one step is required to avoid all-optional false positives."""
        if not v:
            raise ValueError("Sequence must contain at least one step")
        if not any(step.required for step in v):
            raise ValueError("Sequence must contain at least one required step")
        return v


class CorrelationRuleUpdate(BaseModel):
    """Request to update an existing correlation rule.

    Unexpected fields (e.g. caller-supplied owner_id) are rejected with
    HTTP 422 so protected fields cannot be submitted during updates.
    """

    model_config = ConfigDict(extra="forbid")

    name: NameStr | None = Field(default=None)
    description: str | None = Field(default=None)
    severity: SeverityStr | None = Field(default=None)
    mitre_tactic: TacticStr | None = Field(default=None)
    mitre_technique: str | None = Field(default=None, max_length=100)
    mitre_technique_sub: str | None = Field(default=None, max_length=100)
    timeframe_seconds: int | None = Field(default=None, ge=1, le=86400)
    max_events: int | None = Field(default=None, ge=1, le=1000000)
    group_by_fields: list[str] | None = Field(default=None)
    sequence: list[CorrelationStep] | None = Field(
        default=None, max_length=MAX_SEQUENCE_STEPS
    )
    match_any: bool | None = Field(default=None)
    tags: list[str] | None = Field(default=None)
    references: list[str] | None = Field(default=None)
    is_enabled: bool | None = Field(default=None)

    @field_validator("sequence")
    @classmethod
    def _require_at_least_one_required_step(cls, v):
        """Ensure at least one step is required when sequence is provided."""
        if v is None:
            return v
        if not v:
            raise ValueError("Sequence must contain at least one step")
        if not any(step.required for step in v):
            raise ValueError("Sequence must contain at least one required step")
        return v


class CorrelationRuleResponse(BaseModel):
    """Full correlation rule response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    rule_id: str
    name: str
    description: str | None
    severity: str
    mitre_tactic: str | None
    mitre_technique: str | None
    mitre_technique_sub: str | None
    timeframe_seconds: int
    max_events: int
    group_by_fields: list[str] | None
    sequence: list[dict[str, Any]]
    match_any: bool
    tags: list[str] | None
    references: list[str] | None
    owner_id: UUID | None
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


class CorrelationRuleListResponse(BaseModel):
    """Paginated list of correlation rules."""

    rules: list[CorrelationRuleResponse]
    total: int
    limit: int
    offset: int


class CorrelationEvaluateRequest(BaseModel):
    """Request to evaluate correlation rules against a set of events.

    The schema does not impose a max_length on events; the hard cap
    MAX_REQUEST_EVENTS is enforced in the endpoint via check_event_limits(),
    which returns HTTP 413 for requests exceeding the limit.
    """

    events: list[dict[str, Any]] = Field(
        description="List of event dicts to correlate",
    )
    rule_ids: list[str] | None = Field(
        default=None,
        description="Optional list of rule IDs to evaluate (all enabled rules if omitted)",
        max_length=MAX_RULES_PER_REQUEST,  # Schema-level cap aligned with MAX_RULES_PER_REQUEST
    )


class CorrelationEvaluateResult(BaseModel):
    """Result of evaluating a single correlation rule."""

    matched: bool
    correlation_id: str
    rule_id: str
    rule_name: str
    description: str | None
    severity: str
    mitre_tactic: str | None
    mitre_technique: str | None
    mitre_technique_sub: str | None
    matched_events: list[dict[str, Any]]
    evidence: dict[str, Any]
    event_count: int
    groups_evaluated: int
    truncated: bool


class CorrelationEvaluateResponse(BaseModel):
    """Response for correlation evaluation against multiple rules."""

    results: list[CorrelationEvaluateResult]
    total_rules: int
    matched_rules: int
    event_count: int


class CorrelationResultResponse(BaseModel):
    """Stored correlation result response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    correlation_rule_id: str
    rule_id: str
    matched: bool
    matched_events: list[dict[str, Any]] | None
    evidence: dict[str, Any] | None
    matched_at: datetime | None
    event_count: int
    groups_evaluated: int
    severity: str
    mitre_tactic: str | None
    mitre_technique: str | None
    created_at: datetime
    updated_at: datetime


class CorrelationResultListResponse(BaseModel):
    """Paginated list of stored correlation results."""

    results: list[CorrelationResultResponse]
    total: int
    limit: int
    offset: int
