"""Pydantic request/response schemas for Alert & Incident API.

All sensitive inputs are submitted in validated request bodies — never
URL query parameters.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

# --- Reusable constrained string types ---
AlertTitleStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
SeverityStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]
StatusStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]
SourceStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]


class AlertBase(BaseModel):
    """Shared alert fields."""

    title: AlertTitleStr = Field(description="Human-readable alert title")
    description: str | None = Field(default=None, description="Alert description")
    severity: SeverityStr = Field(description="Severity: 'low', 'medium', 'high', 'critical'")
    status: StatusStr | None = Field(
        default=None, description="Status: 'new', 'acknowledged', 'resolved', 'closed', 'false_positive'"
    )
    source: SourceStr | None = Field(default=None, description="Source: 'detection_rule', 'manual', 'siem'")
    source_rule_id: UUID | None = Field(default=None, description="Source detection rule ID")
    source_event_id: UUID | None = Field(default=None, description="Source event ID")
    first_seen_at: datetime | None = Field(default=None, description="First observation time")
    last_seen_at: datetime | None = Field(default=None, description="Last observation time")
    count: int | None = Field(default=None, ge=1, description="Deduplication count")
    data: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class AlertCreate(AlertBase):
    """Request to create a new alert."""


class AlertUpdate(BaseModel):
    """Request to update an existing alert."""

    title: AlertTitleStr | None = Field(default=None, description="Human-readable alert title")
    description: str | None = Field(default=None, description="Alert description")
    severity: SeverityStr | None = Field(default=None, description="Severity")
    status: StatusStr | None = Field(default=None, description="Alert status")
    source: SourceStr | None = Field(default=None, description="Source")
    source_rule_id: UUID | None = Field(default=None, description="Source detection rule ID")
    source_event_id: UUID | None = Field(default=None, description="Source event ID")
    first_seen_at: datetime | None = Field(default=None, description="First observation time")
    last_seen_at: datetime | None = Field(default=None, description="Last observation time")
    count: int | None = Field(default=None, ge=1, description="Deduplication count")
    acknowledged_by: UUID | None = Field(default=None, description="User who acknowledged the alert")
    acknowledged_at: datetime | None = Field(default=None, description="Acknowledgment time")
    resolved_by: UUID | None = Field(default=None, description="User who resolved the alert")
    resolved_at: datetime | None = Field(default=None, description="Resolution time")
    incident_id: UUID | None = Field(default=None, description="Incident this alert belongs to")
    data: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class AlertResponse(BaseModel):
    """Full alert response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    description: str | None = Field(default=None, description="Alert description")
    severity: str
    status: str
    source: str
    source_rule_id: UUID | None = Field(default=None, description="Source detection rule ID")
    source_event_id: UUID | None = Field(default=None, description="Source event ID")
    first_seen_at: datetime
    last_seen_at: datetime
    count: int
    acknowledged_by: UUID | None = Field(default=None, description="User who acknowledged the alert")
    acknowledged_at: datetime | None = Field(default=None, description="Acknowledgment time")
    resolved_by: UUID | None = Field(default=None, description="User who resolved the alert")
    resolved_at: datetime | None = Field(default=None, description="Resolution time")
    incident_id: UUID | None = Field(default=None, description="Incident this alert belongs to")
    data: dict[str, Any] = Field(default_factory=dict, description="Arbitrary metadata")
    created_at: datetime
    updated_at: datetime


class AlertListResponse(BaseModel):
    """Paginated list of alerts."""

    alerts: list[AlertResponse]
    total: int
    limit: int
    offset: int


class IncidentBase(BaseModel):
    """Shared incident fields."""

    title: AlertTitleStr = Field(description="Human-readable incident title")
    description: str | None = Field(default=None, description="Incident description")
    severity: SeverityStr = Field(description="Severity: 'low', 'medium', 'high', 'critical'")
    status: StatusStr | None = Field(
        default=None, description="Status: 'open', 'investigating', 'resolved', 'closed'"
    )
    assigned_to: UUID | None = Field(default=None, description="Assigned analyst user ID")
    data: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class IncidentCreate(IncidentBase):
    """Request to create a new incident."""


class IncidentUpdate(BaseModel):
    """Request to update an existing incident."""

    title: AlertTitleStr | None = Field(default=None, description="Human-readable incident title")
    description: str | None = Field(default=None, description="Incident description")
    severity: SeverityStr | None = Field(default=None, description="Severity")
    status: StatusStr | None = Field(default=None, description="Incident status")
    assigned_to: UUID | None = Field(default=None, description="Assigned analyst user ID")
    opened_at: datetime | None = Field(default=None, description="Opened time")
    closed_at: datetime | None = Field(default=None, description="Closed time")
    data: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class IncidentResponse(BaseModel):
    """Full incident response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    description: str | None = Field(default=None, description="Incident description")
    severity: str
    status: str
    assigned_to: UUID | None = Field(default=None, description="Assigned analyst user ID")
    opened_at: datetime
    closed_at: datetime | None = Field(default=None, description="Closed time")
    data: dict[str, Any] = Field(default_factory=dict, description="Arbitrary metadata")
    created_at: datetime
    updated_at: datetime


class IncidentListResponse(BaseModel):
    """Paginated list of incidents."""

    incidents: list[IncidentResponse]
    total: int
    limit: int
    offset: int
