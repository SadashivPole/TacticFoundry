"""Pydantic schemas for Module L: AI-Assisted Investigation."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

SuggestionTypeStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
StatusStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]


class AISuggestionBase(BaseModel):
    """Shared AI suggestion fields."""

    incident_id: UUID | None = Field(default=None, description="Incident this suggestion relates to")
    alert_id: UUID | None = Field(default=None, description="Alert this suggestion relates to")
    suggestion_type: SuggestionTypeStr = Field(
        description="Suggestion type: 'triage', 'enrichment', 'containment', etc."
    )
    content: str = Field(description="AI-generated content", min_length=1)
    confidence: float = Field(
        default=0.5, ge=0.0, le=1.0, description="Confidence score (0.0 to 1.0)"
    )
    status: StatusStr | None = Field(
        default=None, description="Status: 'pending', 'accepted', 'rejected'"
    )
    metadata: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class AISuggestionCreate(AISuggestionBase):
    """Request to create a new AI suggestion."""


class AISuggestionUpdate(BaseModel):
    """Request to update an existing AI suggestion."""

    incident_id: UUID | None = Field(default=None, description="Incident this suggestion relates to")
    alert_id: UUID | None = Field(default=None, description="Alert this suggestion relates to")
    suggestion_type: SuggestionTypeStr | None = Field(default=None, description="Suggestion type")
    content: str | None = Field(default=None, description="AI-generated content", min_length=1)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0, description="Confidence score")
    status: StatusStr | None = Field(default=None, description="Status")
    metadata: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class AISuggestionResponse(BaseModel):
    """Full AI suggestion response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str | None
    alert_id: str | None
    suggestion_type: str
    content: str
    confidence: float
    status: str
    metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    @field_validator("id", "incident_id", "alert_id", mode="before")
    @classmethod
    def _uuid_to_str(cls, v):
        return str(v)


class AISuggestionListResponse(BaseModel):
    """Paginated list of AI suggestions."""

    suggestions: list[AISuggestionResponse]
    total: int
    limit: int
    offset: int
