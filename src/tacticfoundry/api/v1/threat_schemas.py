"""Pydantic schemas for Module K: Threat Intelligence."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

IndicatorTypeStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]
SourceStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class ThreatIndicatorBase(BaseModel):
    """Shared threat indicator fields."""

    indicator_type: IndicatorTypeStr = Field(
        description="Indicator type: 'ip', 'domain', 'hash', 'url', 'email', etc."
    )
    value: str = Field(
        description="Indicator value (e.g., '1.2.3.4', 'evil.com', 'sha256:...')",
        min_length=1,
        max_length=512,
    )
    confidence: int = Field(
        default=50, ge=0, le=100, description="Confidence score (0-100)"
    )
    source: SourceStr = Field(description="Source of the intelligence")
    first_seen_at: datetime | None = Field(default=None, description="First observation time")
    last_seen_at: datetime | None = Field(default=None, description="Last observation time")
    expired_at: datetime | None = Field(default=None, description="Expiration time")
    active: bool = Field(default=True, description="Whether the indicator is active")
    metadata: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class ThreatIndicatorCreate(ThreatIndicatorBase):
    """Request to create a new threat indicator."""


class ThreatIndicatorUpdate(BaseModel):
    """Request to update an existing threat indicator."""

    indicator_type: IndicatorTypeStr | None = Field(default=None, description="Indicator type")
    value: str | None = Field(default=None, description="Indicator value", min_length=1, max_length=512)
    confidence: int | None = Field(default=None, ge=0, le=100, description="Confidence score")
    source: SourceStr | None = Field(default=None, description="Source")
    first_seen_at: datetime | None = Field(default=None, description="First observation time")
    last_seen_at: datetime | None = Field(default=None, description="Last observation time")
    expired_at: datetime | None = Field(default=None, description="Expiration time")
    active: bool | None = Field(default=None, description="Whether the indicator is active")
    metadata: dict[str, Any] | None = Field(default=None, description="Arbitrary metadata")


class ThreatIndicatorResponse(BaseModel):
    """Full threat indicator response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    indicator_type: str
    value: str
    confidence: int
    source: str
    first_seen_at: datetime
    last_seen_at: datetime
    expired_at: datetime | None
    active: bool
    metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    @field_validator("id", mode="before")
    @classmethod
    def _id_to_str(cls, v):
        return str(v)


class ThreatIndicatorListResponse(BaseModel):
    """Paginated list of threat indicators."""

    indicators: list[ThreatIndicatorResponse]
    total: int
    limit: int
    offset: int
