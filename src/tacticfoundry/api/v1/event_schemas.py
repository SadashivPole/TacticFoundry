"""Pydantic request/response schemas for event ingestion API.

All sensitive inputs are submitted in validated request bodies — never
URL query parameters.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, Field, StringConstraints


# --- Reusable constrained string types ---
SourceStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
ActorUsernameStr = Annotated[str | None, StringConstraints(strip_whitespace=True, max_length=255)]


class EventIngestRequest(BaseModel):
    """Single event ingestion request.

    Accepts raw event data in OCSF or source-specific schema. The `data`
    field contains the full event payload; `source` identifies the
    originating system for normalization mapping lookup.
    """

    source: SourceStr = Field(
        description="Source system identifier (e.g., 'splunk', 'sentinel', 'qualys', 'manual')"
    )
    source_event_id: str | None = Field(
        default=None,
        description="Source-specific event identifier for deduplication",
        max_length=255,
    )
    data: dict[str, Any] = Field(
        description="Raw event data in source or OCSF schema"
    )
    ingested_by: str | None = Field(
        default=None,
        description="Identifier of the user or system that ingested the event",
        max_length=255,
    )


class EventIngestResponse(BaseModel):
    """Response for a single event ingestion."""

    status: str
    event_id: str = Field(description="UUID of the ingested event")
    normalization_status: str = Field(description="Normalization status: pending / normalized / failed")


class EventBatchIngestRequest(BaseModel):
    """Batch event ingestion request."""

    events: list[EventIngestRequest] = Field(
        description="List of events to ingest", min_length=1, max_length=1000
    )


class EventBatchIngestResponse(BaseModel):
    """Response for batch event ingestion."""

    status: str
    accepted: int = Field(description="Number of events accepted")
    rejected: int = Field(description="Number of events rejected")
    event_ids: list[str] = Field(description="UUIDs of accepted events")


class EventResponse(BaseModel):
    """Full event response."""

    id: str
    source: str
    source_event_id: str | None
    event_type_id: int | None
    event_type_name: str | None
    category_uid: int | None
    category_name: str | None
    class_uid: int | None
    class_name: str | None
    severity_id: int | None
    severity_name: str | None
    activity_id: int | None
    activity_name: str | None
    event_time: datetime | None
    normalization_status: str
    actor_user_id: UUID | None
    actor_username: str | None
    observer_name: str | None
    observer_version: str | None
    ingested_at: datetime
    ingested_by: str | None
    created_at: datetime
    updated_at: datetime
    data: dict[str, Any] | None = None
    normalized_data: dict[str, Any] | None = None


class EventMappingRequest(BaseModel):
    """Request to create or update an event mapping."""

    source: SourceStr = Field(description="Source system identifier")
    source_version: str | None = Field(default=None, description="Source schema version")
    mapping_data: dict[str, Any] = Field(
        description="Mapping from source fields to OCSF fields"
    )
    is_active: bool = Field(default=True, description="Whether the mapping is active")


class EventMappingResponse(BaseModel):
    """Response for event mapping."""

    source: str
    source_version: str | None
    mapping_version: int
    mapping_data: dict[str, Any]
    is_active: bool
    created_at: datetime
    updated_at: datetime


class OutboxResponse(BaseModel):
    """Response for outbox entry."""

    id: str
    event_id: UUID
    destination: str
    status: str
    attempts: int
    last_error: str | None = None
    next_retry_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class NormalizationResponse(BaseModel):
    """Response for event normalization."""

    status: str
    normalized: int = Field(description="Number of events normalized")
    failed: int = Field(description="Number of events that failed normalization")
    skipped: int = Field(description="Number of events skipped (no mapping)")


class OutboxPublishResponse(BaseModel):
    """Response for outbox publishing."""

    status: str
    published: int = Field(description="Number of entries published")
    failed: int = Field(description="Number of entries that failed publishing")
    retried: int = Field(description="Number of entries scheduled for retry")
    dead_lettered: int = Field(description="Number of entries dead-lettered")
