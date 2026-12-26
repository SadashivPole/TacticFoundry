"""Event ingestion API routes.

Endpoints:
- POST /api/v1/events — ingest a single event
- POST /api/v1/events/batch — ingest multiple events
- GET /api/v1/events/{event_id} — get a single event
- GET /api/v1/events — list events with filtering
- POST /api/v1/events/mappings — create/update event mapping
- GET /api/v1/events/outbox — list outbox entries

All sensitive inputs are submitted in validated request bodies — never
URL query parameters.

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.event_schemas import (
    EventBatchIngestRequest,
    EventBatchIngestResponse,
    EventIngestRequest,
    EventIngestResponse,
    EventMappingRequest,
    EventMappingResponse,
    EventResponse,
    NormalizationResponse,
    OutboxPublishResponse,
    OutboxResponse,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models import Event, EventMapping, Outbox
from tacticfoundry.db.models.base import utc_now
from tacticfoundry.ingest.normalizer import NormalizationService
from tacticfoundry.ingest.outbox_consumer import OutboxPublisher

router = APIRouter(prefix="/events", tags=["events"])


@router.post(
    "",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=EventIngestResponse,
)
def ingest_event(
    request: EventIngestRequest,
    db: DBSession,
    current_user: CurrentUser,
):
    """Ingest a single security event.

    Accepts raw event data and stores it with OCSF-aligned typed columns.
    Normalization is performed asynchronously — the event is initially
    stored with normalization_status='pending'.
    """
    event = Event(
        source=request.source,
        source_event_id=request.source_event_id,
        data=request.data,
        ingested_by=request.ingested_by or str(current_user.id),
        normalization_status="pending",
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    return EventIngestResponse(
        status="accepted",
        event_id=str(event.id),
        normalization_status=event.normalization_status,
    )


@router.post(
    "/batch",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=EventBatchIngestResponse,
)
def ingest_events_batch(
    request: EventBatchIngestRequest,
    db: DBSession,
    current_user: CurrentUser,
):
    """Ingest multiple security events in a single request.

    All events are ingested in a single database transaction. If any event
    fails validation, the entire batch is rejected.
    """
    ingested_by = str(current_user.id)
    event_ids = []

    for event_req in request.events:
        event = Event(
            source=event_req.source,
            source_event_id=event_req.source_event_id,
            data=event_req.data,
            ingested_by=ingested_by,
            normalization_status="pending",
        )
        db.add(event)
        db.flush()  # Get the ID without committing
        event_ids.append(str(event.id))

    db.commit()

    return EventBatchIngestResponse(
        status="accepted",
        accepted=len(event_ids),
        rejected=0,
        event_ids=event_ids,
    )


@router.post(
    "/normalize",
    status_code=status.HTTP_200_OK,
    response_model=NormalizationResponse,
)
def normalize_pending_events(
    db: DBSession,
    current_user: CurrentUser,
    limit: int = 100,
):
    """Normalize all pending events using registered source mappings.

    Applies field mappings and MITRE ATT&CK enrichment to events with
    normalization_status='pending'. Returns counts of normalized, failed,
    and skipped events.
    """
    service = NormalizationService(db)
    counts = service.normalize_pending_events(limit=limit)

    return NormalizationResponse(
        status="completed",
        normalized=counts["normalized"],
        failed=counts["failed"],
        skipped=counts["skipped"],
    )


@router.post(
    "/outbox/publish",
    status_code=status.HTTP_200_OK,
    response_model=OutboxPublishResponse,
)
def publish_outbox(
    db: DBSession,
    current_user: CurrentUser,
    limit: int = 100,
):
    """Publish due outbox entries to their destinations.

    Processes pending outbox entries whose next_retry_at has passed.
    Implements exponential backoff retry logic with dead-lettering
    after MAX_ATTEMPTS failures.
    """
    publisher = OutboxPublisher(db)
    counts = publisher.publish_due(limit=limit)

    return OutboxPublishResponse(
        status="completed",
        published=counts["published"],
        failed=counts["failed"],
        retried=counts["retried"],
        dead_lettered=counts["dead_lettered"],
    )


@router.get(
    "/{event_id}",
    status_code=status.HTTP_200_OK,
    response_model=EventResponse,
)
def get_event(
    event_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single event by ID."""
    try:
        from uuid import UUID as UUIDType
        event_uuid = UUIDType(event_id)
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid event ID format",
        )

    event = db.get(Event, event_uuid)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found",
        )

    return _event_to_response(event)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
)
def list_events(
    db: DBSession,
    current_user: CurrentUser,
    source: Annotated[str | None, Query(description="Filter by source")] = None,
    normalization_status: Annotated[str | None, Query(description="Filter by normalization status")] = None,
    limit: Annotated[int, Query(description="Max results", ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(description="Offset for pagination", ge=0)] = 0,
):
    """List events with optional filtering."""
    stmt = select(Event)

    if source:
        stmt = stmt.where(Event.source == source)
    if normalization_status:
        stmt = stmt.where(Event.normalization_status == normalization_status)

    stmt = stmt.offset(offset).limit(limit).order_by(Event.ingested_at.desc())
    events = db.execute(stmt).scalars().all()

    return {
        "events": [_event_to_response(e) for e in events],
        "limit": limit,
        "offset": offset,
        "count": len(events),
    }


@router.post(
    "/mappings",
    status_code=status.HTTP_201_CREATED,
    response_model=EventMappingResponse,
)
def create_event_mapping(
    request: EventMappingRequest,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create or update an event normalization mapping.

    Mappings define how events from a specific source are normalized
    to OCSF format.
    """
    existing = db.execute(
        select(EventMapping).where(EventMapping.source == request.source)
    ).scalar_one_or_none()

    if existing:
        existing.mapping_data = request.mapping_data
        existing.source_version = request.source_version
        existing.is_active = request.is_active
        existing.mapping_version += 1
        db.commit()
        db.refresh(existing)
        mapping = existing
    else:
        mapping = EventMapping(
            source=request.source,
            source_version=request.source_version,
            mapping_data=request.mapping_data,
            is_active=request.is_active,
        )
        db.add(mapping)
        db.commit()
        db.refresh(mapping)

    return EventMappingResponse(
        source=mapping.source,
        source_version=mapping.source_version,
        mapping_version=mapping.mapping_version,
        mapping_data=mapping.mapping_data,
        is_active=mapping.is_active,
        created_at=mapping.created_at,
        updated_at=mapping.updated_at,
    )


@router.get(
    "/outbox",
    status_code=status.HTTP_200_OK,
)
def list_outbox(
    db: DBSession,
    current_user: CurrentUser,
    status_filter: Annotated[str | None, Query(description="Filter by outbox status")] = None,
    destination: Annotated[str | None, Query(description="Filter by destination")] = None,
    limit: Annotated[int, Query(description="Max results", ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(description="Offset for pagination", ge=0)] = 0,
):
    """List outbox entries for durable event publishing."""
    stmt = select(Outbox)

    if status_filter:
        stmt = stmt.where(Outbox.status == status_filter)
    if destination:
        stmt = stmt.where(Outbox.destination == destination)

    stmt = stmt.offset(offset).limit(limit).order_by(Outbox.created_at.desc())
    entries = db.execute(stmt).scalars().all()

    return {
        "entries": [
            OutboxResponse(
                id=str(e.id),
                event_id=e.event_id,
                destination=e.destination,
                status=e.status,
                attempts=e.attempts,
                last_error=e.last_error,
                next_retry_at=e.next_retry_at,
                created_at=e.created_at,
                updated_at=e.updated_at,
            )
            for e in entries
        ],
        "limit": limit,
        "offset": offset,
        "count": len(entries),
    }


def _event_to_response(event: Event) -> EventResponse:
    """Convert an Event model to an EventResponse schema."""
    return EventResponse(
        id=str(event.id),
        source=event.source,
        source_event_id=event.source_event_id,
        event_type_id=event.event_type_id,
        event_type_name=event.event_type_name,
        category_uid=event.category_uid,
        category_name=event.category_name,
        class_uid=event.class_uid,
        class_name=event.class_name,
        severity_id=event.severity_id,
        severity_name=event.severity_name,
        activity_id=event.activity_id,
        activity_name=event.activity_name,
        event_time=event.event_time,
        normalization_status=event.normalization_status,
        actor_user_id=event.actor_user_id,
        actor_username=event.actor_username,
        observer_name=event.observer_name,
        observer_version=event.observer_version,
        ingested_at=event.ingested_at,
        ingested_by=event.ingested_by,
        created_at=event.created_at,
        updated_at=event.updated_at,
        data=event.data,
        normalized_data=event.normalized_data,
    )
