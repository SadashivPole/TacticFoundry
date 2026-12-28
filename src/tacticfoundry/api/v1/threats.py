"""Threat indicator CRUD API routes (Module K: Threat Intelligence).

Endpoints:
- POST /api/v1/threat-indicators — create a threat indicator
- GET /api/v1/threat-indicators — list threat indicators with filtering
- GET /api/v1/threat-indicators/{indicator_id} — get a single threat indicator
- PUT /api/v1/threat-indicators/{indicator_id} — update a threat indicator
- DELETE /api/v1/threat-indicators/{indicator_id} — delete a threat indicator

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.threat_schemas import (
    ThreatIndicatorCreate,
    ThreatIndicatorListResponse,
    ThreatIndicatorResponse,
    ThreatIndicatorUpdate,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models.threat_indicator import ThreatIndicator

router = APIRouter(prefix="/threat-indicators", tags=["threat-indicators"])


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=ThreatIndicatorResponse,
)
def create_threat_indicator(
    request: ThreatIndicatorCreate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create a new threat indicator."""

    existing = db.execute(
        select(ThreatIndicator).where(
            ThreatIndicator.indicator_type == request.indicator_type,
            ThreatIndicator.value == request.value,
        )
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Threat indicator '{request.indicator_type}:{request.value}' already exists",
        )

    indicator = ThreatIndicator(
        indicator_type=request.indicator_type,
        value=request.value,
        confidence=request.confidence,
        source=request.source,
        first_seen_at=request.first_seen_at,
        last_seen_at=request.last_seen_at,
        expired_at=request.expired_at,
        active=request.active,
        metadata=request.metadata or {},
    )
    db.add(indicator)
    db.commit()
    db.refresh(indicator)

    return ThreatIndicatorResponse.model_validate(indicator)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=ThreatIndicatorListResponse,
)
def list_threat_indicators(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    indicator_type: str | None = Query(None, description="Filter by indicator type"),
    source: str | None = Query(None, description="Filter by source"),
    active: bool | None = Query(None, description="Filter by active state"),
):
    """List threat indicators with optional filtering."""

    query = select(ThreatIndicator)

    if indicator_type:
        query = query.where(ThreatIndicator.indicator_type == indicator_type)
    if source:
        query = query.where(ThreatIndicator.source == source)
    if active is not None:
        query = query.where(ThreatIndicator.active == active)

    total = (
        db.execute(select(ThreatIndicator.id).select_from(query.subquery())).scalar()
        or 0
    )

    query = query.offset(offset).limit(limit)
    indicators = db.execute(query).scalars().all()

    return ThreatIndicatorListResponse(
        indicators=[ThreatIndicatorResponse.model_validate(i) for i in indicators],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{indicator_id}",
    status_code=status.HTTP_200_OK,
    response_model=ThreatIndicatorResponse,
)
def get_threat_indicator(
    indicator_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single threat indicator by ID."""

    indicator = db.execute(
        select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
    ).scalar_one_or_none()
    if not indicator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat indicator with ID '{indicator_id}' not found",
        )
    return ThreatIndicatorResponse.model_validate(indicator)


@router.put(
    "/{indicator_id}",
    status_code=status.HTTP_200_OK,
    response_model=ThreatIndicatorResponse,
)
def update_threat_indicator(
    indicator_id: str,
    request: ThreatIndicatorUpdate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Update an existing threat indicator. Only provided fields are updated."""

    indicator = db.execute(
        select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
    ).scalar_one_or_none()
    if not indicator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat indicator with ID '{indicator_id}' not found",
        )

    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(indicator, field, value)

    db.commit()
    db.refresh(indicator)

    return ThreatIndicatorResponse.model_validate(indicator)


@router.delete(
    "/{indicator_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_threat_indicator(
    indicator_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Delete a threat indicator by ID."""

    indicator = db.execute(
        select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
    ).scalar_one_or_none()
    if not indicator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat indicator with ID '{indicator_id}' not found",
        )

    db.delete(indicator)
    db.commit()

    return None
