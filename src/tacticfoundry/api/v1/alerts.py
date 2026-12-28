"""Alert & Incident CRUD API routes.

Endpoints:
- POST /api/v1/alerts — create an alert
- GET /api/v1/alerts — list alerts with filtering
- GET /api/v1/alerts/{alert_id} — get a single alert
- PUT /api/v1/alerts/{alert_id} — update an alert
- DELETE /api/v1/alerts/{alert_id} — delete an alert
- POST /api/v1/incidents — create an incident
- GET /api/v1/incidents — list incidents with filtering
- GET /api/v1/incidents/{incident_id} — get a single incident
- PUT /api/v1/incidents/{incident_id} — update an incident
- DELETE /api/v1/incidents/{incident_id} — delete an incident

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.alert_schemas import (
    AlertCreate,
    AlertListResponse,
    AlertResponse,
    AlertUpdate,
    IncidentCreate,
    IncidentListResponse,
    IncidentResponse,
    IncidentUpdate,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models import Alert, Incident

router = APIRouter(prefix="/alerts", tags=["alerts"])


# ── Alert endpoints ──────────────────────────────────────────────────────


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=AlertResponse,
)
def create_alert(
    request: AlertCreate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create a new alert."""

    alert = Alert(
        title=request.title,
        description=request.description,
        severity=request.severity,
        status=request.status or "new",
        source=request.source or "manual",
        source_rule_id=request.source_rule_id,
        source_event_id=request.source_event_id,
        first_seen_at=request.first_seen_at or utc_now(),
        last_seen_at=request.last_seen_at or utc_now(),
        count=request.count or 1,
        data=request.data or {},
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    return AlertResponse.model_validate(alert)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=AlertListResponse,
)
def list_alerts(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: str | None = Query(None, description="Filter by alert status"),
    severity: str | None = Query(None, description="Filter by severity"),
    source: str | None = Query(None, description="Filter by source"),
):
    """List alerts with optional filtering."""

    query = select(Alert)

    if status:
        query = query.where(Alert.status == status)
    if severity:
        query = query.where(Alert.severity == severity)
    if source:
        query = query.where(Alert.source == source)

    total = db.execute(select(Alert.id).select_from(query.subquery())).scalar() or 0

    query = query.offset(offset).limit(limit)
    alerts = db.execute(query).scalars().all()

    return AlertListResponse(
        alerts=[AlertResponse.model_validate(a) for a in alerts],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{alert_id}",
    status_code=status.HTTP_200_OK,
    response_model=AlertResponse,
)
def get_alert(
    alert_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single alert by ID."""

    alert = db.execute(
        select(Alert).where(Alert.id == alert_id)
    ).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert with ID '{alert_id}' not found",
        )
    return AlertResponse.model_validate(alert)


@router.put(
    "/{alert_id}",
    status_code=status.HTTP_200_OK,
    response_model=AlertResponse,
)
def update_alert(
    alert_id: str,
    request: AlertUpdate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Update an existing alert. Only provided fields are updated."""

    alert = db.execute(
        select(Alert).where(Alert.id == alert_id)
    ).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert with ID '{alert_id}' not found",
        )

    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(alert, field, value)

    db.commit()
    db.refresh(alert)

    return AlertResponse.model_validate(alert)


@router.delete(
    "/{alert_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_alert(
    alert_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Delete an alert by ID."""

    alert = db.execute(
        select(Alert).where(Alert.id == alert_id)
    ).scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert with ID '{alert_id}' not found",
        )

    db.delete(alert)
    db.commit()

    return None


# ── Incident endpoints ───────────────────────────────────────────────────


incident_router = APIRouter(prefix="/incidents", tags=["incidents"])


@incident_router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=IncidentResponse,
)
def create_incident(
    request: IncidentCreate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create a new incident."""

    incident = Incident(
        title=request.title,
        description=request.description,
        severity=request.severity,
        status=request.status or "open",
        assigned_to=request.assigned_to,
        data=request.data or {},
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    return IncidentResponse.model_validate(incident)


@incident_router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=IncidentListResponse,
)
def list_incidents(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: str | None = Query(None, description="Filter by incident status"),
    severity: str | None = Query(None, description="Filter by severity"),
):
    """List incidents with optional filtering."""

    query = select(Incident)

    if status:
        query = query.where(Incident.status == status)
    if severity:
        query = query.where(Incident.severity == severity)

    total = db.execute(select(Incident.id).select_from(query.subquery())).scalar() or 0

    query = query.offset(offset).limit(limit)
    incidents = db.execute(query).scalars().all()

    return IncidentListResponse(
        incidents=[IncidentResponse.model_validate(i) for i in incidents],
        total=total,
        limit=limit,
        offset=offset,
    )


@incident_router.get(
    "/{incident_id}",
    status_code=status.HTTP_200_OK,
    response_model=IncidentResponse,
)
def get_incident(
    incident_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single incident by ID."""

    incident = db.execute(
        select(Incident).where(Incident.id == incident_id)
    ).scalar_one_or_none()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID '{incident_id}' not found",
        )
    return IncidentResponse.model_validate(incident)


@incident_router.put(
    "/{incident_id}",
    status_code=status.HTTP_200_OK,
    response_model=IncidentResponse,
)
def update_incident(
    incident_id: str,
    request: IncidentUpdate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Update an existing incident. Only provided fields are updated."""

    incident = db.execute(
        select(Incident).where(Incident.id == incident_id)
    ).scalar_one_or_none()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID '{incident_id}' not found",
        )

    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(incident, field, value)

    db.commit()
    db.refresh(incident)

    return IncidentResponse.model_validate(incident)


@incident_router.delete(
    "/{incident_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_incident(
    incident_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Delete an incident by ID."""

    incident = db.execute(
        select(Incident).where(Incident.id == incident_id)
    ).scalar_one_or_none()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID '{incident_id}' not found",
        )

    db.delete(incident)
    db.commit()

    return None


# Import utc_now at module level for default timestamps
from tacticfoundry.db.models.base import utc_now  # noqa: E402
