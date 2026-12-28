"""AI suggestion CRUD API routes (Module L: AI-Assisted Investigation).

Endpoints:
- POST /api/v1/ai-suggestions — create an AI suggestion
- GET /api/v1/ai-suggestions — list AI suggestions with filtering
- GET /api/v1/ai-suggestions/{suggestion_id} — get a single AI suggestion
- PUT /api/v1/ai-suggestions/{suggestion_id} — update an AI suggestion
- DELETE /api/v1/ai-suggestions/{suggestion_id} — delete an AI suggestion

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.ai_schemas import (
    AISuggestionCreate,
    AISuggestionListResponse,
    AISuggestionResponse,
    AISuggestionUpdate,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models.ai_suggestion import AISuggestion

router = APIRouter(prefix="/ai-suggestions", tags=["ai-suggestions"])


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=AISuggestionResponse,
)
def create_ai_suggestion(
    request: AISuggestionCreate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create a new AI investigation suggestion."""

    suggestion = AISuggestion(
        incident_id=request.incident_id,
        alert_id=request.alert_id,
        suggestion_type=request.suggestion_type,
        content=request.content,
        confidence=request.confidence,
        status=request.status or "pending",
        metadata=request.metadata or {},
    )
    db.add(suggestion)
    db.commit()
    db.refresh(suggestion)

    return AISuggestionResponse.model_validate(suggestion)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=AISuggestionListResponse,
)
def list_ai_suggestions(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: str | None = Query(None, description="Filter by suggestion status"),
    suggestion_type: str | None = Query(None, description="Filter by suggestion type"),
    incident_id: str | None = Query(None, description="Filter by incident ID"),
):
    """List AI suggestions with optional filtering."""

    query = select(AISuggestion)

    if status:
        query = query.where(AISuggestion.status == status)
    if suggestion_type:
        query = query.where(AISuggestion.suggestion_type == suggestion_type)
    if incident_id:
        query = query.where(AISuggestion.incident_id == incident_id)

    total = (
        db.execute(select(AISuggestion.id).select_from(query.subquery())).scalar()
        or 0
    )

    query = query.offset(offset).limit(limit)
    suggestions = db.execute(query).scalars().all()

    return AISuggestionListResponse(
        suggestions=[AISuggestionResponse.model_validate(s) for s in suggestions],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{suggestion_id}",
    status_code=status.HTTP_200_OK,
    response_model=AISuggestionResponse,
)
def get_ai_suggestion(
    suggestion_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single AI suggestion by ID."""

    suggestion = db.execute(
        select(AISuggestion).where(AISuggestion.id == suggestion_id)
    ).scalar_one_or_none()
    if not suggestion:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AI suggestion with ID '{suggestion_id}' not found",
        )
    return AISuggestionResponse.model_validate(suggestion)


@router.put(
    "/{suggestion_id}",
    status_code=status.HTTP_200_OK,
    response_model=AISuggestionResponse,
)
def update_ai_suggestion(
    suggestion_id: str,
    request: AISuggestionUpdate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Update an existing AI suggestion. Only provided fields are updated."""

    suggestion = db.execute(
        select(AISuggestion).where(AISuggestion.id == suggestion_id)
    ).scalar_one_or_none()
    if not suggestion:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AI suggestion with ID '{suggestion_id}' not found",
        )

    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(suggestion, field, value)

    db.commit()
    db.refresh(suggestion)

    return AISuggestionResponse.model_validate(suggestion)


@router.delete(
    "/{suggestion_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_ai_suggestion(
    suggestion_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Delete an AI suggestion by ID."""

    suggestion = db.execute(
        select(AISuggestion).where(AISuggestion.id == suggestion_id)
    ).scalar_one_or_none()
    if not suggestion:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AI suggestion with ID '{suggestion_id}' not found",
        )

    db.delete(suggestion)
    db.commit()

    return None
