"""Response action CRUD API routes (Module J: Controlled Response Automation).

Endpoints:
- POST /api/v1/response-actions — create a response action
- GET /api/v1/response-actions — list response actions with filtering
- GET /api/v1/response-actions/{action_id} — get a single response action
- PUT /api/v1/response-actions/{action_id} — update a response action
- DELETE /api/v1/response-actions/{action_id} — delete a response action

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.response_schemas import (
    ResponseActionCreate,
    ResponseActionListResponse,
    ResponseActionResponse,
    ResponseActionUpdate,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models.response_action import ResponseAction

router = APIRouter(prefix="/response-actions", tags=["response-actions"])


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=ResponseActionResponse,
)
def create_response_action(
    request: ResponseActionCreate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create a new response action (pending approval)."""

    action = ResponseAction(
        incident_id=request.incident_id,
        action_type=request.action_type,
        parameters=request.parameters,
        status=request.status or "pending",
    )
    db.add(action)
    db.commit()
    db.refresh(action)

    return ResponseActionResponse.model_validate(action)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=ResponseActionListResponse,
)
def list_response_actions(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: str | None = Query(None, description="Filter by action status"),
    action_type: str | None = Query(None, description="Filter by action type"),
    incident_id: str | None = Query(None, description="Filter by incident ID"),
):
    """List response actions with optional filtering."""

    query = select(ResponseAction)

    if status:
        query = query.where(ResponseAction.status == status)
    if action_type:
        query = query.where(ResponseAction.action_type == action_type)
    if incident_id:
        query = query.where(ResponseAction.incident_id == incident_id)

    total = (
        db.execute(select(ResponseAction.id).select_from(query.subquery())).scalar()
        or 0
    )

    query = query.offset(offset).limit(limit)
    actions = db.execute(query).scalars().all()

    return ResponseActionListResponse(
        actions=[ResponseActionResponse.model_validate(a) for a in actions],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{action_id}",
    status_code=status.HTTP_200_OK,
    response_model=ResponseActionResponse,
)
def get_response_action(
    action_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single response action by ID."""

    action = db.execute(
        select(ResponseAction).where(ResponseAction.id == action_id)
    ).scalar_one_or_none()
    if not action:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Response action with ID '{action_id}' not found",
        )
    return ResponseActionResponse.model_validate(action)


@router.put(
    "/{action_id}",
    status_code=status.HTTP_200_OK,
    response_model=ResponseActionResponse,
)
def update_response_action(
    action_id: str,
    request: ResponseActionUpdate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Update an existing response action. Only provided fields are updated."""

    action = db.execute(
        select(ResponseAction).where(ResponseAction.id == action_id)
    ).scalar_one_or_none()
    if not action:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Response action with ID '{action_id}' not found",
        )

    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(action, field, value)

    db.commit()
    db.refresh(action)

    return ResponseActionResponse.model_validate(action)


@router.delete(
    "/{action_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_response_action(
    action_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Delete a response action by ID."""

    action = db.execute(
        select(ResponseAction).where(ResponseAction.id == action_id)
    ).scalar_one_or_none()
    if not action:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Response action with ID '{action_id}' not found",
        )

    db.delete(action)
    db.commit()

    return None
