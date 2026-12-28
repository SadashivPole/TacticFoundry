"""Playbook CRUD API routes (Module I: Security Response Playbook Engine).

Endpoints:
- POST /api/v1/playbooks — create a playbook
- GET /api/v1/playbooks — list playbooks with filtering
- GET /api/v1/playbooks/{playbook_id} — get a single playbook
- PUT /api/v1/playbooks/{playbook_id} — update a playbook
- DELETE /api/v1/playbooks/{playbook_id} — delete a playbook

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.playbook_schemas import (
    PlaybookCreate,
    PlaybookListResponse,
    PlaybookResponse,
    PlaybookUpdate,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models.playbook import Playbook

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=PlaybookResponse,
)
def create_playbook(
    request: PlaybookCreate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create a new playbook."""

    playbook = Playbook(
        title=request.title,
        description=request.description,
        steps=request.steps,
        enabled=request.enabled,
    )
    db.add(playbook)
    db.commit()
    db.refresh(playbook)

    return PlaybookResponse.model_validate(playbook)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=PlaybookListResponse,
)
def list_playbooks(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    enabled: bool | None = Query(None, description="Filter by enabled state"),
):
    """List playbooks with optional filtering."""

    query = select(Playbook)

    if enabled is not None:
        query = query.where(Playbook.enabled == enabled)

    total = db.execute(select(Playbook.id).select_from(query.subquery())).scalar() or 0

    query = query.offset(offset).limit(limit)
    playbooks = db.execute(query).scalars().all()

    return PlaybookListResponse(
        playbooks=[PlaybookResponse.model_validate(p) for p in playbooks],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{playbook_id}",
    status_code=status.HTTP_200_OK,
    response_model=PlaybookResponse,
)
def get_playbook(
    playbook_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single playbook by ID."""

    playbook = db.execute(
        select(Playbook).where(Playbook.id == playbook_id)
    ).scalar_one_or_none()
    if not playbook:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook with ID '{playbook_id}' not found",
        )
    return PlaybookResponse.model_validate(playbook)


@router.put(
    "/{playbook_id}",
    status_code=status.HTTP_200_OK,
    response_model=PlaybookResponse,
)
def update_playbook(
    playbook_id: str,
    request: PlaybookUpdate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Update an existing playbook. Only provided fields are updated."""

    playbook = db.execute(
        select(Playbook).where(Playbook.id == playbook_id)
    ).scalar_one_or_none()
    if not playbook:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook with ID '{playbook_id}' not found",
        )

    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(playbook, field, value)

    db.commit()
    db.refresh(playbook)

    return PlaybookResponse.model_validate(playbook)


@router.delete(
    "/{playbook_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_playbook(
    playbook_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Delete a playbook by ID."""

    playbook = db.execute(
        select(Playbook).where(Playbook.id == playbook_id)
    ).scalar_one_or_none()
    if not playbook:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Playbook with ID '{playbook_id}' not found",
        )

    db.delete(playbook)
    db.commit()

    return None
