"""Detection rule CRUD API routes.

Endpoints:
- POST /api/v1/detection-rules — create a detection rule
- GET /api/v1/detection-rules — list detection rules with filtering
- GET /api/v1/detection-rules/{rule_id} — get a single detection rule
- PUT /api/v1/detection-rules/{rule_id} — update a detection rule
- DELETE /api/v1/detection-rules/{rule_id} — delete a detection rule

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.detection_rule_schemas import (
    DetectionRuleCreate,
    DetectionRuleListResponse,
    DetectionRuleResponse,
    DetectionRuleUpdate,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models import DetectionRule

router = APIRouter(prefix="/detection-rules", tags=["detection-rules"])


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=DetectionRuleResponse,
)
def create_detection_rule(
    request: DetectionRuleCreate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Create a new detection rule.

    Creates a detection rule with the specified rule_id, name, and detection
    logic. The rule is stored in the database and can be enabled/disabled
    for evaluation.
    """
    # Check for duplicate rule_id
    existing = db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == request.rule_id)
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Detection rule with rule_id '{request.rule_id}' already exists",
        )

    rule = DetectionRule(
        rule_id=request.rule_id,
        name=request.name,
        description=request.description,
        author=request.author,
        source=request.source,
        status=request.status,
        mitre_tactic=request.mitre_tactic,
        mitre_technique=request.mitre_technique,
        mitre_technique_sub=request.mitre_technique_sub,
        detection=request.detection,
        references=request.references,
        tags=request.tags,
        false_positive_rate=request.false_positive_rate,
        severity=request.severity,
        owner_id=request.owner_id or current_user.id,
        is_enabled=request.is_enabled,
        schedule=request.schedule,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    return DetectionRuleResponse.model_validate(rule)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=DetectionRuleListResponse,
)
def list_detection_rules(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: str | None = Query(None, description="Filter by rule status"),
    is_enabled: bool | None = Query(None, description="Filter by enabled state"),
    severity: str | None = Query(None, description="Filter by severity"),
    source: str | None = Query(None, description="Filter by rule source"),
    mitre_tactic: str | None = Query(None, description="Filter by MITRE tactic"),
):
    """List detection rules with optional filtering.

    Returns a paginated list of detection rules. Supports filtering by
    status, enabled state, severity, source, and MITRE tactic.
    """
    query = select(DetectionRule)

    if status:
        query = query.where(DetectionRule.status == status)
    if is_enabled is not None:
        query = query.where(DetectionRule.is_enabled == is_enabled)
    if severity:
        query = query.where(DetectionRule.severity == severity)
    if source:
        query = query.where(DetectionRule.source == source)
    if mitre_tactic:
        query = query.where(DetectionRule.mitre_tactic == mitre_tactic)

    # Get total count
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()

    # Apply pagination
    query = query.offset(offset).limit(limit)
    rules = db.execute(query).scalars().all()

    return DetectionRuleListResponse(
        rules=[DetectionRuleResponse.model_validate(r) for r in rules],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{rule_id}",
    status_code=status.HTTP_200_OK,
    response_model=DetectionRuleResponse,
)
def get_detection_rule(
    rule_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Get a single detection rule by rule_id."""
    rule = db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule with rule_id '{rule_id}' not found",
        )
    return DetectionRuleResponse.model_validate(rule)


@router.put(
    "/{rule_id}",
    status_code=status.HTTP_200_OK,
    response_model=DetectionRuleResponse,
)
def update_detection_rule(
    rule_id: str,
    request: DetectionRuleUpdate,
    db: DBSession,
    current_user: CurrentUser,
):
    """Update an existing detection rule.

    Only fields provided in the request body are updated. The rule_id
    cannot be changed.
    """
    rule = db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule with rule_id '{rule_id}' not found",
        )

    # Update only provided fields
    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(rule, field, value)

    db.commit()
    db.refresh(rule)

    return DetectionRuleResponse.model_validate(rule)


@router.delete(
    "/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_detection_rule(
    rule_id: str,
    db: DBSession,
    current_user: CurrentUser,
):
    """Delete a detection rule by rule_id."""
    rule = db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule with rule_id '{rule_id}' not found",
        )

    db.delete(rule)
    db.commit()

    return None


@router.post(
    "/{rule_id}/evaluate",
    status_code=status.HTTP_200_OK,
)
def evaluate_detection_rule(
    rule_id: str,
    body: dict,
    db: DBSession,
    current_user: CurrentUser,
):
    """Evaluate a detection rule against event data.

    Request body: { "data": { ...event data... } }

    Returns: { "rule_id": "...", "fired": true/false, "matched": true/false }
    """
    rule = db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule with rule_id '{rule_id}' not found",
        )

    event_data = body.get("data")
    if not isinstance(event_data, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must contain a 'data' object field",
        )

    from tacticfoundry.detection.evaluator import evaluate_rule
    from tacticfoundry.db.models.base import utc_now

    fired = evaluate_rule(rule.detection, event_data)

    # Update fire count if rule fired
    if fired:
        rule.fire_count = (rule.fire_count or 0) + 1
        rule.last_evaluated_at = utc_now()
        db.commit()

    return {
        "rule_id": rule.rule_id,
        "fired": fired,
        "matched": fired,
        "rule_name": rule.name,
        "severity": rule.severity,
    }
