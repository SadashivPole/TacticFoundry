"""
Module G: Detection & Correlation Engine — API routes.

Endpoints:
- POST /api/v1/correlation/rules — create a correlation rule
- GET /api/v1/correlation/rules — list correlation rules
- GET /api/v1/correlation/rules/{rule_id} — get a single correlation rule
- PUT /api/v1/correlation/rules/{rule_id} — update a correlation rule
- DELETE /api/v1/correlation/rules/{rule_id} — delete a correlation rule
- POST /api/v1/correlation/evaluate — evaluate correlation rules against events
- GET /api/v1/correlation/results — list stored correlation results
- GET /api/v1/correlation/results/{result_id} — get a single correlation result

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests. Deny-by-default RBAC: correlation:read/create/update/delete.

This module performs detection and correlation only. It does NOT create
alerts, incidents, or execute response actions (Modules H, I, J).
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.correlation_schemas import (
    CorrelationEvaluateRequest,
    CorrelationEvaluateResponse,
    CorrelationEvaluateResult,
    CorrelationRuleCreate,
    CorrelationRuleListResponse,
    CorrelationRuleResponse,
    CorrelationRuleUpdate,
    CorrelationResultListResponse,
    CorrelationResultResponse,
)
from tacticfoundry.auth.dependencies import CurrentUser, require_permission
from tacticfoundry.db.models import CorrelationRule, CorrelationResult
from tacticfoundry.detection.correlation import (
    CorrelationRule as EngineRule,
    MAX_RULES_PER_REQUEST,
    check_event_limits,
    correlate_events,
)


router = APIRouter(prefix="/correlation", tags=["correlation"])


def _engine_rule_from_schema(rule_db: CorrelationRule) -> EngineRule:
    """Convert a DB CorrelationRule model to an engine CorrelationRule."""
    return EngineRule(
        correlation_id=rule_db.rule_id,
        name=rule_db.name,
        description=rule_db.description,
        sequence=rule_db.sequence or [],
        timeframe_seconds=rule_db.timeframe_seconds,
        max_events=rule_db.max_events,
        group_by_fields=rule_db.group_by_fields or [],
        severity=rule_db.severity,
        mitre_tactic=rule_db.mitre_tactic,
        mitre_technique=rule_db.mitre_technique,
        mitre_technique_sub=rule_db.mitre_technique_sub,
        tags=rule_db.tags or [],
        references=rule_db.references or [],
        is_enabled=rule_db.is_enabled,
        match_any=rule_db.match_any,
    )


def _rule_response(rule_db: CorrelationRule) -> CorrelationRuleResponse:
    return CorrelationRuleResponse(
        id=str(rule_db.id),
        rule_id=rule_db.rule_id,
        name=rule_db.name,
        description=rule_db.description,
        severity=rule_db.severity,
        mitre_tactic=rule_db.mitre_tactic,
        mitre_technique=rule_db.mitre_technique,
        mitre_technique_sub=rule_db.mitre_technique_sub,
        timeframe_seconds=rule_db.timeframe_seconds,
        max_events=rule_db.max_events,
        group_by_fields=rule_db.group_by_fields or [],
        sequence=rule_db.sequence or [],
        match_any=rule_db.match_any,
        tags=rule_db.tags or [],
        references=rule_db.references or [],
        owner_id=rule_db.owner_id,
        is_enabled=rule_db.is_enabled,
        created_at=rule_db.created_at,
        updated_at=rule_db.updated_at,
    )


def _result_response(result_db: CorrelationResult) -> CorrelationResultResponse:
    return CorrelationResultResponse(
        id=str(result_db.id),
        correlation_rule_id=str(result_db.correlation_rule_id),
        rule_id=result_db.rule_id,
        matched=result_db.matched,
        matched_events=result_db.matched_events or [],
        evidence=result_db.evidence or {},
        matched_at=result_db.matched_at,
        event_count=result_db.event_count,
        groups_evaluated=result_db.groups_evaluated,
        severity=result_db.severity,
        mitre_tactic=result_db.mitre_tactic,
        mitre_technique=result_db.mitre_technique,
        created_at=result_db.created_at,
        updated_at=result_db.updated_at,
    )


@router.post(
    "/rules",
    status_code=status.HTTP_201_CREATED,
    response_model=CorrelationRuleResponse,
)
def create_correlation_rule(
    request: CorrelationRuleCreate,
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:create"))],
):
    """Create a new correlation rule.

    Defines an ordered event sequence to match within a configurable time
    window, grouped by common attributes, with severity and MITRE context.
    """
    existing = db.execute(
        select(CorrelationRule).where(CorrelationRule.rule_id == request.rule_id)
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Correlation rule with rule_id '{request.rule_id}' already exists",
        )

    rule = CorrelationRule(
        rule_id=request.rule_id,
        name=request.name,
        description=request.description,
        severity=request.severity,
        mitre_tactic=request.mitre_tactic,
        mitre_technique=request.mitre_technique,
        mitre_technique_sub=request.mitre_technique_sub,
        timeframe_seconds=request.timeframe_seconds,
        max_events=request.max_events,
        group_by_fields=request.group_by_fields,
        sequence=[s.model_dump() for s in request.sequence],
        match_any=request.match_any,
        tags=request.tags,
        references=request.references,
        owner_id=current_user.id,
        is_enabled=request.is_enabled,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    return _rule_response(rule)


@router.get(
    "/rules",
    status_code=status.HTTP_200_OK,
    response_model=CorrelationRuleListResponse,
)
def list_correlation_rules(
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:read"))],
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    severity: str | None = Query(None, description="Filter by severity"),
    mitre_tactic: str | None = Query(None, description="Filter by MITRE tactic"),
    is_enabled: bool | None = Query(None, description="Filter by enabled state"),
):
    """List correlation rules with optional filtering."""
    query = select(CorrelationRule)

    if severity:
        query = query.where(CorrelationRule.severity == severity)
    if mitre_tactic:
        query = query.where(CorrelationRule.mitre_tactic == mitre_tactic)
    if is_enabled is not None:
        query = query.where(CorrelationRule.is_enabled == is_enabled)

    total = db.execute(select(func.count()).select_from(query.subquery())).scalar() or 0

    query = query.offset(offset).limit(limit)
    rules = db.execute(query).scalars().all()

    return CorrelationRuleListResponse(
        rules=[_rule_response(r) for r in rules],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/rules/{rule_id}",
    status_code=status.HTTP_200_OK,
    response_model=CorrelationRuleResponse,
)
def get_correlation_rule(
    rule_id: str,
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:read"))],
):
    """Get a single correlation rule by rule_id."""
    rule = db.execute(
        select(CorrelationRule).where(CorrelationRule.rule_id == rule_id)
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation rule with rule_id '{rule_id}' not found",
        )
    return _rule_response(rule)


@router.put(
    "/rules/{rule_id}",
    status_code=status.HTTP_200_OK,
    response_model=CorrelationRuleResponse,
)
def update_correlation_rule(
    rule_id: str,
    request: CorrelationRuleUpdate,
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:update"))],
):
    """Update an existing correlation rule.

    Only fields provided in the request body are updated. The rule_id
    cannot be changed.
    """
    rule = db.execute(
        select(CorrelationRule).where(CorrelationRule.rule_id == rule_id)
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation rule with rule_id '{rule_id}' not found",
        )

    update_data = request.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        if field == "sequence" and value is not None:
            value = [s.model_dump() if hasattr(s, "model_dump") else s for s in value]
        setattr(rule, field, value)

    db.commit()
    db.refresh(rule)

    return _rule_response(rule)


@router.delete(
    "/rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_correlation_rule(
    rule_id: str,
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:delete"))],
):
    """Delete a correlation rule by rule_id."""
    rule = db.execute(
        select(CorrelationRule).where(CorrelationRule.rule_id == rule_id)
    ).scalar_one_or_none()
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation rule with rule_id '{rule_id}' not found",
        )

    db.delete(rule)
    db.commit()

    return None


@router.post(
    "/evaluate",
    status_code=status.HTTP_200_OK,
    response_model=CorrelationEvaluateResponse,
)
def evaluate_correlation(
    request: CorrelationEvaluateRequest,
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:read"))],
):
    """Evaluate correlation rules against a set of events.

    Runs the correlation engine over the provided events and returns match
    results for each rule. This is detection-only: no alerts, incidents,
    or response actions are created.
    """
    # Enforce hard request-level event limit
    event_count = len(request.events)
    rule_count = len(request.rule_ids) if request.rule_ids else 0  # unknown until DB query
    # Load rules from DB
    query = select(CorrelationRule).where(CorrelationRule.is_enabled == True)  # noqa: E712
    if request.rule_ids:
        query = query.where(CorrelationRule.rule_id.in_(request.rule_ids))
    rules_db = db.execute(query).scalars().all()

    # Enforce max rules per request - limit query before materializing
    rules_db = db.execute(
        query.limit(MAX_RULES_PER_REQUEST + 1)
    ).scalars().all()

    if len(rules_db) > MAX_RULES_PER_REQUEST:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Request references more than {MAX_RULES_PER_REQUEST} rules, exceeding the hard limit per request",
        )

    # Enforce hard aggregate event limit (events x rules)
    try:
        check_event_limits(len(request.events), len(rules_db))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(exc))

    engine_rules = [_engine_rule_from_schema(r) for r in rules_db]
    results = correlate_events(request.events, engine_rules)

    # Build response, enriching with DB rule metadata. Key by rule_id
    # because engine rules use correlation_id = rule_db.rule_id.
    rule_by_id = {r.rule_id: r for r in rules_db}
    evaluate_results: list[CorrelationEvaluateResult] = []
    matched_count = 0

    for result in results:
        rule_db = rule_by_id.get(result["correlation_id"])
        if rule_db is None:
            # Rule not in DB (should not happen if we loaded all)
            continue
        if result["matched"]:
            matched_count += 1
        evaluate_results.append(
            CorrelationEvaluateResult(
                matched=result["matched"],
                correlation_id=result["correlation_id"],
                rule_id=result["rule_id"],
                rule_name=result["rule_name"],
                description=result.get("description"),
                severity=result["severity"],
                mitre_tactic=result["mitre_tactic"],
                mitre_technique=result["mitre_technique"],
                mitre_technique_sub=result["mitre_technique_sub"],
                matched_events=result["matched_events"],
                evidence=result["evidence"],
                event_count=result["event_count"],
                groups_evaluated=result["groups_evaluated"],
                truncated=result["truncated"],
            )
        )

    # Persist matched results as evidence records
    for result in evaluate_results:
        if result.matched:
            rule_db = rule_by_id.get(result.correlation_id)
            ev_record = CorrelationResult(
                correlation_rule_id=rule_db.id,
                rule_id=result.rule_id,
                matched=True,
                matched_events=result.matched_events,
                evidence=result.evidence,
                matched_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
                event_count=result.event_count,
                groups_evaluated=result.groups_evaluated,
                severity=result.severity,
                mitre_tactic=result.mitre_tactic,
                mitre_technique=result.mitre_technique,
            )
            db.add(ev_record)
    db.commit()

    return CorrelationEvaluateResponse(
        results=evaluate_results,
        total_rules=len(evaluate_results),
        matched_rules=matched_count,
        event_count=len(request.events),
    )


@router.get(
    "/results",
    status_code=status.HTTP_200_OK,
    response_model=CorrelationResultListResponse,
)
def list_correlation_results(
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:read"))],
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    rule_id: str | None = Query(None, description="Filter by correlation rule_id"),
    matched: bool | None = Query(None, description="Filter by match status"),
):
    """List stored correlation results with optional filtering."""
    query = select(CorrelationResult)

    if rule_id:
        query = query.where(CorrelationResult.rule_id == rule_id)
    if matched is not None:
        query = query.where(CorrelationResult.matched == matched)

    total = db.execute(select(func.count()).select_from(query.subquery())).scalar() or 0

    query = query.order_by(CorrelationResult.created_at.desc()).offset(offset).limit(limit)
    results = db.execute(query).scalars().all()

    return CorrelationResultListResponse(
        results=[_result_response(r) for r in results],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/results/{result_id}",
    status_code=status.HTTP_200_OK,
    response_model=CorrelationResultResponse,
)
def get_correlation_result(
    result_id: str,
    db: DBSession,
    current_user: CurrentUser,
    _: Annotated[Any, Depends(require_permission("correlation:read"))],
):
    """Get a single correlation result by ID."""
    from uuid import UUID

    try:
        result_uuid = UUID(result_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation result with id '{result_id}' not found",
        )

    result = db.execute(
        select(CorrelationResult).where(CorrelationResult.id == result_uuid)
    ).scalar_one_or_none()
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation result with id '{result_id}' not found",
        )
    return _result_response(result)
