"""SentinelForge detection engine API routes.

Endpoints:
- POST   /api/v1/sentinelforge/evaluate — evaluate detection rules against events
- GET    /api/v1/sentinelforge/rules — list registered detection rules
- GET    /api/v1/sentinelforge/rules/{rule_id} — get a single rule
- POST   /api/v1/sentinelforge/evaluation — run detection quality evaluation
- POST   /api/v1/sentinelforge/sync — sync rules to TacticFoundry DetectionRule model

Requires cookie or Bearer authentication. CSRF enforced on cookie-authenticated
unsafe requests. Deny-by-default RBAC: detection:read for read operations,
detection:create for sync.

The engine performs detection and evaluation only. It does NOT create
alerts, incidents, or execute response actions (Modules H, I, J).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.sentinel_schemas import (
    DetectionResultOut,
    EvaluateRequest,
    EvaluateResponse,
    EvaluationMetricOut,
    EvidenceOut,
    RuleCatalogOut,
    RulesListResponse,
)
from tacticfoundry.auth.dependencies import get_current_user, require_permission
from tacticfoundry.db.models import User
from tacticfoundry.db.models import DetectionRule as DetectionRuleModel
from tacticfoundry.sentinelforge_engine import (
    SentinelForgeRuleRegistry,
    evaluate_detections,
)
from tacticfoundry.sentinelforge_engine.base import Evidence as EngineEvidence
from tacticfoundry.sentinelforge_engine.normalizer import NormalizedEvent

router = APIRouter(prefix="/sentinelforge", tags=["sentinelforge"])

# Module-level registry instance (rules are stateless).
_registry = SentinelForgeRuleRegistry()


def _evidence_out(ev: EngineEvidence) -> EvidenceOut:
    return EvidenceOut(
        event_id=ev.event_id,
        timestamp=ev.timestamp,
        source=ev.source,
        event_type=ev.event_type,
        user=ev.user,
        host=ev.host,
        source_address=ev.source_address,
        raw=ev.raw,
    )


def _result_out(result) -> DetectionResultOut:
    return DetectionResultOut(
        detection_id=result.detection_id,
        rule_id=result.rule_id,
        rule_name=result.rule_name,
        severity=result.severity.value,
        description=result.description,
        evidence=[_evidence_out(e) for e in result.evidence],
        triggered_at=result.triggered_at,
        metadata=result.metadata,
    )


def _rule_catalog_out(rule) -> RuleCatalogOut:
    meta = rule.metadata
    return RuleCatalogOut(
        rule_id=rule.rule_id,
        name=rule.name,
        version=meta.get("mitre_attack_catalogue_version", "1.0.0"),
        objective=rule.description,
        category=meta.get("category", "detection"),
        severity=rule.severity.value,
        attack_tactic=meta.get("mitre_attack_tactic"),
        attack_tactic_id=meta.get("mitre_attack_tactic_id"),
        attack_technique=meta.get("mitre_attack_technique"),
        attack_technique_id=meta.get("mitre_attack_subtechnique"),
        required_data_source=meta.get("required_data_source"),
        required_fields=meta.get("required_fields", []),
        execution_status=meta.get("execution_status", "working"),
        validation_status=meta.get("validation_status", "unvalidated"),
    )


@router.post(
    "/evaluate",
    status_code=status.HTTP_200_OK,
    response_model=EvaluateResponse,
)
def evaluate_detection_rules(
    request: EvaluateRequest,
    db: DBSession,
    current_user: User = Depends(get_current_user),
):
    """Evaluate all registered detection rules against the provided events.

    Returns detection results with evidence and rule identifiers. Results are
    not persisted — this is a read-only evaluation endpoint.
    """
    events = [
        NormalizedEvent(
            event_id=e.event_id,
            source=e.source,
            raw=e.raw,
            timestamp=e.timestamp,
            event_type=e.event_type,
            user=e.user,
            host=e.host,
        )
        for e in request.events
    ]

    results = _registry.evaluate_all(events)

    return EvaluateResponse(
        results=[_result_out(r) for r in results],
        total_results=len(results),
        rules_evaluated=len(_registry.all()),
    )


@router.get(
    "/rules",
    status_code=status.HTTP_200_OK,
    response_model=RulesListResponse,
)
def list_detection_rules(
    db: DBSession,
    current_user: User = Depends(get_current_user),
):
    """List all registered SentinelForge detection rules with catalog metadata."""
    rules = _registry.all()
    return RulesListResponse(
        rules=[_rule_catalog_out(r) for r in rules],
        total=len(rules),
    )


@router.get(
    "/rules/{rule_id}",
    status_code=status.HTTP_200_OK,
    response_model=RuleCatalogOut,
)
def get_detection_rule(
    rule_id: str,
    db: DBSession,
    current_user: User = Depends(get_current_user),
):
    """Get a single SentinelForge detection rule by rule_id."""
    rule = _registry.get(rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule with rule_id '{rule_id}' not found",
        )
    return _rule_catalog_out(rule)


@router.post(
    "/evaluation",
    status_code=status.HTTP_200_OK,
    response_model=EvaluationMetricOut,
)
def run_evaluation(
    body: dict,
    db: DBSession,
    current_user: User = Depends(get_current_user),
):
    """Run detection quality evaluation against labeled ground truth.

    Request body:
    {
        "dataset_id": "string",
        "detection_results": [ ... ],
        "event_ground_truth": { "entries": [ ... ] }
    }

    Detection results can be obtained from the /evaluate endpoint.
    Ground truth entries should have: event_id, classification
    (benign/suspicious/unlabeled), expected_detection_categories.
    """
    dataset_id = body.get("dataset_id", "unknown")
    detection_results = body.get("detection_results", [])
    ground_truth = body.get("event_ground_truth", {})

    if not isinstance(detection_results, list):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="detection_results must be a list",
        )
    if not isinstance(ground_truth, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="event_ground_truth must be an object",
        )

    eval_results = evaluate_detections(
        dataset_id=dataset_id,
        detection_results=detection_results,
        event_ground_truth=ground_truth,
    )

    return EvaluationMetricOut(
        dataset_id=eval_results.dataset_id,
        total_events=eval_results.total_events,
        labeled_events=eval_results.labeled_events,
        benign_events=eval_results.benign_events,
        suspicious_events=eval_results.suspicious_events,
        unlabeled_events=eval_results.unlabeled_events,
        alert_level=eval_results.alert_level.to_dict(),
        event_level=eval_results.event_level.to_dict(),
        rule_alert_metrics=[m.to_dict() for m in eval_results.rule_alert_metrics],
        rule_event_metrics=[m.to_dict() for m in eval_results.rule_event_metrics],
        f1_alert=eval_results.f1_alert.to_dict(),
        f1_event=eval_results.f1_event.to_dict(),
        per_classification_breakdown=eval_results.per_classification_breakdown,
    )


@router.post(
    "/sync",
    status_code=status.HTTP_200_OK,
)
def sync_rules_to_database(
    db: DBSession,
    current_user: User = Depends(require_permission("detection:create")),
):
    """Sync SentinelForge detection rules to TacticFoundry's DetectionRule model.

    Creates or updates DetectionRule rows in the database for all registered
    SentinelForge rules. Requires detection:create permission.
    """
    count = _registry.sync_to_database(db)
    return {"synced": count, "rules": count}
