"""Adversary simulation API.

Endpoints:
- GET /api/v1/adversary/tests — list available atomic tests
- POST /api/v1/adversary/simulate — run an atomic test and evaluate detection rules
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models import DetectionRule
from tacticfoundry.detection.adversary import (
    AdversarySimulationError,
    get_atomic_test,
    list_atomic_tests,
    simulate_technique,
)
from tacticfoundry.detection.evaluator import evaluate_rule

router = APIRouter(prefix="/adversary", tags=["adversary"])


@router.get(
    "/tests",
    status_code=status.HTTP_200_OK,
)
def list_adversary_tests(
    current_user: CurrentUser,
):
    """List all available adversary atomic tests."""
    return list_atomic_tests()


@router.post(
    "/simulate",
    status_code=status.HTTP_200_OK,
)
def simulate_adversary_technique(
    body: dict,
    db: DBSession,
    current_user: CurrentUser,
):
    """Run an adversary atomic test and evaluate detection rules.

    Request body: { "technique_id": "T1059.003" }

    Runs the atomic test for the given MITRE ATT&CK technique, collects
    simulated events, and evaluates all detection rules against them.
    Returns which rules fired and which expected rules missed.
    """
    technique_id = body.get("technique_id")
    if not technique_id or not isinstance(technique_id, str):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must contain a 'technique_id' string field",
        )

    events = simulate_technique(technique_id)
    if events is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No atomic test found for technique '{technique_id}'",
        )

    # Load all detection rules
    rules = db.execute(select(DetectionRule)).scalars().all()

    # Evaluate each rule against each simulated event
    results: list[dict[str, Any]] = []
    for rule in rules:
        rule_fired = False
        matched_events = []
        for event in events:
            if evaluate_rule(rule.detection, event):
                rule_fired = True
                matched_events.append(event)
        if rule_fired:
            # Update fire count
            rule.fire_count = (rule.fire_count or 0) + len(matched_events)
            from tacticfoundry.db.models.base import utc_now

            rule.last_evaluated_at = utc_now()
        results.append(
            {
                "rule_id": rule.rule_id,
                "rule_name": rule.name,
                "fired": rule_fired,
                "matched_event_count": len(matched_events),
                "severity": rule.severity,
            }
        )

    if results:
        db.commit()

    # Determine expected rules that didn't fire
    test = get_atomic_test(technique_id)
    expected_ids = set(test.expected_detection_rule_ids) if test else set()
    fired_ids = {r["rule_id"] for r in results if r["fired"]}
    missed_expected = expected_ids - fired_ids

    return {
        "technique_id": technique_id,
        "technique_name": test.technique_name if test else None,
        "events_generated": len(events),
        "rules_evaluated": len(results),
        "rules_fired": sum(1 for r in results if r["fired"]),
        "results": results,
        "expected_rules_missed": list(missed_expected),
        "detection_coverage": (
            len(expected_ids & fired_ids) / len(expected_ids) * 100
            if expected_ids
            else 100.0
        ),
    }
