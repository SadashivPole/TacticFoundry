"""Sigma rule import API.

POST /api/v1/sigma/import — Import a Sigma rule YAML as a DetectionRule.

Reuses the DetectionRule CRUD API — no new database tables required.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.api.v1.detection_rule_schemas import (
    DetectionRuleCreate,
    DetectionRuleResponse,
)
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models import DetectionRule
from tacticfoundry.detection.sigma import sigma_to_create

router = APIRouter(prefix="/sigma", tags=["sigma"])


@router.post(
    "/import",
    status_code=status.HTTP_201_CREATED,
    response_model=DetectionRuleResponse,
)
def import_sigma_rule(
    body: dict,
    db: DBSession,
    current_user: CurrentUser,
):
    """Import a Sigma rule YAML as a DetectionRule.

    Request body: { "sigma": "<yaml string>" }

    Parses the Sigma rule and creates a DetectionRule record. If a rule
    with the same rule_id already exists, returns 409.
    """
    sigma_yaml = body.get("sigma")
    if not sigma_yaml or not isinstance(sigma_yaml, str):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must contain a 'sigma' string field",
        )

    try:
        rule_data = sigma_to_create(sigma_yaml)
    except Exception as exc:  # noqa: BLE001 — surface parse errors as 400
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse Sigma rule: {exc}",
        ) from exc

    # Check for duplicate rule_id
    existing = db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_data["rule_id"])
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Detection rule with rule_id '{rule_data['rule_id']}' already exists",
        )

    rule = DetectionRule(**rule_data)
    db.add(rule)
    db.commit()
    db.refresh(rule)

    return DetectionRuleResponse.model_validate(rule)
