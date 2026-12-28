"""Module M: SOC Analytics & Reporting.

Read-only aggregation endpoints for SOC dashboards and reporting.
No new database model — aggregates data from existing tables.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.db.models import Alert, DetectionRule, Incident, ThreatIndicator

router = APIRouter(prefix="/analytics", tags=["analytics"])


@router.get(
    "/metrics",
    status_code=status.HTTP_200_OK,
)
def get_soc_metrics(
    db: DBSession,
    current_user: CurrentUser,
):
    """Return high-level SOC metrics for dashboard reporting."""

    alert_total = db.execute(select(func.count(Alert.id))).scalar() or 0
    alert_by_severity = (
        db.execute(select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)).all()
    )
    alert_by_status = (
        db.execute(select(Alert.status, func.count(Alert.id)).group_by(Alert.status)).all()
    )

    incident_total = db.execute(select(func.count(Incident.id))).scalar() or 0
    incident_by_status = (
        db.execute(select(Incident.status, func.count(Incident.id)).group_by(Incident.status)).all()
    )

    rule_total = db.execute(select(func.count(DetectionRule.id))).scalar() or 0
    rule_by_status = (
        db.execute(select(DetectionRule.status, func.count(DetectionRule.id)).group_by(DetectionRule.status)).all()
    )

    indicator_total = db.execute(select(func.count(ThreatIndicator.id))).scalar() or 0
    indicator_by_type = (
        db.execute(select(ThreatIndicator.indicator_type, func.count(ThreatIndicator.id))).group_by(ThreatIndicator.indicator_type).all()
    )

    return {
        "alerts": {
            "total": alert_total,
            "by_severity": {sev: cnt for sev, cnt in alert_by_severity},
            "by_status": {st: cnt for st, cnt in alert_by_status},
        },
        "incidents": {
            "total": incident_total,
            "by_status": {st: cnt for st, cnt in incident_by_status},
        },
        "detection_rules": {
            "total": rule_total,
            "by_status": {st: cnt for st, cnt in rule_by_status},
        },
        "threat_indicators": {
            "total": indicator_total,
            "by_type": {t: cnt for t, cnt in indicator_by_type},
        },
    }


@router.get(
    "/alerts/summary",
    status_code=status.HTTP_200_OK,
)
def get_alert_summary(
    db: DBSession,
    current_user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 10,
):
    """Return recent alerts summary for reporting."""

    from sqlalchemy import desc

    recent = (
        db.execute(
            select(Alert)
            .order_by(desc(Alert.created_at))
            .limit(limit)
        ).scalars().all()
    )

    return [
        {
            "id": str(a.id),
            "title": a.title,
            "severity": a.severity,
            "status": a.status,
            "source": a.source,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in recent
    ]
