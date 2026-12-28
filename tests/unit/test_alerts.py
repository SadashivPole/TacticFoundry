"""Unit tests for Alert & Incident API schemas.

Runs without PostgreSQL — pure Pydantic validation tests.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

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


class TestAlertCreate:
    """Tests for AlertCreate schema."""

    def test_valid_alert_create(self):
        """Valid alert creation request passes validation."""
        alert = AlertCreate(
            title="Suspicious PowerShell execution",
            severity="high",
            status="new",
            source="detection_rule",
            count=3,
            data={"mitre_technique": "T1059.001"},
        )
        assert alert.title == "Suspicious PowerShell execution"
        assert alert.severity == "high"
        assert alert.status == "new"
        assert alert.source == "detection_rule"
        assert alert.count == 3
        assert alert.data == {"mitre_technique": "T1059.001"}

    def test_alert_create_defaults(self):
        """Optional fields default to None."""
        alert = AlertCreate(title="Test", severity="medium")
        assert alert.description is None
        assert alert.status is None
        assert alert.source is None
        assert alert.count is None
        assert alert.data is None

    def test_alert_create_empty_title_rejected(self):
        """Empty title is rejected."""
        with pytest.raises(ValidationError):
            AlertCreate(title="", severity="medium")


class TestAlertUpdate:
    """Tests for AlertUpdate schema."""

    def test_valid_alert_update(self):
        """Valid alert update request passes validation."""
        update = AlertUpdate(
            status="acknowledged",
            acknowledged_by=uuid4(),
            acknowledged_at=datetime.now(timezone.utc),
        )
        assert update.status == "acknowledged"
        assert update.acknowledged_by is not None
        assert update.acknowledged_at is not None

    def test_alert_update_empty_is_valid(self):
        """Empty update is valid (partial updates allowed)."""
        update = AlertUpdate()
        assert update.title is None
        assert update.status is None


class TestAlertResponse:
    """Tests for AlertResponse schema."""

    def test_alert_response_from_attributes(self):
        """Response validates from ORM-like attributes."""
        now = datetime.now(timezone.utc)
        alert_id = uuid4()
        response = AlertResponse(
            id=str(alert_id),
            title="Test alert",
            severity="high",
            status="new",
            source="manual",
            source_rule_id=None,
            source_event_id=None,
            first_seen_at=now,
            last_seen_at=now,
            count=1,
            acknowledged_by=None,
            acknowledged_at=None,
            resolved_by=None,
            resolved_at=None,
            incident_id=None,
            data={},
            created_at=now,
            updated_at=now,
        )
        assert response.id == str(alert_id)
        assert response.title == "Test alert"


class TestAlertListResponse:
    """Tests for AlertListResponse schema."""

    def test_alert_list_response(self):
        """List response with pagination metadata."""
        now = datetime.now(timezone.utc)
        alert_id = uuid4()
        response = AlertListResponse(
            alerts=[
                AlertResponse(
                    id=str(alert_id),
                    title="Test",
                    severity="medium",
                    status="new",
                    source="manual",
                    source_rule_id=None,
                    source_event_id=None,
                    first_seen_at=now,
                    last_seen_at=now,
                    count=1,
                    acknowledged_by=None,
                    acknowledged_at=None,
                    resolved_by=None,
                    resolved_at=None,
                    incident_id=None,
                    data={},
                    created_at=now,
                    updated_at=now,
                )
            ],
            total=1,
            limit=100,
            offset=0,
        )
        assert len(response.alerts) == 1
        assert response.total == 1


class TestIncidentCreate:
    """Tests for IncidentCreate schema."""

    def test_valid_incident_create(self):
        """Valid incident creation request passes validation."""
        incident = IncidentCreate(
            title="Suspicious activity cluster",
            severity="critical",
            status="open",
            assigned_to=uuid4(),
            data={"alert_count": 5},
        )
        assert incident.title == "Suspicious activity cluster"
        assert incident.severity == "critical"
        assert incident.status == "open"
        assert incident.assigned_to is not None

    def test_incident_create_defaults(self):
        """Optional fields default to None."""
        incident = IncidentCreate(title="Test", severity="low")
        assert incident.description is None
        assert incident.status is None
        assert incident.assigned_to is None
        assert incident.data is None


class TestIncidentUpdate:
    """Tests for IncidentUpdate schema."""

    def test_valid_incident_update(self):
        """Valid incident update request passes validation."""
        now = datetime.now(timezone.utc)
        update = IncidentUpdate(
            status="resolved",
            closed_at=now,
        )
        assert update.status == "resolved"
        assert update.closed_at == now

    def test_incident_update_empty_is_valid(self):
        """Empty update is valid (partial updates allowed)."""
        update = IncidentUpdate()
        assert update.title is None
        assert update.status is None


class TestIncidentResponse:
    """Tests for IncidentResponse schema."""

    def test_incident_response_from_attributes(self):
        """Response validates from attributes."""
        now = datetime.now(timezone.utc)
        incident_id = uuid4()
        response = IncidentResponse(
            id=str(incident_id),
            title="Test incident",
            severity="high",
            status="open",
            assigned_to=None,
            opened_at=now,
            closed_at=None,
            data={},
            created_at=now,
            updated_at=now,
        )
        assert response.id == str(incident_id)
        assert response.title == "Test incident"


class TestIncidentListResponse:
    """Tests for IncidentListResponse schema."""

    def test_incident_list_response(self):
        """List response with pagination metadata."""
        now = datetime.now(timezone.utc)
        incident_id = uuid4()
        response = IncidentListResponse(
            incidents=[
                IncidentResponse(
                    id=str(incident_id),
                    title="Test",
                    severity="medium",
                    status="open",
                    assigned_to=None,
                    opened_at=now,
                    closed_at=None,
                    data={},
                    created_at=now,
                    updated_at=now,
                )
            ],
            total=1,
            limit=100,
            offset=0,
        )
        assert len(response.incidents) == 1
        assert response.total == 1
