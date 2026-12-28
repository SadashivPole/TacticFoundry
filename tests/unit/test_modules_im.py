"""Unit tests for Modules I-M API schemas.

Runs without PostgreSQL — pure Pydantic validation tests.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from tacticfoundry.api.v1.ai_schemas import (
    AISuggestionCreate,
    AISuggestionResponse,
    AISuggestionUpdate,
)
from tacticfoundry.api.v1.analytics import router as analytics_router
from tacticfoundry.api.v1.playbook_schemas import (
    PlaybookCreate,
    PlaybookResponse,
    PlaybookUpdate,
)
from tacticfoundry.api.v1.response_schemas import (
    ResponseActionCreate,
    ResponseActionResponse,
    ResponseActionUpdate,
)
from tacticfoundry.api.v1.threat_schemas import (
    ThreatIndicatorCreate,
    ThreatIndicatorResponse,
    ThreatIndicatorUpdate,
)


class TestPlaybookCreate:
    """Tests for PlaybookCreate schema."""

    def test_valid_playbook_create(self):
        """Valid playbook creation request passes validation."""
        pb = PlaybookCreate(
            title="Phishing Investigation",
            description="Investigate phishing emails",
            steps=[{"action": "extract_iocs", "params": {}}],
            enabled=True,
        )
        assert pb.title == "Phishing Investigation"
        assert pb.steps == [{"action": "extract_iocs", "params": {}}]
        assert pb.enabled is True

    def test_playbook_create_defaults(self):
        """Optional fields default correctly."""
        pb = PlaybookCreate(title="Test Playbook")
        assert pb.description is None
        assert pb.steps == []
        assert pb.enabled is True

    def test_playbook_create_empty_title_rejected(self):
        """Empty title is rejected."""
        with pytest.raises(ValidationError):
            PlaybookCreate(title="")


class TestPlaybookUpdate:
    """Tests for PlaybookUpdate schema."""

    def test_valid_playbook_update(self):
        """Valid playbook update request passes validation."""
        update = PlaybookUpdate(enabled=False, title="Updated Playbook")
        assert update.enabled is False
        assert update.title == "Updated Playbook"

    def test_playbook_update_empty_is_valid(self):
        """Empty update is valid (partial updates allowed)."""
        update = PlaybookUpdate()
        assert update.title is None
        assert update.enabled is None


class TestPlaybookResponse:
    """Tests for PlaybookResponse schema."""

    def test_playbook_response_from_attributes(self):
        """Response validates from attributes."""
        now = datetime.now(timezone.utc)
        pb_id = uuid4()
        response = PlaybookResponse(
            id=str(pb_id),
            title="Test Playbook",
            description=None,
            steps=[],
            enabled=True,
            created_at=now,
            updated_at=now,
        )
        assert response.id == str(pb_id)
        assert response.title == "Test Playbook"


class TestResponseActionCreate:
    """Tests for ResponseActionCreate schema."""

    def test_valid_response_action_create(self):
        """Valid response action creation request passes validation."""
        action = ResponseActionCreate(
            incident_id=uuid4(),
            action_type="block_ip",
            parameters={"ip": "1.2.3.4", "duration": 3600},
            status="pending",
        )
        assert action.action_type == "block_ip"
        assert action.parameters == {"ip": "1.2.3.4", "duration": 3600}
        assert action.status == "pending"

    def test_response_action_create_defaults(self):
        """Optional fields default correctly."""
        action = ResponseActionCreate(incident_id=uuid4(), action_type="isolate_host")
        assert action.parameters == {}
        assert action.status is None


class TestResponseActionUpdate:
    """Tests for ResponseActionUpdate schema."""

    def test_valid_response_action_update(self):
        """Valid response action update request passes validation."""
        now = datetime.now(timezone.utc)
        update = ResponseActionUpdate(
            status="approved",
            approved_by=uuid4(),
            approved_at=now,
        )
        assert update.status == "approved"
        assert update.approved_by is not None

    def test_response_action_update_empty_is_valid(self):
        """Empty update is valid."""
        update = ResponseActionUpdate()
        assert update.status is None


class TestResponseActionResponse:
    """Tests for ResponseActionResponse schema."""

    def test_response_action_response_from_attributes(self):
        """Response validates from attributes."""
        action_id = uuid4()
        incident_id = uuid4()
        response = ResponseActionResponse(
            id=str(action_id),
            incident_id=str(incident_id),
            action_type="block_ip",
            parameters={},
            status="pending",
            approved_by=None,
            approved_at=None,
            executed_at=None,
            result=None,
            error_message=None,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        assert response.id == str(action_id)
        assert response.incident_id == str(incident_id)


class TestThreatIndicatorCreate:
    """Tests for ThreatIndicatorCreate schema."""

    def test_valid_threat_indicator_create(self):
        """Valid threat indicator creation request passes validation."""
        ti = ThreatIndicatorCreate(
            indicator_type="ip",
            value="1.2.3.4",
            confidence=80,
            source="internal",
            active=True,
            metadata={"tags": ["malware"]},
        )
        assert ti.indicator_type == "ip"
        assert ti.value == "1.2.3.4"
        assert ti.confidence == 80
        assert ti.source == "internal"

    def test_threat_indicator_create_confidence_bounds(self):
        """Confidence must be 0-100."""
        with pytest.raises(ValidationError):
            ThreatIndicatorCreate(
                indicator_type="ip",
                value="1.2.3.4",
                confidence=101,
                source="internal",
            )

    def test_threat_indicator_create_defaults(self):
        """Optional fields default correctly."""
        ti = ThreatIndicatorCreate(indicator_type="domain", value="evil.com", source="feed")
        assert ti.confidence == 50
        assert ti.active is True
        assert ti.metadata is None


class TestThreatIndicatorUpdate:
    """Tests for ThreatIndicatorUpdate schema."""

    def test_valid_threat_indicator_update(self):
        """Valid threat indicator update request passes validation."""
        update = ThreatIndicatorUpdate(
            confidence=90,
            active=False,
        )
        assert update.confidence == 90
        assert update.active is False

    def test_threat_indicator_update_empty_is_valid(self):
        """Empty update is valid."""
        update = ThreatIndicatorUpdate()
        assert update.confidence is None


class TestThreatIndicatorResponse:
    """Tests for ThreatIndicatorResponse schema."""

    def test_threat_indicator_response_from_attributes(self):
        """Response validates from attributes."""
        now = datetime.now(timezone.utc)
        ti_id = uuid4()
        response = ThreatIndicatorResponse(
            id=str(ti_id),
            indicator_type="ip",
            value="1.2.3.4",
            confidence=80,
            source="internal",
            first_seen_at=now,
            last_seen_at=now,
            expired_at=None,
            active=True,
            metadata={},
            created_at=now,
            updated_at=now,
        )
        assert response.id == str(ti_id)


class TestAISuggestionCreate:
    """Tests for AISuggestionCreate schema."""

    def test_valid_ai_suggestion_create(self):
        """Valid AI suggestion creation request passes validation."""
        sug = AISuggestionCreate(
            incident_id=uuid4(),
            alert_id=uuid4(),
            suggestion_type="triage",
            content="Review this alert for false positive",
            confidence=0.85,
            status="pending",
        )
        assert sug.suggestion_type == "triage"
        assert sug.confidence == 0.85

    def test_ai_suggestion_create_confidence_bounds(self):
        """Confidence must be 0.0-1.0."""
        with pytest.raises(ValidationError):
            AISuggestionCreate(
                suggestion_type="triage",
                content="Test",
                confidence=1.5,
            )

    def test_ai_suggestion_create_defaults(self):
        """Optional fields default correctly."""
        sug = AISuggestionCreate(suggestion_type="triage", content="Test")
        assert sug.confidence == 0.5
        assert sug.status is None
        assert sug.metadata is None


class TestAISuggestionUpdate:
    """Tests for AISuggestionUpdate schema."""

    def test_valid_ai_suggestion_update(self):
        """Valid AI suggestion update request passes validation."""
        update = AISuggestionUpdate(
            status="accepted",
        )
        assert update.status == "accepted"

    def test_ai_suggestion_update_empty_is_valid(self):
        """Empty update is valid."""
        update = AISuggestionUpdate()
        assert update.status is None


class TestAISuggestionResponse:
    """Tests for AISuggestionResponse schema."""

    def test_ai_suggestion_response_from_attributes(self):
        """Response validates from attributes."""
        now = datetime.now(timezone.utc)
        sug_id = uuid4()
        response = AISuggestionResponse(
            id=str(sug_id),
            incident_id=None,
            alert_id=None,
            suggestion_type="triage",
            content="Test content",
            confidence=0.8,
            status="pending",
            metadata={},
            created_at=now,
            updated_at=now,
        )
        assert response.id == str(sug_id)


class TestAnalyticsRouter:
    """Tests for analytics router registration."""

    def test_analytics_router_exists(self):
        """Analytics router is importable and has routes."""
        assert analytics_router is not None
        paths = [r.path for r in analytics_router.routes]
        assert "/analytics/metrics" in paths
        assert "/analytics/alerts/summary" in paths


class TestModuleIMRouters:
    """Tests that all Module I-M routers are importable."""

    def test_playbook_router_importable(self):
        from tacticfoundry.api.v1.playbooks import router as playbook_router
        assert playbook_router is not None

    def test_response_router_importable(self):
        from tacticfoundry.api.v1.responses import router as response_router
        assert response_router is not None

    def test_threat_router_importable(self):
        from tacticfoundry.api.v1.threats import router as threat_router
        assert threat_router is not None

    def test_ai_router_importable(self):
        from tacticfoundry.api.v1.ai import router as ai_router
        assert ai_router is not None

    def test_models_importable(self):
        from tacticfoundry.db.models import Playbook, ResponseAction, ThreatIndicator, AISuggestion
        assert Playbook.__tablename__ == "playbooks"
        assert ResponseAction.__tablename__ == "response_actions"
        assert ThreatIndicator.__tablename__ == "threat_indicators"
        assert AISuggestion.__tablename__ == "ai_suggestions"
