"""Unit tests for DetectionRule model and detection rule schemas.

Runs without PostgreSQL — uses mocked database session.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from tacticfoundry.api.v1.detection_rule_schemas import (
    DetectionRuleCreate,
    DetectionRuleResponse,
    DetectionRuleUpdate,
)
from tacticfoundry.db.models import DetectionRule
from tacticfoundry.db.models.base import utc_now


class _FakeSession:
    """Mock SQLAlchemy session for detection rule tests."""

    def __init__(self, entries=None):
        self._entries = list(entries or [])
        self.committed = False
        self.added = []
        self.deleted = []

    def add(self, obj):
        self.added.append(obj)
        self._entries.append(obj)

    def delete(self, obj):
        self.deleted.append(obj)
        if obj in self._entries:
            self._entries.remove(obj)

    def commit(self):
        self.committed = True

    def refresh(self, obj):
        pass

    def execute(self, query):
        # Simple mock for select queries
        from sqlalchemy import select

        if hasattr(query, '_entities'):
            # Handle select(DetectionRule) queries
            return _FakeResult(self._entries)
        return _FakeResult(self._entries)

    def query(self, model):
        return _FakeQuery(self._entries)


class _FakeQuery:
    """Mock SQLAlchemy query for detection rule tests."""

    def __init__(self, entries):
        self._entries = list(entries)
        self._filters = []

    def filter(self, *args, **kwargs):
        self._filters.append((args, kwargs))
        return self

    def offset(self, n):
        self._offset = n
        return self

    def limit(self, n):
        self._limit = n
        return self

    def all(self):
        results = list(self._entries)
        for args, kwargs in self._filters:
            for k, v in kwargs.items():
                if k == "status":
                    results = [e for e in results if e.status == v]
                if k == "is_enabled":
                    results = [e for e in results if e.is_enabled == v]
                if k == "severity":
                    results = [e for e in results if e.severity == v]
                if k == "source":
                    results = [e for e in results if e.source == v]
        if hasattr(self, "_offset"):
            results = results[self._offset:]
        if hasattr(self, "_limit"):
            results = results[: self._limit]
        return results

    def scalar_one_or_none(self):
        results = self.all()
        return results[0] if results else None


class _FakeResult:
    """Mock SQLAlchemy result for detection rule tests."""

    def __init__(self, entries):
        self._entries = list(entries)

    def scalar_one_or_none(self):
        return self._entries[0] if self._entries else None

    def scalars(self):
        return _FakeScalars(self._entries)


class _FakeScalars:
    """Mock SQLAlchemy scalars result."""

    def __init__(self, entries):
        self._entries = list(entries)

    def all(self):
        return list(self._entries)


def _make_detection_rule(
    rule_id: str = "T1059.003",
    name: str = "PowerShell Base64 Encoded Command",
    status: str = "draft",
    source: str = "native",
    severity: str | None = "high",
    is_enabled: bool = True,
    mitre_tactic: str | None = "execution",
    mitre_technique: str | None = "T1059",
) -> DetectionRule:
    """Create a DetectionRule for testing."""
    return DetectionRule(
        id=uuid4(),
        rule_id=rule_id,
        name=name,
        description="Detects base64-encoded PowerShell commands",
        author="security-team",
        source=source,
        status=status,
        mitre_tactic=mitre_tactic,
        mitre_technique=mitre_technique,
        mitre_technique_sub="T1059.003",
        detection={"selection": {"CommandLine|contains": "EncodedCommand"}},
        references=["https://attack.mitre.org/techniques/T1059/003/"],
        tags=["powershell", "base64", "execution"],
        false_positive_rate=0.1,
        severity=severity,
        owner_id=uuid4(),
        is_enabled=is_enabled,
        schedule="*/5 * * * *",
    )


class TestDetectionRuleModel:
    """Tests for DetectionRule model."""

    def test_create_detection_rule(self):
        """Test creating a DetectionRule instance."""
        rule = _make_detection_rule()
        assert rule.rule_id == "T1059.003"
        assert rule.name == "PowerShell Base64 Encoded Command"
        assert rule.status == "draft"
        assert rule.source == "native"
        assert rule.severity == "high"
        assert rule.is_enabled is True
        assert rule.mitre_tactic == "execution"
        assert rule.mitre_technique == "T1059"
        assert rule.mitre_technique_sub == "T1059.003"
        assert rule.false_positive_rate == 0.1
        assert rule.fire_count == 0
        assert rule.last_evaluated_at is None
        assert isinstance(rule.id, type(uuid4()))
        assert rule.created_at is not None
        assert rule.updated_at is not None

    def test_detection_rule_defaults(self):
        """Test DetectionRule default values."""
        rule = DetectionRule(
            id=uuid4(),
            rule_id="TEST-001",
            name="Test Rule",
            detection={"test": True},
        )
        assert rule.status == "draft"
        assert rule.source == "native"
        assert rule.is_enabled is True
        assert rule.fire_count == 0
        assert rule.severity is None
        assert rule.mitre_tactic is None
        assert rule.last_evaluated_at is None

    def test_detection_rule_schema_create(self):
        """Test DetectionRuleCreate schema validation."""
        schema = DetectionRuleCreate(
            rule_id="T1059.003",
            name="PowerShell Base64",
            detection={"selection": {"CommandLine|contains": "EncodedCommand"}},
        )
        assert schema.rule_id == "T1059.003"
        assert schema.name == "PowerShell Base64"
        assert schema.status == "draft"
        assert rule.source == "native"
        assert rule.is_enabled is True

    def test_detection_rule_schema_create_all_fields(self):
        """Test DetectionRuleCreate with all fields."""
        schema = DetectionRuleCreate(
            rule_id="T1059.003",
            name="PowerShell Base64",
            description="Detects base64-encoded PowerShell",
            author="security-team",
            source="sigma",
            status="active",
            mitre_tactic="execution",
            mitre_technique="T1059",
            mitre_technique_sub="T1059.003",
            detection={"selection": {"CommandLine|contains": "EncodedCommand"}},
            references=["https://attack.mitre.org/techniques/T1059/003/"],
            tags=["powershell", "base64"],
            false_positive_rate=0.15,
            severity="critical",
            owner_id=uuid4(),
            is_enabled=True,
            schedule="*/5 * * * *",
        )
        assert schema.severity == "critical"
        assert schema.false_positive_rate == 0.15
        assert schema.mitre_technique_sub == "T1059.003"
        assert len(schema.tags) == 2
        assert schema.schedule == "*/5 * * * *"

    def test_detection_rule_schema_update(self):
        """Test DetectionRuleUpdate schema."""
        schema = DetectionRuleUpdate(
            status="active",
            is_enabled=False,
            severity="medium",
        )
        assert schema.status == "active"
        assert schema.is_enabled is False
        assert schema.severity == "medium"
        # Fields not provided should be None
        assert schema.name is None
        assert schema.description is None

    def test_detection_rule_response_from_model(self):
        """Test creating DetectionRuleResponse from a model instance."""
        rule = _make_detection_rule()
        response = DetectionRuleResponse.model_validate(rule)
        assert response.id == str(rule.id)
        assert response.rule_id == rule.rule_id
        assert response.name == rule.name
        assert response.status == rule.status
        assert response.source == rule.source
        assert response.severity == rule.severity
        assert response.is_enabled == rule.is_enabled
        assert response.fire_count == rule.fire_count
        assert response.created_at == rule.created_at
        assert response.updated_at == rule.updated_at

    def test_detection_rule_false_positive_rate_validation(self):
        """Test false_positive_rate must be between 0 and 1."""
        # Valid
        schema = DetectionRuleCreate(
            rule_id="TEST-001",
            name="Test",
            detection={"test": True},
            false_positive_rate=0.0,
        )
        assert schema.false_positive_rate == 0.0

        schema = DetectionRuleCreate(
            rule_id="TEST-002",
            name="Test",
            detection={"test": True},
            false_positive_rate=1.0,
        )
        assert schema.false_positive_rate == 1.0

        # Invalid - below 0
        with pytest.raises(ValueError):
            DetectionRuleCreate(
                rule_id="TEST-003",
                name="Test",
                detection={"test": True},
                false_positive_rate=-0.1,
            )

        # Invalid - above 1
        with pytest.raises(ValueError):
            DetectionRuleCreate(
                rule_id="TEST-004",
                name="Test",
                detection={"test": True},
                false_positive_rate=1.1,
            )

    def test_detection_rule_rule_id_required(self):
        """Test that rule_id is required."""
        with pytest.raises(ValueError):
            DetectionRuleCreate(
                name="Test",
                detection={"test": True},
            )

    def test_detection_rule_name_required(self):
        """Test that name is required."""
        with pytest.raises(ValueError):
            DetectionRuleCreate(
                rule_id="TEST-001",
                detection={"test": True},
            )

    def test_detection_rule_detection_required(self):
        """Test that detection is required."""
        with pytest.raises(ValueError):
            DetectionRuleCreate(
                rule_id="TEST-001",
                name="Test",
            )

    def test_detection_rule_is_enabled_index(self):
        """Test that is_enabled can be filtered."""
        rules = [
            _make_detection_rule(rule_id="R1", is_enabled=True),
            _make_detection_rule(rule_id="R2", is_enabled=False),
            _make_detection_rule(rule_id="R3", is_enabled=True),
        ]
        session = _FakeSession(rules)
        query = session.query(DetectionRule).filter(is_enabled=True)
        results = query.all()
        assert len(results) == 2
        assert all(r.is_enabled for r in results)

    def test_detection_rule_status_filter(self):
        """Test that status can be filtered."""
        rules = [
            _make_detection_rule(rule_id="R1", status="active"),
            _make_detection_rule(rule_id="R2", status="draft"),
            _make_detection_rule(rule_id="R3", status="active"),
        ]
        session = _FakeSession(rules)
        query = session.query(DetectionRule).filter(status="active")
        results = query.all()
        assert len(results) == 2
        assert all(r.status == "active" for r in results)

    def test_detection_rule_severity_filter(self):
        """Test that severity can be filtered."""
        rules = [
            _make_detection_rule(rule_id="R1", severity="critical"),
            _make_detection_rule(rule_id="R2", severity="high"),
            _make_detection_rule(rule_id="R3", severity="critical"),
        ]
        session = _FakeSession(rules)
        query = session.query(DetectionRule).filter(severity="critical")
        results = query.all()
        assert len(results) == 2
        assert all(r.severity == "critical" for r in results)

    def test_detection_rule_source_filter(self):
        """Test that source can be filtered."""
        rules = [
            _make_detection_rule(rule_id="R1", source="sigma"),
            _make_detection_rule(rule_id="R2", source="native"),
            _make_detection_rule(rule_id="R3", source="sigma"),
        ]
        session = _FakeSession(rules)
        query = session.query(DetectionRule).filter(source="sigma")
        results = query.all()
        assert len(results) == 2
        assert all(r.source == "sigma" for r in results)

    def test_detection_rule_limit_offset(self):
        """Test limit and offset."""
        rules = [
            _make_detection_rule(rule_id=f"R{i}") for i in range(5)
        ]
        session = _FakeSession(rules)
        query = session.query(DetectionRule).offset(2).limit(2)
        results = query.all()
        assert len(results) == 2

    def test_utc_now_returns_timezone_aware(self):
        """Test that utc_now returns timezone-aware datetime."""
        now = utc_now()
        assert now.tzinfo is not None

    def test_detection_rule_model_validate(self):
        """Test model_validate from a dict."""
        rule_dict = {
            "id": str(uuid4()),
            "rule_id": "T1059.003",
            "name": "Test Rule",
            "description": "Test description",
            "author": "test-author",
            "source": "native",
            "status": "active",
            "mitre_tactic": "execution",
            "mitre_technique": "T1059",
            "mitre_technique_sub": "T1059.003",
            "detection": {"selection": {"CommandLine|contains": "EncodedCommand"}},
            "references": ["https://example.com"],
            "tags": ["test"],
            "false_positive_rate": 0.05,
            "severity": "high",
            "owner_id": str(uuid4()),
            "is_enabled": True,
            "schedule": "*/5 * * * *",
            "last_evaluated_at": None,
            "fire_count": 0,
            "created_at": datetime.now(),
            "updated_at": datetime.now(),
        }
        rule = DetectionRule.model_validate(rule_dict)
        assert rule.rule_id == "T1059.003"
        assert rule.name == "Test Rule"
        assert rule.status == "active"
