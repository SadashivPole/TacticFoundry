"""Unit tests for Detection Factory, Validation, and Correlation (Modules A, B, G)."""

from __future__ import annotations

import pytest

from tacticfoundry.detection.correlation import CorrelationRule
from tacticfoundry.detection.factory import generate_rule_template, validate_detection_rule


class TestDetectionFactoryAndValidation:
    """Tests for detection content factory and validation engine."""

    def test_generate_rule_template(self):
        """Test generating rule template."""
        tmpl = generate_rule_template(
            rule_id="TEST-001",
            name="Test Rule",
            tactic="execution",
            technique="T1059",
            severity="high",
        )
        assert tmpl["id"] == "TEST-001"
        assert tmpl["title"] == "Test Rule"
        assert tmpl["level"] == "high"
        assert "detection" in tmpl

    def test_validate_detection_rule_valid(self):
        """Test validation passes for valid rule."""
        rule = {
            "rule_id": "T1059",
            "name": "Test",
            "detection": {"selection": {"EventID": 1}, "condition": "selection"},
        }
        valid, errors = validate_detection_rule(rule)
        assert valid is True
        assert errors == []

    def test_validate_detection_rule_invalid(self):
        """Test validation fails for invalid rule."""
        rule = {
            "rule_id": "",
            "detection": "not-a-dict",
        }
        valid, errors = validate_detection_rule(rule)
        assert valid is False
        assert len(errors) > 0


class TestCorrelationEngine:
    """Tests for correlation rule evaluation."""

    def test_correlation_sequence_match(self):
        """Test sequence correlation matches correctly."""
        rule = CorrelationRule(
            correlation_id="COR-001",
            name="Phishing to Execution",
            sequence=[
                {"match_conditions": {"EventID": 1, "Image": "OUTLOOK.EXE"}},
                {"match_conditions": {"EventID": 4688, "Image": "cmd.exe"}},
            ],
        )
        events = [
            {"EventID": 4624, "User": "admin", "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 1, "Image": "OUTLOOK.EXE", "event_time": "2026-12-28T10:01:00Z"},
            {"EventID": 4688, "Image": "cmd.exe", "event_time": "2026-12-28T10:02:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        assert len(result["matched_events"]) == 2

    def test_correlation_sequence_no_match(self):
        """Test sequence correlation fails when steps are out of order or missing."""
        rule = CorrelationRule(
            correlation_id="COR-002",
            name="Sequence Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
        )
        events = [{"EventID": 2}, {"EventID": 1}]
        result = rule.evaluate(events)
        assert result["matched"] is False
