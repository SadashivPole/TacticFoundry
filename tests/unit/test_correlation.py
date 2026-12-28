"""Unit tests for Module G: Detection & Correlation Engine."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta

import pytest

from tacticfoundry.detection.correlation import (
    CorrelationRule,
    _parse_timestamp,
    _get_field,
    _step_conditions_match,
    _group_key,
    _sort_events_by_time,
    correlate_events,
)


class TestTimestampParsing:
    """Tests for safe timestamp parsing (requirement 10)."""

    def test_parse_iso8601_with_z(self):
        ts = _parse_timestamp("2026-12-28T10:00:00Z")
        assert ts is not None
        assert ts.hour == 10
        assert ts.tzinfo is not None

    def test_parse_iso8601_with_offset(self):
        ts = _parse_timestamp("2026-12-28T10:00:00+05:00")
        assert ts is not None
        assert ts.tzinfo is not None

    def test_parse_naive_datetime(self):
        dt = datetime(2026, 12, 28, 10, 0, 0)
        ts = _parse_timestamp(dt)
        assert ts is not None
        assert ts.tzinfo == timezone.utc

    def test_parse_aware_datetime(self):
        dt = datetime(2026, 12, 28, 10, 0, 0, tzinfo=timezone.utc)
        ts = _parse_timestamp(dt)
        assert ts == dt

    def test_parse_unix_timestamp(self):
        ts = _parse_timestamp(1798490400)
        assert ts is not None

    def test_parse_none(self):
        assert _parse_timestamp(None) is None

    def test_parse_malformed_string(self):
        assert _parse_timestamp("not-a-timestamp") is None

    def test_parse_empty_string(self):
        assert _parse_timestamp("") is None

    def test_parse_out_of_range_numeric(self):
        assert _parse_timestamp(99999999999999) is None


class TestFieldAccess:
    """Tests for nested field access."""

    def test_get_field_simple(self):
        assert _get_field({"EventID": 1}, "EventID") == 1

    def test_get_field_nested(self):
        assert _get_field({"a": {"b": {"c": 42}}}, "a.b.c") == 42

    def test_get_field_missing(self):
        assert _get_field({"a": 1}, "b") is None

    def test_get_field_missing_nested(self):
        assert _get_field({"a": {"b": 1}}, "a.c") is None


class TestStepConditions:
    """Tests for step condition matching (requirement 6)."""

    def test_step_all_conditions_match(self):
        event = {"EventID": 1, "Image": "C:\\Windows\\System32\\cmd.exe"}
        step = {
            "match_conditions": {
                "EventID": 1,
                "Image|endswith": "cmd.exe",
            }
        }
        assert _step_conditions_match(event, step) is True

    def test_step_not_all_match(self):
        event = {"EventID": 1, "Image": "notepad.exe"}
        step = {
            "match_conditions": {
                "EventID": 1,
                "Image|endswith": "cmd.exe",
            }
        }
        assert _step_conditions_match(event, step) is False

    def test_step_match_any(self):
        event = {"EventID": 2, "Image": "cmd.exe"}
        step = {
            "match_conditions": {
                "EventID": 1,
                "Image|endswith": "cmd.exe",
            },
            "match_any": True,
        }
        assert _step_conditions_match(event, step) is True

    def test_step_no_conditions(self):
        event = {"anything": "goes"}
        step = {}
        assert _step_conditions_match(event, step) is True

    def test_step_with_detection_logic(self):
        event = {"EventID": 1, "CommandLine": "powershell.exe -EncodedCommand"}
        step = {
            "detection": {
                "selection": {"EventID": 1, "CommandLine|contains": "EncodedCommand"},
                "condition": "selection",
            }
        }
        assert _step_conditions_match(event, step) is True

    def test_step_with_detection_logic_no_match(self):
        event = {"EventID": 2, "CommandLine": "notepad.exe"}
        step = {
            "detection": {
                "selection": {"EventID": 1},
                "condition": "selection",
            }
        }
        assert _step_conditions_match(event, step) is False


class TestGrouping:
    """Tests for event grouping (requirement 5)."""

    def test_group_key(self):
        event = {"actor_username": "alice", "source_ip": "10.0.0.1"}
        key = _group_key(event, ["actor_username", "source_ip"])
        assert key == ("alice", "10.0.0.1")

    def test_group_key_missing_field(self):
        event = {"actor_username": "alice"}
        key = _group_key(event, ["actor_username", "source_ip"])
        assert key == ("alice", None)

    def test_sort_events_by_time(self):
        events = [
            {"event_time": "2026-12-28T10:00:00Z", "id": 2},
            {"event_time": "2026-12-28T09:00:00Z", "id": 1},
            {"event_time": "not-a-time", "id": 3},
        ]
        sorted_events = _sort_events_by_time(events)
        assert sorted_events[0][1]["id"] == 1
        assert sorted_events[1][1]["id"] == 2
        assert sorted_events[2][1]["id"] == 3  # unparseable sorts last


class TestCorrelationRule:
    """Tests for CorrelationRule evaluation."""

    def test_basic_sequence_match(self):
        rule = CorrelationRule(
            correlation_id="COR-001",
            name="Phishing to Execution",
            sequence=[
                {"match_conditions": {"EventID": 1, "Image": "OUTLOOK.EXE"}},
                {"match_conditions": {"EventID": 4688, "Image": "cmd.exe"}},
            ],
            timeframe_seconds=300,
        )
        events = [
            {"EventID": 4624, "User": "admin", "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 1, "Image": "OUTLOOK.EXE", "event_time": "2026-12-28T10:01:00Z"},
            {"EventID": 4688, "Image": "cmd.exe", "event_time": "2026-12-28T10:02:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        assert len(result["matched_events"]) == 2
        assert result["evidence"]["steps_matched"] == 2

    def test_sequence_out_of_order(self):
        rule = CorrelationRule(
            correlation_id="COR-002",
            name="Sequence Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
        )
        events = [
            {"EventID": 2, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 1, "event_time": "2026-12-28T10:01:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is False

    def test_events_outside_timeframe(self):
        rule = CorrelationRule(
            correlation_id="COR-003",
            name="Timeframe Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
            timeframe_seconds=60,  # 1 minute
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 2, "event_time": "2026-12-28T10:05:00Z"},  # 5 minutes later
        ]
        result = rule.evaluate(events)
        assert result["matched"] is False

    def test_empty_events(self):
        rule = CorrelationRule(
            correlation_id="COR-004",
            name="Empty Rule",
            sequence=[{"match_conditions": {"EventID": 1}}],
        )
        result = rule.evaluate([])
        assert result["matched"] is False
        assert result["event_count"] == 0

    def test_disabled_rule(self):
        rule = CorrelationRule(
            correlation_id="COR-005",
            name="Disabled Rule",
            sequence=[{"match_conditions": {"EventID": 1}}],
            is_enabled=False,
        )
        result = rule.evaluate([{"EventID": 1}])
        assert result["matched"] is False
        assert result["evidence"].get("disabled") is True

    def test_missing_timestamps(self):
        rule = CorrelationRule(
            correlation_id="COR-006",
            name="No Timestamp Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
            timeframe_seconds=300,
        )
        events = [
            {"EventID": 1},  # no timestamp
            {"EventID": 2},  # no timestamp
        ]
        result = rule.evaluate(events)
        # Without timestamps, window can't be determined but events still match
        # sequence by order - should match since no time constraint can be violated
        assert result["matched"] is True

    def test_max_events_protection(self):
        rule = CorrelationRule(
            correlation_id="COR-007",
            name="Limit Rule",
            sequence=[{"match_conditions": {"EventID": 1}}],
            max_events=3,
        )
        events = [{"EventID": i} for i in range(100)]
        result = rule.evaluate(events)
        assert result["truncated"] is True
        assert result["event_count"] == 3
        assert result["matched"] is True

    def test_grouping_by_user(self):
        rule = CorrelationRule(
            correlation_id="COR-008",
            name="Grouped Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
            timeframe_seconds=300,
            group_by_fields=["actor_username"],
        )
        events = [
            {"EventID": 1, "actor_username": "alice", "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 2, "actor_username": "alice", "event_time": "2026-12-28T10:01:00Z"},
            {"EventID": 1, "actor_username": "bob", "event_time": "2026-12-28T10:00:00Z"},
            # Bob's EventID 2 is missing - should not match for bob
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        assert result["evidence"]["groups_evaluated"] == 2  # alice and bob

    def test_multiple_matching_events(self):
        rule = CorrelationRule(
            correlation_id="COR-009",
            name="Multi Match",
            sequence=[{"match_conditions": {"EventID": 1}}],
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 1, "event_time": "2026-12-28T10:01:00Z"},
            {"EventID": 1, "event_time": "2026-12-28T10:02:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True

    def test_severity_and_mitre_context(self):
        rule = CorrelationRule(
            correlation_id="COR-010",
            name="MITRE Rule",
            sequence=[{"match_conditions": {"EventID": 1}}],
            severity="critical",
            mitre_tactic="execution",
            mitre_technique="T1059",
        )
        result = rule.evaluate([{"EventID": 1}])
        assert result["severity"] == "critical"
        assert result["mitre_tactic"] == "execution"
        assert result["mitre_technique"] == "T1059"

    def test_evidence_contains_matched_events(self):
        rule = CorrelationRule(
            correlation_id="COR-011",
            name="Evidence Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        assert len(result["matched_events"]) == 2
        assert result["matched_events"][0]["EventID"] == 1
        assert result["matched_events"][1]["EventID"] == 2


class TestCorrelateEvents:
    """Tests for the multi-rule correlation helper."""

    def test_multiple_rules(self):
        rule1 = CorrelationRule(
            correlation_id="COR-100",
            name="Rule 1",
            sequence=[{"match_conditions": {"EventID": 1}}],
        )
        rule2 = CorrelationRule(
            correlation_id="COR-101",
            name="Rule 2",
            sequence=[{"match_conditions": {"EventID": 2}}],
        )
        events = [{"EventID": 1}, {"EventID": 2}]
        results = correlate_events(events, [rule1, rule2])
        assert len(results) == 2
        assert results[0]["matched"] is True
        assert results[1]["matched"] is True

    def test_disabled_rules_skipped(self):
        rule1 = CorrelationRule(
            correlation_id="COR-200",
            name="Enabled",
            sequence=[{"match_conditions": {"EventID": 1}}],
            is_enabled=True,
        )
        rule2 = CorrelationRule(
            correlation_id="COR-201",
            name="Disabled",
            sequence=[{"match_conditions": {"EventID": 1}}],
            is_enabled=False,
        )
        events = [{"EventID": 1}]
        results = correlate_events(events, [rule1, rule2])
        assert len(results) == 1
        assert results[0]["matched"] is True
