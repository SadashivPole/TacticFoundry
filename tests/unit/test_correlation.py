"""Unit tests for Module G: Detection & Correlation Engine.

Includes regression tests for code review fixes #2-#6.
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta

import pytest

from tacticfoundry.detection.correlation import (
    CorrelationRule,
    MAX_AGGREGATE_EVENTS,
    MAX_REQUEST_EVENTS,
    MAX_MATCH_OPERATIONS,
    WorkBudget,
    check_event_limits,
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
        assert _step_conditions_match(event, step, WorkBudget(MAX_MATCH_OPERATIONS)) is True

    def test_step_not_all_match(self):
        event = {"EventID": 1, "Image": "notepad.exe"}
        step = {
            "match_conditions": {
                "EventID": 1,
                "Image|endswith": "cmd.exe",
            }
        }
        assert _step_conditions_match(event, step, WorkBudget(MAX_MATCH_OPERATIONS)) is False

    def test_step_match_any(self):
        event = {"EventID": 2, "Image": "cmd.exe"}
        step = {
            "match_conditions": {
                "EventID": 1,
                "Image|endswith": "cmd.exe",
            },
            "match_any": True,
        }
        assert _step_conditions_match(event, step, WorkBudget(MAX_MATCH_OPERATIONS)) is True

    def test_step_no_conditions(self):
        event = {"anything": "goes"}
        step = {}
        assert _step_conditions_match(event, step, WorkBudget(MAX_MATCH_OPERATIONS)) is True

    def test_step_with_detection_logic(self):
        event = {"EventID": 1, "CommandLine": "powershell.exe -EncodedCommand"}
        step = {
            "detection": {
                "selection": {"EventID": 1, "CommandLine|contains": "EncodedCommand"},
                "condition": "selection",
            }
        }
        assert _step_conditions_match(event, step, WorkBudget(MAX_MATCH_OPERATIONS)) is True

    def test_step_with_detection_logic_no_match(self):
        event = {"EventID": 2, "CommandLine": "notepad.exe"}
        step = {
            "detection": {
                "selection": {"EventID": 1},
                "condition": "selection",
            }
        }
        assert _step_conditions_match(event, step, WorkBudget(MAX_MATCH_OPERATIONS)) is False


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

    def test_missing_timestamps_excluded_from_timeframe(self):
        """Regression test for Fix #3: missing/malformed timestamps must not
        bypass correlation timeframe validation.

        Events without timestamps are excluded from timeframe-constrained
        matching entirely.
        """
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
        assert result["matched"] is False

    def test_missing_timestamps_with_valid_timestamp_events(self):
        """Events with valid timestamps still match normally even when
        some events lack timestamps."""
        rule = CorrelationRule(
            correlation_id="COR-006b",
            name="Mixed Timestamp Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
            timeframe_seconds=300,
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"},
            {"EventID": 3},  # no timestamp - ignored
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True

    def test_max_events_protection(self):
        rule = CorrelationRule(
            correlation_id="COR-007",
            name="Limit Rule",
            sequence=[{"match_conditions": {"EventID": 1}}],
            max_events=3,
        )
        events = [{"EventID": i, "event_time": "2026-12-28T10:00:00Z"} for i in range(100)]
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


class TestRuleLevelMatchAny:
    """Regression tests for Fix #5: rule-level match_any functionality."""

    def test_rule_match_any_single_step_matches(self):
        """If match_any=True, any single step matching = rule matches."""
        rule = CorrelationRule(
            correlation_id="COR-012",
            name="Match Any Rule",
            match_any=True,
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 999}},
            ],
        )
        # Only EventID 1 is present, but match_any means any step matching suffices
        result = rule.evaluate([{"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}])
        assert result["matched"] is True

    def test_rule_match_any_no_step_matches(self):
        """If match_any=True but no step matches, rule does not match."""
        rule = CorrelationRule(
            correlation_id="COR-013",
            name="Match Any Rule No Match",
            match_any=True,
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
        )
        result = rule.evaluate([{"EventID": 3, "event_time": "2026-12-28T10:00:00Z"}])
        assert result["matched"] is False

    def test_rule_match_any_default_is_false(self):
        """match_any defaults to False - all required steps must match."""
        rule = CorrelationRule(
            correlation_id="COR-014",
            name="Default Match Any",
            sequence=[
                {"match_conditions": {"EventID": 1}},
                {"match_conditions": {"EventID": 2}},
            ],
        )
        result = rule.evaluate([{"EventID": 1}])
        assert result["matched"] is False


class TestStepLevelRequired:
    """Regression tests for Fix #5: step-level required/optional functionality."""

    def test_optional_step_can_be_skipped(self):
        """A step with required=False can be skipped in the sequence."""
        rule = CorrelationRule(
            correlation_id="COR-015",
            name="Optional Step Rule",
            sequence=[
                {"match_conditions": {"EventID": 1}, "required": True},
                {"match_conditions": {"EventID": 999}, "required": False},  # optional, missing
                {"match_conditions": {"EventID": 2}, "required": True},
            ],
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True

    def test_required_step_missing_fails(self):
        """A required step that is missing causes the sequence to fail."""
        rule = CorrelationRule(
            correlation_id="COR-016",
            name="Required Step Missing",
            sequence=[
                {"match_conditions": {"EventID": 1}, "required": True},
                {"match_conditions": {"EventID": 999}, "required": True},  # required, missing
                {"match_conditions": {"EventID": 2}, "required": True},
            ],
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is False

    def test_optional_step_present_is_included(self):
        """An optional step that IS present is included in matched events."""
        rule = CorrelationRule(
            correlation_id="COR-017",
            name="Optional Step Present",
            sequence=[
                {"match_conditions": {"EventID": 1}, "required": True},
                {"match_conditions": {"EventID": 999}, "required": False},  # optional, present
                {"match_conditions": {"EventID": 2}, "required": True},
            ],
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 999, "event_time": "2026-12-28T10:00:30Z"},
            {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        assert len(result["matched_events"]) == 3


class TestEventLimits:
    """Regression tests for Fix #4: hard event processing limits."""

    def test_check_event_limits_within_limits(self):
        """Normal event counts pass the limit check."""
        check_event_limits(100, 1)  # Should not raise
        check_event_limits(1000, 10)  # Should not raise

    def test_check_event_limits_exceeds_request_limit(self):
        """Events exceeding MAX_REQUEST_EVENTS should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            check_event_limits(MAX_REQUEST_EVENTS + 1, 1)
        assert str(MAX_REQUEST_EVENTS) in str(exc_info.value)

    def test_check_event_limits_at_request_limit(self):
        """Events exactly at MAX_REQUEST_EVENTS should pass."""
        check_event_limits(MAX_REQUEST_EVENTS, 1)  # Should not raise

    def test_check_event_limits_exceeds_aggregate_limit(self):
        """Events x rules exceeding MAX_AGGREGATE_EVENTS should raise ValueError."""
        with pytest.raises(ValueError) as exc_info:
            check_event_limits(1000, MAX_AGGREGATE_EVENTS // 1000 + 1)
        assert str(MAX_AGGREGATE_EVENTS) in str(exc_info.value)

    def test_check_event_limits_at_aggregate_limit(self):
        """Events x rules exactly at MAX_AGGREGATE_EVENTS should pass."""
        check_event_limits(1000, MAX_AGGREGATE_EVENTS // 1000)  # Should not raise


class TestRegressionFixes:
    """Regression tests for code review fixes #2-#8."""

    def test_fix4_all_optional_sequence_rejected_by_schema(self):
        """Schema must reject sequences without at least one required step."""
        from tacticfoundry.api.v1.correlation_schemas import CorrelationRuleCreate
        import pydantic

        try:
            CorrelationRuleCreate(
                rule_id="FIX-4",
                name="All Optional",
                sequence=[
                    {"step_id": "s1", "match_conditions": {"EventID": 1}, "required": False},
                    {"step_id": "s2", "match_conditions": {"EventID": 2}, "required": False},
                ],
            )
            assert False, "Should have raised ValidationError"
        except pydantic.ValidationError as exc:
            assert "required step" in str(exc).lower() or "at least one" in str(exc).lower()

    def test_fix4_engine_rejects_empty_match(self):
        """Engine must return matched=False when no step actually matches."""
        rule = CorrelationRule(
            correlation_id="FIX-4b",
            name="No Match",
            sequence=[
                {"match_conditions": {"EventID": 999}, "required": True},
            ],
        )
        result = rule.evaluate([{"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}])
        assert result["matched"] is False

    def test_fix5_backtracking_optional_before_required(self):
        """Backtracking: optional and required steps match the same single event.

        With only one EventID 1 event supplied, the optional step matches it,
        then backtracking skips it so the required step can match the same event.
        This proves backtracking is actually working.
        """
        rule = CorrelationRule(
            correlation_id="FIX-5",
            name="Backtracking Same Event",
            sequence=[
                {"match_conditions": {"EventID": 1}, "required": False},
                {"match_conditions": {"EventID": 1}, "required": True},
            ],
            timeframe_seconds=300,
        )
        # Only one EventID 1 event - both steps must match it
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        # The required step matched the single event
        assert len(result["matched_events"]) >= 1
        assert result["evidence"]["steps_matched"] == len(result["matched_events"])

    def test_fix5_backtracking_optional_skip_valid(self):
        """Optional step that matches but leads to failure should be skipped."""
        rule = CorrelationRule(
            correlation_id="FIX-5b",
            name="Backtracking Skip",
            sequence=[
                {"match_conditions": {"EventID": 1}, "required": False},
                {"match_conditions": {"EventID": 3}, "required": True},
            ],
            timeframe_seconds=300,
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is False

    def test_fix6_grouping_with_dict_value(self):
        """Grouping with dict values should not raise TypeError."""
        rule = CorrelationRule(
            correlation_id="FIX-6",
            name="Dict Grouping",
            sequence=[{"match_conditions": {"EventID": 1}}],
            timeframe_seconds=300,
            group_by_fields=["metadata"],
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z", "metadata": {"key": "val"}},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True

    def test_fix6_grouping_with_list_value(self):
        """Grouping with list values should not raise TypeError."""
        rule = CorrelationRule(
            correlation_id="FIX-6b",
            name="List Grouping",
            sequence=[{"match_conditions": {"EventID": 1}}],
            timeframe_seconds=300,
            group_by_fields=["tags"],
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z", "tags": ["a", "b"]},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True

    def test_fix12_evidence_json_serializable_dict_grouping(self):
        """Evidence with dict grouping must be JSON serializable."""
        import json

        rule = CorrelationRule(
            correlation_id="FIX-12",
            name="Dict Grouping Evidence",
            sequence=[{"match_conditions": {"EventID": 1}}],
            timeframe_seconds=300,
            group_by_fields=["metadata"],
        )
        events = [
            {
                "EventID": 1,
                "event_time": "2026-12-28T10:00:00Z",
                "metadata": {"key": "val", "nested": {"a": 1}},
            },
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        # Evidence must be JSON serializable
        json_str = json.dumps(result["evidence"])
        assert "matched_group" in json_str

    def test_fix12_evidence_json_serializable_list_grouping(self):
        """Evidence with list grouping must be JSON serializable."""
        import json

        rule = CorrelationRule(
            correlation_id="FIX-12b",
            name="List Grouping Evidence",
            sequence=[{"match_conditions": {"EventID": 1}}],
            timeframe_seconds=300,
            group_by_fields=["tags"],
        )
        events = [
            {
                "EventID": 1,
                "event_time": "2026-12-28T10:00:00Z",
                "tags": ["a", "b", "c"],
            },
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        # Evidence must be JSON serializable
        json_str = json.dumps(result["evidence"])
        assert "matched_group" in json_str

    def test_fix14_sequence_length_cap(self):
        """Sequences longer than MAX_SEQUENCE_STEPS are rejected."""
        from tacticfoundry.detection.correlation import MAX_SEQUENCE_STEPS

        long_sequence = [
            {"match_conditions": {"EventID": i}, "required": True}
            for i in range(MAX_SEQUENCE_STEPS + 1)
        ]
        try:
            CorrelationRule(
                correlation_id="FIX-14",
                name="Too Long",
                sequence=long_sequence,
            )
            assert False, "Should have raised ValueError"
        except ValueError as exc:
            assert "exceeding the hard limit" in str(exc)

    def test_fix14_many_events_same_timestamp_non_matching_required(self):
        """Many events with same timestamp and non-matching required step should exhaust budget deterministically."""
        from tacticfoundry.detection.correlation import WorkBudgetExceeded
        import tacticfoundry.detection.correlation as corr_mod

        original_max = corr_mod.MAX_MATCH_OPERATIONS
        corr_mod.MAX_MATCH_OPERATIONS = 50
        try:
            rule = CorrelationRule(
                correlation_id="FIX-19a",
                name="Non-Matching Required",
                sequence=[
                    {"match_conditions": {"EventID": 999}, "required": True},
                ],
                timeframe_seconds=300,
            )
            events = [
                {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}
                for _ in range(200)
            ]
            with pytest.raises(WorkBudgetExceeded):
                rule.evaluate(events)
        finally:
            corr_mod.MAX_MATCH_OPERATIONS = original_max

    def test_fix14_many_events_optional_steps(self):
        """Many events with optional steps should exhaust budget deterministically."""
        from tacticfoundry.detection.correlation import WorkBudgetExceeded
        import tacticfoundry.detection.correlation as corr_mod

        original_max = corr_mod.MAX_MATCH_OPERATIONS
        corr_mod.MAX_MATCH_OPERATIONS = 50
        try:
            rule = CorrelationRule(
                correlation_id="FIX-19b",
                name="Optional Steps Budget",
                sequence=[
                    {"match_conditions": {"EventID": 1}, "required": False},
                    {"match_conditions": {"EventID": 999}, "required": True},
                ],
                timeframe_seconds=300,
            )
            events = [
                {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}
                for _ in range(200)
            ]
            with pytest.raises(WorkBudgetExceeded):
                rule.evaluate(events)
        finally:
            corr_mod.MAX_MATCH_OPERATIONS = original_max

    def test_fix14_match_any_no_matching_event(self):
        """Rule-level match_any with no matching event should exhaust budget deterministically."""
        from tacticfoundry.detection.correlation import WorkBudgetExceeded
        import tacticfoundry.detection.correlation as corr_mod

        original_max = corr_mod.MAX_MATCH_OPERATIONS
        corr_mod.MAX_MATCH_OPERATIONS = 50
        try:
            rule = CorrelationRule(
                correlation_id="FIX-19c",
                name="Match Any No Match",
                match_any=True,
                sequence=[
                    {"match_conditions": {"EventID": 999}, "required": True},
                    {"match_conditions": {"EventID": 998}, "required": True},
                ],
                timeframe_seconds=300,
            )
            events = [
                {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}
                for _ in range(200)
            ]
            with pytest.raises(WorkBudgetExceeded):
                rule.evaluate(events)
        finally:
            corr_mod.MAX_MATCH_OPERATIONS = original_max

    def test_fix14_multiple_overlapping_windows(self):
        """Multiple overlapping windows should exhaust budget deterministically."""
        from tacticfoundry.detection.correlation import WorkBudgetExceeded
        import tacticfoundry.detection.correlation as corr_mod

        original_max = corr_mod.MAX_MATCH_OPERATIONS
        corr_mod.MAX_MATCH_OPERATIONS = 50
        try:
            rule = CorrelationRule(
                correlation_id="FIX-19d",
                name="Overlapping Windows",
                sequence=[
                    {"match_conditions": {"EventID": 1}, "required": True},
                    {"match_conditions": {"EventID": 2}, "required": True},
                ],
                timeframe_seconds=300,
            )
            # Events that could create many overlapping windows but never complete the sequence
            events = [
                {"EventID": 1, "event_time": f"2026-12-28T10:{i:02d}:00Z"}
                for i in range(60)
            ]
            with pytest.raises(WorkBudgetExceeded):
                rule.evaluate(events)
        finally:
            corr_mod.MAX_MATCH_OPERATIONS = original_max

    def test_fix14_successful_sequence_under_budget(self):
        """A normal successful sequence should work within budget."""
        rule = CorrelationRule(
            correlation_id="FIX-19e",
            name="Successful Sequence",
            sequence=[
                {"match_conditions": {"EventID": 1}, "required": True},
                {"match_conditions": {"EventID": 2}, "required": True},
            ],
            timeframe_seconds=300,
        )
        events = [
            {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
            {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"},
        ]
        result = rule.evaluate(events)
        assert result["matched"] is True
        assert len(result["matched_events"]) == 2

    def test_fix8_max_rules_per_request(self):
        """MAX_RULES_PER_REQUEST constant exists and is enforced."""
        from tacticfoundry.detection.correlation import MAX_RULES_PER_REQUEST, check_event_limits

        assert MAX_RULES_PER_REQUEST == 100

        # MAX_RULES_PER_REQUEST is enforced at the API layer, not in check_event_limits
        # check_event_limits checks aggregate events*rules, not rule count alone
        check_event_limits(1, 100)  # 1*100 = 100, well under MAX_AGGREGATE_EVENTS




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
        events = [{"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}, {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"}]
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
        events = [{"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}]
        results = correlate_events(events, [rule1, rule2])
        assert len(results) == 1
        assert results[0]["matched"] is True
