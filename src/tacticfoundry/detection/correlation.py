"""Module G: Detection & Correlation Engine.

Correlates multiple ingested events over time or sequence to detect complex
multi-stage attacks. Supports ordered sequence detection, timestamp-aware
correlation windows, attribute-based grouping, multiple matching conditions,
Sigma-compatible rule evaluation, correlation evidence, severity and MITRE
ATT&CK context, safe timestamp handling, and protection against unbounded
event processing.

This module performs detection and correlation only. It does NOT create
alerts, incidents, or execute response actions — those are handled by
Modules H, I, and J respectively.
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from tacticfoundry.detection.evaluator import evaluate_rule


class WorkBudgetExceeded(Exception):
    """Raised when the deterministic work budget is exceeded."""


class WorkBudget:
    """Deterministic work budget for correlation matching.

    Charges for every event inspection, condition evaluation, and window
    operation across all groups and windows. The budget never resets
    between windows.
    """

    def __init__(self, max_operations: int) -> None:
        self.max_operations = max_operations
        self.operations = 0

    def charge(self, count: int = 1) -> None:
        """Charge operations against the budget."""
        self.operations += count
        if self.operations > self.max_operations:
            raise WorkBudgetExceeded(
                f"Work budget exceeded ({self.max_operations} operations); "
                f"sequence or event window too complex"
            )


def _parse_timestamp(value: Any) -> Optional[datetime]:
    """Parse a timestamp value into a timezone-aware UTC datetime.

    Handles:
    - datetime objects (naive -> UTC, aware -> converted to UTC)
    - ISO 8601 strings
    - Unix timestamps (int/float)
    - None / missing / malformed -> None

    Never raises for malformed input; returns None so callers can decide
    how to handle events without usable timestamps.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
        try:
            return datetime.fromtimestamp(float(s), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _get_field(data: dict[str, Any], field: str) -> Any:
    """Get a field value from a nested dict using dot notation.

    Returns None if the field path does not exist.
    """
    parts = field.split(".")
    current: Any = data
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _parse_field_op(field: str) -> tuple[str, str]:
    """Split a Sigma-style field name into (base_field, operator).

    'CommandLine|contains' -> ('CommandLine', 'contains')
    'EventID' -> ('EventID', '')
    """
    if "|" in field:
        base, op = field.rsplit("|", 1)
        return base, op
    return field, ""


def _condition_matches(actual: Any, expected: Any, op: str, budget: WorkBudget) -> bool:
    """Evaluate a single field condition against an actual value.

    Charges 1 operation against the budget for each condition evaluation.
    """
    budget.charge(1)

    if op == "" or op == "eq":
        if isinstance(expected, list):
            return actual in expected
        return actual == expected
    if op in ("contains", "icontains"):
        if actual is None:
            return False
        if isinstance(expected, list):
            return all(str(e).lower() in str(actual).lower() for e in expected)
        return str(expected).lower() in str(actual).lower()
    if op == "startswith":
        if actual is None:
            return False
        if isinstance(expected, list):
            return all(str(actual).lower().startswith(str(e).lower()) for e in expected)
        return str(actual).lower().startswith(str(expected).lower())
    if op == "endswith":
        if actual is None:
            return False
        if isinstance(expected, list):
            return all(str(actual).lower().endswith(str(e).lower()) for e in expected)
        return str(actual).lower().endswith(str(expected).lower())
    if op == "contains_all":
        if actual is None:
            return False
        if isinstance(expected, str):
            expected = [expected]
        return all(str(e).lower() in str(actual).lower() for e in expected)
    if op == "contains_any":
        if actual is None:
            return False
        if isinstance(expected, str):
            expected = [expected]
        return any(str(e).lower() in str(actual).lower() for e in expected)
    return actual == expected


def _step_conditions_match(event: dict[str, Any], step: dict[str, Any], budget: WorkBudget) -> bool:
    """Determine whether an event matches a correlation step's conditions.

    Charges operations against the budget for each field condition and
    detection logic evaluation.
    """
    match_conditions = step.get("match_conditions") or {}
    match_any = step.get("match_any", False)
    detection = step.get("detection")

    condition_results: list[bool] = []

    for field_expr, expected in match_conditions.items():
        base_field, op = _parse_field_op(field_expr)
        actual_val = _get_field(event, base_field)
        condition_results.append(_condition_matches(actual_val, expected, op, budget))

    if detection is not None and isinstance(detection, dict):
        budget.charge(1)  # detection logic evaluation
        condition_results.append(evaluate_rule(detection, event))

    if not condition_results:
        return True

    if match_any:
        return any(condition_results)
    return all(condition_results)


def _canonicalize(value: Any) -> Any:
    """Convert a JSON-compatible value to a hashable form.

    dict -> frozenset of (key, canonicalized_value) tuples
    list -> tuple of canonicalized values
    scalars (str, int, float, bool, None) -> as-is
    """
    if isinstance(value, dict):
        return frozenset((k, _canonicalize(v)) for k, v in sorted(value.items()))
    if isinstance(value, list):
        return tuple(_canonicalize(v) for v in value)
    return value


def _jsonify(value: Any) -> Any:
    """Convert a canonicalized value back to a JSON-serializable form.

    dict -> dict (reconstructed from canonicalized frozenset of pairs)
    list -> list (reconstructed from canonicalized tuple)
    scalars -> as-is

    Recursively preserves nested dictionaries and lists so that grouping
    evidence round-trips through JSONB unchanged.
    """
    if isinstance(value, frozenset):
        return {k: _jsonify(v) for k, v in sorted(value)}
    if isinstance(value, tuple):
        return [_jsonify(v) for v in value]
    return value


def _group_key(event: dict[str, Any], group_by_fields: list[str]) -> tuple:
    """Compute a grouping key for an event based on the specified fields.

    Missing fields produce None components. Dict/list values are canonicalized
    to hashable forms so they can be used as dictionary keys.
    """
    return tuple(_canonicalize(_get_field(event, f)) for f in group_by_fields)


def _sort_events_by_time(
    events: list[dict[str, Any]],
) -> list[tuple[Optional[datetime], dict[str, Any]]]:
    """Sort events by parsed timestamp, stable for equal timestamps.

    Events with unparseable timestamps are sorted to the end.
    """
    decorated: list[tuple[Optional[datetime], dict[str, Any]]] = []
    for ev in events:
        ts = _parse_timestamp(
            _get_field(ev, "event_time")
            or ev.get("timestamp")
            or ev.get("@timestamp")
        )
        decorated.append((ts, ev))
    decorated.sort(
        key=lambda x: (
            x[0] is None,
            x[0] if x[0] is not None else datetime.min.replace(tzinfo=timezone.utc),
        )
    )
    return decorated


class CorrelationRule:
    """A correlation rule that matches ordered event sequences within a time window."""

    def __init__(
        self,
        correlation_id: str,
        name: str,
        sequence: list[dict[str, Any]],
        *,
        description: str | None = None,
        timeframe_seconds: int = 300,
        max_events: int = 10000,
        group_by_fields: list[str] | None = None,
        severity: str = "medium",
        mitre_tactic: str | None = None,
        mitre_technique: str | None = None,
        mitre_technique_sub: str | None = None,
        tags: list[str] | None = None,
        references: list[str] | None = None,
        is_enabled: bool = True,
        match_any: bool = False,
    ):
        self.correlation_id = correlation_id
        self.name = name
        self.description = description
        self.sequence = sequence
        self.timeframe_seconds = timeframe_seconds
        self.max_events = max_events
        self.group_by_fields = group_by_fields or []
        self.severity = severity
        self.mitre_tactic = mitre_tactic
        self.mitre_technique = mitre_technique
        self.mitre_technique_sub = mitre_technique_sub
        self.tags = tags or []
        self.references = references or []
        self.is_enabled = is_enabled
        self.match_any = match_any
        if not self.sequence:
            raise ValueError("Sequence must contain at least one step")
        if not any(step.get("required", True) for step in self.sequence):
            raise ValueError("Sequence must contain at least one required step")
        if len(self.sequence) > MAX_SEQUENCE_STEPS:
            raise ValueError(
                f"Sequence has {len(self.sequence)} steps, exceeding the hard limit of {MAX_SEQUENCE_STEPS}"
            )

    def _match_sequence_in_window(
        self,
        window_events: list[tuple[Optional[datetime], dict[str, Any]]],
        budget: WorkBudget,
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Attempt to match the ordered sequence within a time-sorted window.

        Supports:
        - Rule-level match_any: any single step matching any event = rule matches
        - Step-level required=False: non-required steps can be skipped with backtracking

        Uses recursive backtracking so that an optional step match does not
        consume an event needed by a later required step.

        Charges operations against the budget for every event inspection
        and condition evaluation.

        Returns (matched, matched_events).
        """
        if not self.sequence:
            return False, []

        # Rule-level match_any: any single step matching = rule matches
        if self.match_any:
            for step in self.sequence:
                for _, ev in window_events:
                    budget.charge(1)  # event inspection
                    if _step_conditions_match(ev, step, budget):
                        return True, [ev]
            return False, []

        # Backtracking matcher for ordered sequences with optional steps
        n_steps = len(self.sequence)
        n_events = len(window_events)

        def backtrack(step_idx: int, event_idx: int, matched: list[dict[str, Any]]) -> bool:
            """Try to match steps[step_idx:] starting from events[event_idx:]."""
            if step_idx >= n_steps:
                # All steps processed - must have matched at least one
                return len(matched) > 0

            step = self.sequence[step_idx]
            step_required = step.get("required", True)

            # Try matching this step at each event position
            for i in range(event_idx, n_events):
                _, ev = window_events[i]
                budget.charge(1)  # event inspection
                if _step_conditions_match(ev, step, budget):
                    # Take this match
                    matched.append(ev)
                    if backtrack(step_idx + 1, i + 1, matched):
                        return True
                    matched.pop()  # backtrack

                    # If step is optional, also try skipping it
                    if not step_required:
                        if backtrack(step_idx + 1, event_idx, matched):
                            return True
                        return False

            # No match found for this step
            if step_required:
                return False
            # Optional step not found - try skipping it entirely
            return backtrack(step_idx + 1, event_idx, matched)

        matched_events: list[dict[str, Any]] = []
        if backtrack(0, 0, matched_events):
            return True, matched_events
        return False, []

    def evaluate(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Evaluate correlation against a list of events.

        Returns a result dict with matched status, matched events, and evidence.

        Raises WorkBudgetExceeded if the deterministic work budget is
        exceeded during matching.
        """
        result: dict[str, Any] = {
            "matched": False,
            "correlation_id": self.correlation_id,
            "rule_id": self.correlation_id,
            "rule_name": self.name,
            "description": self.description,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "mitre_technique_sub": self.mitre_technique_sub,
            "matched_events": [],
            "evidence": {
                "timeframe_seconds": self.timeframe_seconds,
                "group_by_fields": self.group_by_fields,
                "groups_evaluated": 0,
                "total_events_received": len(events),
                "truncated": False,
                "match_window_seconds": None,
                "first_event_time": None,
                "last_event_time": None,
            },
            "event_count": 0,
            "groups_evaluated": 0,
            "truncated": False,
        }

        if not self.is_enabled:
            result["evidence"]["disabled"] = True
            return result

        if not events:
            return result

        truncated = False
        working_events = events
        if len(events) > self.max_events:
            working_events = events[: self.max_events]
            truncated = True
            result["truncated"] = True
            result["evidence"]["truncated"] = True

        result["event_count"] = len(working_events)

        parsed_events = _sort_events_by_time(working_events)

        real_times = [t for t, _ in parsed_events if t is not None]
        if real_times:
            result["evidence"]["first_event_time"] = real_times[0].isoformat()
            result["evidence"]["last_event_time"] = real_times[-1].isoformat()

        if self.group_by_fields:
            groups: dict[tuple, list[tuple[Optional[datetime], dict[str, Any]]]] = {}
            for ts, ev in parsed_events:
                key = _group_key(ev, self.group_by_fields)
                groups.setdefault(key, []).append((ts, ev))
        else:
            groups = {"__ungrouped__": parsed_events}

        result["groups_evaluated"] = len(groups)
        result["evidence"]["groups_evaluated"] = len(groups)

        timeframe = timedelta(seconds=self.timeframe_seconds)
        # Single work budget shared across ALL windows — never resets
        budget = WorkBudget(MAX_MATCH_OPERATIONS)

        for group_key, group_events in groups.items():
            n = len(group_events)
            right = 0
            for left in range(n):
                left_ts = group_events[left][0]
                # Events without a usable timestamp cannot be bounded by the
                # timeframe, so they are excluded from timeframe-constrained
                # matching entirely.
                if left_ts is None:
                    continue
                if right < left:
                    right = left
                while right < n:
                    right_ts = group_events[right][0]
                    if right_ts is None:
                        # Cannot determine if this event is within the window;
                        # stop expanding the right boundary.
                        break
                    budget.charge(1)  # window boundary check
                    if (right_ts - left_ts) <= timeframe:
                        right += 1
                    else:
                        break
                window = group_events[left:right]
                # Minimum events needed: 1 for match_any, else the count of
                # required steps (optional steps may be skipped).
                if self.match_any:
                    min_window_size = 1
                else:
                    min_window_size = sum(
                        1 for s in self.sequence if s.get("required", True)
                    )
                if len(window) < min_window_size:
                    continue
                matched, matched_events = self._match_sequence_in_window(window, budget)
                if matched:
                    result["matched"] = True
                    result["matched_events"] = matched_events
                    match_times = [
                        _parse_timestamp(
                            _get_field(ev, "event_time")
                            or ev.get("timestamp")
                            or ev.get("@timestamp")
                        )
                        for ev in matched_events
                    ]
                    real_match_times = [t for t in match_times if t is not None]
                    if real_match_times:
                        span = (max(real_match_times) - min(real_match_times)).total_seconds()
                        result["evidence"]["match_window_seconds"] = span
                    result["evidence"]["matched_group"] = (
                        _jsonify(group_key) if self.group_by_fields else "ungrouped"
                    )
                    result["evidence"]["steps_matched"] = len(matched_events)
                    return result

        return result


def correlate_events(
    events: list[dict[str, Any]],
    rules: list[CorrelationRule],
) -> list[dict[str, Any]]:
    """Evaluate multiple correlation rules against a set of events.

    Returns a list of result dicts (one per rule).
    """
    return [rule.evaluate(events) for rule in rules if rule.is_enabled]


# Hard processing limits (request-level and aggregate)
MAX_REQUEST_EVENTS = 50000  # Hard cap on events in a single evaluate call
MAX_AGGREGATE_EVENTS = 100000  # Hard cap on aggregate events across all rules
MAX_RULES_PER_REQUEST = 100  # Hard cap on rules evaluated per request
MAX_SEQUENCE_STEPS = 50  # Hard cap on correlation sequence steps
MAX_MATCH_OPERATIONS = 1000000  # Hard cap on match operations per rule evaluation


def check_event_limits(event_count: int, rule_count: int) -> None:
    """Enforce hard request-level and aggregate event processing limits.

    Raises ValueError if limits would be exceeded.
    """
    if event_count > MAX_REQUEST_EVENTS:
        raise ValueError(
            f"Request contains {event_count} events, exceeding the hard limit of {MAX_REQUEST_EVENTS}"
        )
    # Aggregate limit: events * rules must not exceed MAX_AGGREGATE_EVENTS
    if event_count * rule_count > MAX_AGGREGATE_EVENTS:
        raise ValueError(
            f"Aggregate event processing would exceed the hard limit of {MAX_AGGREGATE_EVENTS} "
            f"({event_count} events x {rule_count} rules)"
        )


__all__ = [
    "CorrelationRule",
    "correlate_events",
    "_parse_timestamp",
    "_get_field",
    "_step_conditions_match",
    "_group_key",
    "_sort_events_by_time",
    "WorkBudget",
    "WorkBudgetExceeded",
    "MAX_REQUEST_EVENTS",
    "MAX_AGGREGATE_EVENTS",
    "MAX_RULES_PER_REQUEST",
    "MAX_SEQUENCE_STEPS",
    "MAX_MATCH_OPERATIONS",
    "check_event_limits",
]
