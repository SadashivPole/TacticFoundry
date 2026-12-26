"""Unit tests for detection rule evaluator.

Runs without PostgreSQL — tests evaluate_rule directly.
"""

from __future__ import annotations

import pytest

from tacticfoundry.detection.evaluator import evaluate_rule


class TestEvaluateRule:
    """Tests for evaluate_rule function."""

    def test_simple_equality_match(self):
        """Test exact equality match."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
            "condition": "selection",
        }
        event_data = {"EventID": 4624}
        assert evaluate_rule(detection, event_data) is True

    def test_simple_equality_no_match(self):
        """Test exact equality no match."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
            "condition": "selection",
        }
        event_data = {"EventID": 4625}
        assert evaluate_rule(detection, event_data) is False

    def test_contains_operator(self):
        """Test |contains operator."""
        detection = {
            "selection": {
                "CommandLine|contains": "EncodedCommand",
            },
            "condition": "selection",
        }
        event_data = {
            "CommandLine": "powershell -EncodedCommand AAA==",
        }
        assert evaluate_rule(detection, event_data) is True

    def test_contains_operator_no_match(self):
        """Test |contains operator no match."""
        detection = {
            "selection": {
                "CommandLine|contains": "EncodedCommand",
            },
            "condition": "selection",
        }
        event_data = {
            "CommandLine": "powershell -Command dir",
        }
        assert evaluate_rule(detection, event_data) is False

    def test_multiple_conditions_and(self):
        """Test multiple conditions in selection (AND semantics)."""
        detection = {
            "selection": {
                "EventID": 4624,
                "CommandLine|contains": "EncodedCommand",
            },
            "condition": "selection",
        }
        # Both match
        assert evaluate_rule(
            detection, {"EventID": 4624, "CommandLine": "powershell -EncodedCommand"}
        ) is True
        # Only EventID matches
        assert evaluate_rule(
            detection, {"EventID": 4624, "CommandLine": "dir"}
        ) is False
        # Only CommandLine matches
        assert evaluate_rule(
            detection, {"EventID": 4625, "CommandLine": "powershell -EncodedCommand"}
        ) is False

    def test_startswith_operator(self):
        """Test |startswith operator."""
        detection = {
            "selection": {
                "Image|startswith": "C:\\Windows\\System32\\",
            },
            "condition": "selection",
        }
        assert evaluate_rule(
            detection, {"Image": "C:\\Windows\\System32\\powershell.exe"}
        ) is True
        assert evaluate_rule(
            detection, {"Image": "C:\\Users\\admin\\powershell.exe"}
        ) is False

    def test_endswith_operator(self):
        """Test |endswith operator."""
        detection = {
            "selection": {
                "Image|endswith": "\\powershell.exe",
            },
            "condition": "selection",
        }
        assert evaluate_rule(
            detection, {"Image": "C:\\Windows\\System32\\powershell.exe"}
        ) is True
        assert evaluate_rule(
            detection, {"Image": "C:\\Windows\\System32\\cmd.exe"}
        ) is False

    def test_icontains_operator(self):
        """Test |icontains operator (case-insensitive)."""
        detection = {
            "selection": {
                "CommandLine|icontains": "encodedcommand",
            },
            "condition": "selection",
        }
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -EncodedCommand AAA=="}
        ) is True
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -encodedcommand aaa=="}
        ) is True

    def test_condition_and(self):
        """Test condition with AND between two selections."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
            "selection2": {
                "CommandLine|contains": "EncodedCommand",
            },
            "condition": "selection and selection2",
        }
        assert evaluate_rule(
            detection, {"EventID": 4624, "CommandLine": "powershell -EncodedCommand"}
        ) is True
        assert evaluate_rule(
            detection, {"EventID": 4624, "CommandLine": "dir"}
        ) is False
        assert evaluate_rule(
            detection, {"EventID": 4625, "CommandLine": "powershell -EncodedCommand"}
        ) is False

    def test_condition_or(self):
        """Test condition with OR between two selections."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
            "selection2": {
                "EventID": 4625,
            },
            "condition": "selection or selection2",
        }
        assert evaluate_rule(detection, {"EventID": 4624}) is True
        assert evaluate_rule(detection, {"EventID": 4625}) is True
        assert evaluate_rule(detection, {"EventID": 4626}) is False

    def test_condition_not(self):
        """Test condition with NOT."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
            "condition": "not selection",
        }
        assert evaluate_rule(detection, {"EventID": 4625}) is True
        assert evaluate_rule(detection, {"EventID": 4624}) is False

    def test_condition_1_of_selection_star(self):
        """Test condition with count-based '1 of selection*'."""
        detection = {
            "selection1": {
                "EventID": 4624,
            },
            "selection2": {
                "EventID": 4625,
            },
            "selection3": {
                "EventID": 4626,
            },
            "condition": "1 of selection*",
        }
        # Only one matches
        assert evaluate_rule(detection, {"EventID": 4624}) is True
        # Two match (impossible with single EventID, but test structure)
        assert evaluate_rule(detection, {"EventID": 4627}) is False

    def test_condition_2_of_selection_star(self):
        """Test condition with count-based '2 of selection*'."""
        detection = {
            "selection1": {
                "FieldA": "value1",
            },
            "selection2": {
                "FieldB": "value2",
            },
            "selection3": {
                "FieldC": "value3",
            },
            "condition": "2 of selection*",
        }
        # Two match
        assert evaluate_rule(
            detection, {"FieldA": "value1", "FieldB": "value2"}
        ) is True
        # Only one matches
        assert evaluate_rule(
            detection, {"FieldA": "value1"}
        ) is False
        # None match
        assert evaluate_rule(
            detection, {"FieldX": "valueX"}
        ) is False

    def test_missing_field(self):
        """Test missing field in event data."""
        detection = {
            "selection": {
                "NonexistentField": "value",
            },
            "condition": "selection",
        }
        assert evaluate_rule(detection, {"EventID": 4624}) is False

    def test_null_field(self):
        """Test null field value."""
        detection = {
            "selection": {
                "CommandLine|contains": "test",
            },
            "condition": "selection",
        }
        assert evaluate_rule(detection, {"CommandLine": None}) is False

    def test_empty_detection(self):
        """Test empty detection dict."""
        assert evaluate_rule({}, {}) is False

    def test_detection_without_condition(self):
        """Test detection without explicit condition (defaults to selection)."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
        }
        assert evaluate_rule(detection, {"EventID": 4624}) is True
        assert evaluate_rule(detection, {"EventID": 4625}) is False

    def test_contains_all_operator(self):
        """Test |contains_all operator."""
        detection = {
            "selection": {
                "CommandLine|contains_all": "EncodedCommand",
            },
            "condition": "selection",
        }
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -EncodedCommand"}
        ) is True
        # List version
        detection["selection"]["CommandLine|contains_all"] = [
            "Encoded",
            "Command",
        ]
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -EncodedCommand"}
        ) is True
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -EncodedOnly"}
        ) is False

    def test_contains_any_operator(self):
        """Test |contains_any operator."""
        detection = {
            "selection": {
                "CommandLine|contains_any": ["EncodedCommand", "Invoke-Expression"],
            },
            "condition": "selection",
        }
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -EncodedCommand"}
        ) is True
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -Invoke-Expression"}
        ) is True
        assert evaluate_rule(
            detection, {"CommandLine": "powershell -Command dir"}
        ) is False

    def test_nested_field_access(self):
        """Test nested field access with dot notation."""
        detection = {
            "selection": {
                "process.name": "powershell.exe",
            },
            "condition": "selection",
        }
        assert evaluate_rule(
            detection, {"process": {"name": "powershell.exe"}}
        ) is True
        assert evaluate_rule(
            detection, {"process": {"name": "cmd.exe"}}
        ) is False

    def test_list_value_equality(self):
        """Test equality with list value (member check)."""
        detection = {
            "selection": {
                "EventID": [4624, 4625, 4626],
            },
            "condition": "selection",
        }
        assert evaluate_rule(detection, {"EventID": 4625}) is True
        assert evaluate_rule(detection, {"EventID": 4627}) is False


class TestEvaluateRuleEdgeCases:
    """Edge case tests for evaluate_rule."""

    def test_none_detection(self):
        """Test None detection returns False."""
        assert evaluate_rule(None, {"EventID": 1}) is False

    def test_none_event_data(self):
        """Test None event data."""
        detection = {
            "selection": {
                "EventID": 1,
            },
            "condition": "selection",
        }
        # _get_field returns None for non-dict, so no match
        assert evaluate_rule(detection, None) is False

    def test_case_sensitive_equality(self):
        """Test equality is case-sensitive."""
        detection = {
            "selection": {
                "CommandLine": "powershell.exe",
            },
            "condition": "selection",
        }
        assert evaluate_rule(detection, {"CommandLine": "powershell.exe"}) is True
        assert evaluate_rule(detection, {"CommandLine": "PowerShell.EXE"}) is False

    def test_integer_values(self):
        """Test integer field values."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
            "condition": "selection",
        }
        assert evaluate_rule(detection, {"EventID": 4624}) is True
        assert evaluate_rule(detection, {"EventID": "4624"}) is False  # string vs int

    def test_complex_condition_combined(self):
        """Test complex combined condition."""
        detection = {
            "selection": {
                "EventID": 4624,
            },
            "selection2": {
                "CommandLine|contains": "EncodedCommand",
            },
            "selection3": {
                "User|contains": "admin",
            },
            "condition": "selection and (selection2 or selection3)",
        }
        # EventID matches and CommandLine matches
        assert evaluate_rule(
            detection,
            {
                "EventID": 4624,
                "CommandLine": "powershell -EncodedCommand",
            },
        ) is True
        # EventID matches and User matches
        assert evaluate_rule(
            detection,
            {
                "EventID": 4624,
                "User": "admin",
            },
        ) is True
        # EventID matches but neither CommandLine nor User
        assert evaluate_rule(
            detection,
            {
                "EventID": 4624,
                "CommandLine": "dir",
            },
        ) is False
