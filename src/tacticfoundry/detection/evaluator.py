"""Detection rule evaluator.

Evaluates DetectionRule detection logic (Sigma-style) against event data.
Returns whether the rule fires (matches) for a given event.

Detection logic format (from Sigma):
{
    "selection": {
        "CommandLine|contains": "EncodedCommand",
        "EventID": 4624
    },
    "condition": "selection"
}

Field operators (suffix after |):
    (none)        — exact equality
    |contains     — substring match
    |icontains    — case-insensitive substring match
    |startswith   — prefix match
    |endswith     — suffix match
    |contains_all — all substrings must be present
    |contains_any — any substring must be present

Condition logic:
    "selection"                    — single condition set
    "selection and selection2"     — AND
    "selection or selection2"      — OR
    "not selection"                — NOT
    "1 of selection*"              — count-based (N of named groups)
"""

from __future__ import annotations

import operator
import re
from typing import Any


# Field accessor: split on first dot for nested dict access
def _get_field(data: dict[str, Any], field: str) -> Any:
    """Get a field value from nested dict using dot notation."""
    parts = field.split(".")
    current: Any = data
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


# Operator implementations
def _op_eq(actual: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def _op_contains(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, list):
        return all(_op_contains(actual, e) for e in expected)
    return str(expected).lower() in str(actual).lower()


def _op_icontains(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, list):
        return all(_op_icontains(actual, e) for e in expected)
    return str(expected).lower() in str(actual).lower()


def _op_startswith(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, list):
        return all(_op_startswith(actual, e) for e in expected)
    return str(actual).lower().startswith(str(expected).lower())


def _op_endswith(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, list):
        return all(_op_endswith(actual, e) for e in expected)
    return str(actual).lower().endswith(str(expected).lower())


def _op_contains_all(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, str):
        expected = [expected]
    return all(str(e).lower() in str(actual).lower() for e in expected)


def _op_contains_any(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(expected, str):
        expected = [expected]
    return any(str(e).lower() in str(actual).lower() for e in expected)


OPERATORS: dict[str, callable] = {
    "": _op_eq,
    "contains": _op_contains,
    "icontains": _op_icontains,
    "startswith": _op_startswith,
    "endswith": _op_endswith,
    "contains_all": _op_contains_all,
    "contains_any": _op_contains_any,
}


def _parse_field(field: str) -> tuple[str, str]:
    """Split a Sigma field name into (base_field, operator).

    'CommandLine|contains' → ('CommandLine', 'contains')
    'EventID' → ('EventID', '')
    """
    if "|" in field:
        base, op = field.rsplit("|", 1)
        return base, op
    return field, ""


def _evaluate_condition(actual: Any, expected: Any) -> bool:
    """Evaluate a single field condition against actual value."""
    if isinstance(expected, dict):
        # Nested condition: every key must match
        for sub_field, sub_expected in expected.items():
            base_field, op = _parse_field(sub_field)
            actual_val = _get_field(actual, base_field) if isinstance(actual, dict) else None
            if not OPERATORS[op](actual_val, sub_expected):
                return False
        return True
    # Simple value comparison — operator is on the field side
    return True  # handled by caller with field parsing


def _evaluate_selection(selection: dict[str, Any], event_data: dict[str, Any]) -> bool:
    """Evaluate a Sigma selection against event data.

    All conditions in a selection must match (AND semantics within selection).
    """
    for field_expr, expected in selection.items():
        base_field, op = _parse_field(field_expr)
        actual_val = _get_field(event_data, base_field)
        if not OPERATORS[op](actual_val, expected):
            return False
    return True


def _tokenize_condition(condition: str) -> list[str]:
    """Tokenize a Sigma condition string into tokens.

    Tokens: identifiers (selection, selection1, etc.), AND, OR, NOT,
    parens, numbers, 'of', '*', '(' and ')'.
    """
    token_pattern = (
        r"\d+"
        r"|\(|\)"
        r"|\b(?:and|or|not|of)\b"
        r"|\w+(?:\*?)?"
    )
    return re.findall(token_pattern, condition, re.IGNORECASE)


class _ConditionParser:
    """Recursive descent parser for Sigma condition expressions."""

    def __init__(self, tokens: list[str], selections: dict[str, Any], event_data: dict[str, Any]):
        self.tokens = tokens
        self.pos = 0
        self.selections = selections
        self.event_data = event_data

    def peek(self) -> str | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def consume(self) -> str | None:
        tok = self.peek()
        if tok is not None:
            self.pos += 1
        return tok

    def parse(self) -> bool:
        """Parse the full condition expression."""
        result = self._parse_or()
        if self.pos < len(self.tokens):
            # Extra tokens — condition is malformed
            return False
        return result

    def _parse_or(self) -> bool:
        """or_expr → and_expr (OR and_expr)*"""
        left = self._parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.consume()  # consume OR
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        """and_expr → not_expr (AND not_expr)*"""
        left = self._parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.consume()  # consume AND
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        """not_expr → NOT not_expr | primary"""
        tok = self.peek()
        if tok is not None and tok.lower() == "not":
            self.consume()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        """primary → '(' expr ')' | identifier | count_expr"""
        tok = self.consume()
        if tok is None:
            return False

        if tok == "(":
            result = self._parse_or()
            closing = self.consume()
            if closing != ")":
                return False
            return result

        # Count-based: "N of selection*"
        if re.match(r"\d+", tok):
            # tok is like "1" or "2" — expect "of" next
            n = int(tok)
            of_tok = self.consume()
            if of_tok is None or of_tok.lower() != "of":
                return False
            sel_tok = self.consume()
            if sel_tok is None:
                return False
            # Handle "selection*" pattern
            if sel_tok.endswith("*"):
                prefix = sel_tok[:-1]
            else:
                prefix = sel_tok
            matching = [k for k in self.selections if k.startswith(prefix)]
            matches = sum(
                1
                for k in matching
                if _evaluate_selection(self.selections[k], self.event_data)
            )
            return matches >= n

        # Identifier: selection name, possibly with * suffix
        name = tok
        if name.endswith("*"):
            prefix = name[:-1]
            matching = [k for k in self.selections if k.startswith(prefix)]
            # selection* without count means "at least one matches" (OR semantics)
            return any(
                _evaluate_selection(self.selections[k], self.event_data)
                for k in matching
            )
        if name in self.selections:
            return _evaluate_selection(self.selections[name], self.event_data)
        return False


def _evaluate_condition_expr(
    condition: str,
    selections: dict[str, dict[str, Any]],
    event_data: dict[str, Any],
) -> bool:
    """Evaluate a Sigma condition expression against selections."""
    condition = condition.strip()
    if not condition:
        return False

    tokens = _tokenize_condition(condition)
    parser = _ConditionParser(tokens, selections, event_data)
    return parser.parse()


def evaluate_rule(
    detection: dict[str, Any],
    event_data: dict[str, Any],
) -> bool:
    """Evaluate a detection rule's detection logic against event data.

    Args:
        detection: The detection dict from a DetectionRule (Sigma-style).
        event_data: The event data to evaluate against.

    Returns:
        True if the rule fires (matches), False otherwise.
    """
    if not isinstance(detection, dict):
        return False

    condition = detection.get("condition", "selection")
    if not isinstance(condition, str):
        condition = "selection"

    # Build selections dict — every key that isn't 'condition' is a selection
    selections = {
        k: v for k, v in detection.items() if k != "condition" and isinstance(v, dict)
    }

    return _evaluate_condition_expr(condition, selections, event_data)


class DetectionEvaluationError(Exception):
    """Raised when detection evaluation fails."""
