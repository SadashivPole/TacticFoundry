"""Module A: Detection Content Factory & Module B: Detection Validation Engine.

Implements:
- Detection Content Factory: Template generation and batch scaffolding for detection rules.
- Detection Validation Engine: Schema and syntax validation for detection rules and test events.
"""

from __future__ import annotations

from typing import Any


def generate_rule_template(
    rule_id: str,
    name: str,
    tactic: str,
    technique: str,
    severity: str = "medium",
) -> dict[str, Any]:
    """Generate a standard Sigma-compatible detection rule template."""
    return {
        "title": name,
        "id": rule_id,
        "description": f"Detects activity associated with MITRE ATT&CK {technique} ({tactic})",
        "author": "TacticFoundry Detection Factory",
        "references": [f"https://attack.mitre.org/techniques/{technique}/"],
        "tags": [f"attack.{tactic.lower()}", f"attack.{technique.lower()}"],
        "detection": {
            "selection": {
                "EventID": 1,
                "Image|endswith": "\\target.exe",
            },
            "condition": "selection",
        },
        "level": severity,
        "status": "draft",
    }


def validate_detection_rule(rule_dict: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate a detection rule dictionary for syntax and required fields.

    Returns (is_valid, error_messages).
    """
    errors = []
    if not isinstance(rule_dict, dict):
        return False, ["Rule must be a dictionary"]

    if not rule_dict.get("rule_id") and not rule_dict.get("id"):
        errors.append("Missing required field: rule_id (or id)")
    if not rule_dict.get("name") and not rule_dict.get("title"):
        errors.append("Missing required field: name (or title)")

    detection = rule_dict.get("detection")
    if not detection or not isinstance(detection, dict):
        errors.append("Missing or invalid 'detection' block (must be a dictionary)")
    else:
        if "condition" not in detection:
            errors.append("Missing required 'condition' in detection block")

    fp = rule_dict.get("false_positive_rate")
    if fp is not None:
        if not isinstance(fp, (int, float)) or not (0.0 <= float(fp) <= 1.0):
            errors.append("false_positive_rate must be between 0.0 and 1.0")

    return len(errors) == 0, errors
