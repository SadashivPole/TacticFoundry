"""MITRE ATT&CK knowledge base mappings.

Provides mappings from OCSF event types/categories to MITRE ATT&CK
tactics and techniques for enrichment during event normalization.
"""

from __future__ import annotations

from typing import Any


class MitreAttackMapping:
    """Maps OCSF event types to MITRE ATT&CK tactics and techniques.

    The mapping covers common event types observed in security telemetry.
    Unknown event types return empty tactic/technique lists.
    """

    # OCSF event_type_name -> MITRE ATT&CK enrichment
    _EVENT_TYPE_MAPPING: dict[str, dict[str, Any]] = {
        "Process Activity": {
            "tactic": "Execution",
            "tactic_id": "TA0002",
            "techniques": [
                {"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter"}
            ],
        },
        "File Activity": {
            "tactic": "Defense Evasion",
            "tactic_id": "TA0005",
            "techniques": [
                {"technique_id": "T1070", "technique_name": "Indicator Removal on Host"}
            ],
        },
        "Authentication Activity": {
            "tactic": "Credential Access",
            "tactic_id": "TA0006",
            "techniques": [
                {"technique_id": "T1110", "technique_name": "Brute Force"}
            ],
        },
        "Network Connection Activity": {
            "tactic": "Command and Control",
            "tactic_id": "TA0011",
            "techniques": [
                {"technique_id": "T1071", "technique_name": "Application Layer Protocol"}
            ],
        },
        "Registry Key Activity": {
            "tactic": "Persistence",
            "tactic_id": "TA0003",
            "techniques": [
                {"technique_id": "T1547", "technique_name": "Boot or Logon Autostart Execution"}
            ],
        },
        "Cloud Activity": {
            "tactic": "Impact",
            "tactic_id": "TA0040",
            "techniques": [
                {"technique_id": "T1485", "technique_name": "Data Destruction"}
            ],
        },
        "Driver Activity": {
            "tactic": "Privilege Escalation",
            "tactic_id": "TA0004",
            "techniques": [
                {"technique_id": "T1547", "technique_name": "Boot or Logon Autostart Execution"}
            ],
        },
        "Database Activity": {
            "tactic": "Credential Access",
            "tactic_id": "TA0006",
            "techniques": [
                {"technique_id": "T1555", "technique_name": "Credentials from Password Stores"}
            ],
        },
        "Account Activity": {
            "tactic": "Persistence",
            "tactic_id": "TA0003",
            "techniques": [
                {"technique_id": "T1136", "technique_name": "Create Account"}
            ],
        },
        "Security Finding": {
            "tactic": "Impact",
            "tactic_id": "TA0040",
            "techniques": [
                {"technique_id": "T1499", "technique_name": "Endpoint Denial of Service"}
            ],
        },
    }

    # OCSF category_uid -> MITRE tactic mapping (fallback when event_type_name is unknown)
    _CATEGORY_MAPPING: dict[int, dict[str, Any]] = {
        1: {"tactic": "Initial Access", "tactic_id": "TA0001"},  # System Activity
        2: {"tactic": "Execution", "tactic_id": "TA0002"},  # User Activity
        3: {"tactic": "Persistence", "tactic_id": "TA0003"},  # Authentication Activity
        4: {"tactic": "Privilege Escalation", "tactic_id": "TA0004"},  # File Activity
        5: {"tactic": "Defense Evasion", "tactic_id": "TA0005"},  # Process Activity
        6: {"tactic": "Credential Access", "tactic_id": "TA0006"},  # Network Activity
        7: {"tactic": "Discovery", "tactic_id": "TA0007"},  # Security Finding
        8: {"tactic": "Lateral Movement", "tactic_id": "TA0008"},  # Database Activity
        9: {"tactic": "Collection", "tactic_id": "TA0009"},  # Cloud Activity
        10: {"tactic": "Command and Control", "tactic_id": "TA0011"},  # Driver Activity
        11: {"tactic": "Impact", "tactic_id": "TA0040"},  # Impact
    }

    @classmethod
    def enrich(cls, event_type_name: str | None, category_uid: int | None) -> dict[str, Any]:
        """Return MITRE ATT&CK enrichment for an event.

        Returns a dict with keys:
          - tactic, tactic_id
          - techniques (list of {technique_id, technique_name})
        """
        result: dict[str, Any] = {
            "tactic": None,
            "tactic_id": None,
            "techniques": [],
        }

        if event_type_name:
            mapping = cls._EVENT_TYPE_MAPPING.get(event_type_name)
            if mapping:
                result["tactic"] = mapping["tactic"]
                result["tactic_id"] = mapping["tactic_id"]
                result["techniques"] = mapping["techniques"]
                return result

        if category_uid is not None:
            mapping = cls._CATEGORY_MAPPING.get(category_uid)
            if mapping:
                result["tactic"] = mapping["tactic"]
                result["tactic_id"] = mapping["tactic_id"]

        return result
