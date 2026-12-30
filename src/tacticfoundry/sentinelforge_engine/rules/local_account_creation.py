"""Suspicious Local Account Creation detection rule (ported from SentinelForge, MIT License).

Detects creation of local user accounts via net user /add or net1 user /add,
a common persistence technique (T1136.001).

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from tacticfoundry.sentinelforge_engine.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    Severity,
)
from tacticfoundry.sentinelforge_engine.normalizer import NormalizedEvent

NET_USER_ADD_PATTERN = re.compile(r"\bnet(?:\.exe)?1?\s+user\b.*/add\b", re.IGNORECASE)

SUSPICIOUS_ACCOUNT_NAMES = frozenset(
    {
        "admin",
        "administrator",
        "root",
        "guest",
        "backdoor",
        "scadmin",
        "support",
        "temp",
        "test",
        "user1",
        "user2",
    }
)


def _is_net_user_add(command_line: str | None) -> bool:
    if not command_line:
        return False
    return bool(NET_USER_ADD_PATTERN.search(command_line))


def _extract_username(command_line: str | None) -> str | None:
    if not command_line:
        return None
    match = re.search(r"/add\s+(\S+)", command_line, re.IGNORECASE)
    if match:
        candidate = match.group(1)
        if candidate.lower() != "/add":
            return candidate
    return None


@dataclass
class LocalAccountCreationRule(DetectionRule):
    """Detects local account creation via net user /add."""

    rule_id: str = "sentinelforge.detection.local_account_creation"
    name: str = "Local Account Creation"
    description: str = (
        "Local user account creation via net user /add or net1 user /add"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1136.001",
            "mitre_attack_tactic": "Persistence",
            "mitre_attack_tactic_id": "TA0003",
            "mitre_attack_mapping_confidence": "high",
            "mitre_attack_mapping_rationale": "Local account creation via net user /add is consistent with T1136.001, Create Account: Local Account.",
            "mitre_attack_investigation_recommendations": [
                "Verify the account was authorized",
                "Check account group memberships",
                "Correlate with the user who ran the command",
            ],
            "mitre_attack_catalogue_version": "v20.1",
        }
    )

    def __post_init__(self) -> None:
        if self.metadata is None:
            self.metadata = {}
        self.metadata = dict(self.metadata)

    def evaluate(self, events: list[NormalizedEvent]) -> list[DetectionResult]:
        results: list[DetectionResult] = []
        seen_ids: set[str] = set()

        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue

            process = event.process
            if process is None:
                continue
            command_line = process.command_line or ""
            if not _is_net_user_add(command_line):
                continue

            username = _extract_username(command_line)
            suspicious_name = (
                username.lower() in SUSPICIOUS_ACCOUNT_NAMES if username else False
            )

            seen_ids.add(event_id)

            description = (
                f"Local account creation via net user /add "
                f"(username={username or '<unknown>'}) "
                f"on {event.host or '<unknown>'}"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "command_line": command_line,
                    "username": username,
                    "suspicious_account_name": suspicious_name,
                    "host": event.host,
                    "user": event.user,
                }
            )

            evidence = [
                Evidence(
                    event_id=event.event_id,
                    timestamp=event.timestamp or "",
                    source=event.source,
                    event_type=event.event_type,
                    user=event.user,
                    host=event.host,
                    source_address=None,
                    raw=event.raw,
                )
            ]

            results.append(
                DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    severity=self.severity,
                    description=description,
                    evidence=evidence,
                    metadata=rule_metadata,
                )
            )

        return results


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.local_account_creation",
    name="Local Account Creation",
    version="1.0.0",
    objective=(
        "Detect local user account creation via net user /add "
        "or net1 user /add"
    ),
    category="persistence",
    severity=Severity.HIGH,
    attack_tactic="Persistence",
    attack_tactic_id="TA0003",
    attack_technique="T1136.001",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "command_line",
        "host",
        "timestamp",
    ],
    threshold="net user /add or net1 user /add command present",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative account creation",
        "Automated deployment scripts creating service accounts",
    ],
    investigation_instructions=[
        "Verify the account was authorized",
        "Check account group memberships",
        "Correlate with the user who ran the command",
    ],
    external_references=["MITRE ATT&CK T1136.001"],
    test_references=[
        "tests/test_sentinelforge.py::test_local_account_creation_detects",
        "tests/test_sentinelforge.py::test_local_account_creation_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
