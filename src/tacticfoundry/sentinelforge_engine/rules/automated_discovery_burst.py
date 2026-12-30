"""Automated Discovery Burst detection rule (ported from SentinelForge, MIT License).

Detects a rapid sequence of distinct discovery commands from one host/user
(T1087).

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from __future__ import annotations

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

# Discovery commands that, when executed in rapid succession, indicate
# automated discovery activity.
DISCOVERY_COMMAND_PATTERNS = frozenset(
    {
        "whoami",
        "hostname",
        "ipconfig",
        "ifconfig",
        "netstat",
        "systeminfo",
        "tasklist",
        "net view",
        "net user",
        "net group",
        "net localgroup",
        "net share",
        "net session",
        "netstat -ano",
        "arp -a",
        "nslookup",
        "nltest",
        "dsquery",
        "powershell",
        "pwsh",
        "cmd",
    }
)

# Minimum number of distinct discovery commands to trigger.
DEFAULT_MIN_COMMANDS = 5


def _extract_command_tokens(command_line: str | None) -> set[str]:
    """Extract recognizable discovery command tokens from a command line."""
    if not command_line:
        return set()
    text = command_line.strip().lower()
    found: set[str] = set()
    for cmd in DISCOVERY_COMMAND_PATTERNS:
        if cmd in text:
            found.add(cmd)
    return found


@dataclass
class AutomatedDiscoveryBurstRule(DetectionRule):
    """Detects rapid automated discovery command bursts."""

    rule_id: str = "sentinelforge.detection.automated_discovery_burst"
    name: str = "Automated Discovery Burst"
    description: str = (
        "Rapid sequence of distinct discovery commands from one host/user "
        "(T1087)"
    )
    severity: Severity = Severity.HIGH
    min_distinct_commands: int = DEFAULT_MIN_COMMANDS
    time_window_seconds: int = 300
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1087",
            "mitre_attack_tactic": "Discovery",
            "mitre_attack_tactic_id": "TA0007",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "Rapid sequence of distinct discovery commands from one host/user is consistent with T1087, Account Discovery or System Information Discovery, under Discovery (TA0007).",
            "mitre_attack_investigation_recommendations": [
                "Identify the user running the discovery commands",
                "Check for follow-on lateral movement",
                "Correlate with other discovery activity",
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

        # Collect discovery command events by (host, user).
        discovery_events: dict[
            tuple[str | None, str | None],
            list[tuple[NormalizedEvent, set[str]]],
        ] = {}

        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue

            process = event.process
            if process is None:
                continue
            command_line = process.command_line or ""
            commands = _extract_command_tokens(command_line)
            if not commands:
                continue

            seen_ids.add(event_id)
            key = (event.host, event.user)
            discovery_events.setdefault(key, []).append((event, commands))

        for key, group in discovery_events.items():
            host, user = key

            # Count distinct command types across all events in the group.
            all_commands: set[str] = set()
            for _, commands in group:
                all_commands.update(commands)

            if len(all_commands) < self.min_distinct_commands:
                continue

            seen_in_group: set[str] = set()
            group_evidence: list[Evidence] = []
            for event, _ in group:
                if event.event_id in seen_in_group:
                    continue
                seen_in_group.add(event.event_id)
                group_evidence.append(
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
                )

            description = (
                f"Automated discovery burst: {len(all_commands)} distinct "
                f"discovery commands from {user or '<unknown>'} on "
                f"{host or '<unknown>'}"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "distinct_commands": sorted(all_commands),
                    "command_count": len(all_commands),
                    "event_count": len(group),
                    "host": host,
                    "user": user,
                }
            )

            results.append(
                DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    severity=self.severity,
                    description=description,
                    evidence=group_evidence,
                    metadata=rule_metadata,
                )
            )

        return results


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.automated_discovery_burst",
    name="Automated Discovery Burst",
    version="1.0.0",
    objective=(
        "Detect rapid automated discovery command bursts (T1087)"
    ),
    category="discovery",
    severity=Severity.HIGH,
    attack_tactic="Discovery",
    attack_tactic_id="TA0007",
    attack_technique="T1087",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "command_line",
        "host",
        "user",
        "timestamp",
    ],
    threshold=f"at least {DEFAULT_MIN_COMMANDS} distinct discovery commands",
    time_window_seconds=300,
    false_positive_conditions=[
        "Legitimate administrative discovery activity",
        "Automated system inventory scripts",
    ],
    investigation_instructions=[
        "Identify the user running the discovery commands",
        "Check for follow-on lateral movement",
        "Correlate with other discovery activity",
    ],
    external_references=["MITRE ATT&CK T1087"],
    test_references=[
        "tests/test_sentinelforge.py::test_automated_discovery_burst_detects",
        "tests/test_sentinelforge.py::test_automated_discovery_burst_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
