"""Suspicious Windows Defender Disablement detection rule (ported from SentinelForge, MIT License).

Detects Windows Defender disablement via Set-MpPreference or sc stop
(T1685).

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

# Set-MpPreference disable indicators.
SET_MPPREFERENCE_DISABLE_PATTERN = re.compile(
    r"set-mpreference\s.*-(?:disable)(?:realtime|behavior|monitoring|signature)\b",
    re.IGNORECASE,
)

# sc stop Windows Defender indicators.
SC_STOP_DEFENDER_PATTERN = re.compile(
    r"\bsc\s+stop\s+(?:windefend|wdservice)\b", re.IGNORECASE
)

# Combined pattern for any Defender disablement.
DEFENDER_DISABLE_ANY = re.compile(
    r"(?:set-mpreference.*-disable|sc\s+stop\s+(?:windefend|wdservice))",
    re.IGNORECASE,
)


def _is_defender_disable(command_line: str | None) -> bool:
    if not command_line:
        return False
    return bool(DEFENDER_DISABLE_ANY.search(command_line))


def _extract_disable_method(command_line: str | None) -> str | None:
    if not command_line:
        return None
    if SET_MPPREFERENCE_DISABLE_PATTERN.search(command_line):
        return "set-mpreference"
    if SC_STOP_DEFENDER_PATTERN.search(command_line):
        return "sc-stop"
    return None


@dataclass
class DisableDefenderRule(DetectionRule):
    """Detects Windows Defender disablement."""

    rule_id: str = "sentinelforge.detection.disable_defender"
    name: str = "Disable Windows Defender"
    description: str = (
        "Windows Defender disablement via Set-MpPreference or sc stop (T1685)"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1685",
            "mitre_attack_tactic": "Defense Impairment",
            "mitre_attack_tactic_id": "TA0112",
            "mitre_attack_mapping_confidence": "high",
            "mitre_attack_mapping_rationale": "Windows Defender disablement via Set-MpPreference or sc stop is consistent with T1685, Impair Defenses, under Defense Impairment (TA0112).",
            "mitre_attack_investigation_recommendations": [
                "Verify the disablement was authorized",
                "Check current Defender status on the host",
                "Correlate with other defense impairment events",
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
            if not _is_defender_disable(command_line):
                continue

            method = _extract_disable_method(command_line)

            seen_ids.add(event_id)

            description = (
                f"Windows Defender disablement via {method or 'unknown'} "
                f"on {event.host or '<unknown>'}"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "command_line": command_line,
                    "disable_method": method,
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
    rule_id="sentinelforge.detection.disable_defender",
    name="Disable Windows Defender",
    version="1.0.0",
    objective=(
        "Detect Windows Defender disablement via Set-MpPreference or sc stop"
    ),
    category="defense_evasion",
    severity=Severity.HIGH,
    attack_tactic="Defense Impairment",
    attack_tactic_id="TA0112",
    attack_technique="T1685",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "command_line",
        "host",
        "timestamp",
    ],
    threshold="Defender disablement command present",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative Defender configuration",
        "Authorized security software maintenance",
    ],
    investigation_instructions=[
        "Verify the disablement was authorized",
        "Check current Defender status on the host",
        "Correlate with other defense impairment events",
    ],
    external_references=["MITRE ATT&CK T1685"],
    test_references=[
        "tests/test_sentinelforge.py::test_disable_defender_detects",
        "tests/test_sentinelforge.py::test_disable_defender_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
