"""Suspicious Event Log Clearing detection rule (ported from SentinelForge, MIT License).

Detects clearing of Windows event logs via wevtutil cl (T1685.005).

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

WEVTUTIL_CLEAR_PATTERN = re.compile(r"\bwevtutil\s+cl\b", re.IGNORECASE)

SECURITY_LOG_NAMES = frozenset({"security", "system", "application"})


def _is_wevtutil_clear(command_line: str | None) -> bool:
    if not command_line:
        return False
    return bool(WEVTUTIL_CLEAR_PATTERN.search(command_line))


def _extract_log_name(command_line: str | None) -> str | None:
    if not command_line:
        return None
    match = re.search(r"cl\s+(\S+)", command_line, re.IGNORECASE)
    if match:
        return match.group(1).lower()
    return None


@dataclass
class EventLogClearingRule(DetectionRule):
    """Detects clearing of Windows event logs via wevtutil cl."""

    rule_id: str = "sentinelforge.detection.event_log_clearing"
    name: str = "Event Log Clearing"
    description: str = (
        "Windows event log clearing via wevtutil cl (T1685.005)"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1685.005",
            "mitre_attack_tactic": "Defense Impairment",
            "mitre_attack_tactic_id": "TA0112",
            "mitre_attack_mapping_confidence": "high",
            "mitre_attack_mapping_rationale": "Windows event log clearing via wevtutil cl is consistent with T1685.005, Clear Windows Event Logs, under Defense Impairment (TA0112).",
            "mitre_attack_investigation_recommendations": [
                "Identify who cleared the log and from where",
                "Check for prior suspicious activity before the clearing",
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
            if not _is_wevtutil_clear(command_line):
                continue

            log_name = _extract_log_name(command_line)
            is_security_log = log_name in SECURITY_LOG_NAMES if log_name else False

            seen_ids.add(event_id)

            description = (
                f"Windows event log clearing via wevtutil cl "
                f"(log={log_name or '<unknown>'}) "
                f"on {event.host or '<unknown>'}"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "command_line": command_line,
                    "log_name": log_name,
                    "is_security_log": is_security_log,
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
    rule_id="sentinelforge.detection.event_log_clearing",
    name="Event Log Clearing",
    version="1.0.0",
    objective=(
        "Detect Windows event log clearing via wevtutil cl (T1685.005)"
    ),
    category="defense_evasion",
    severity=Severity.HIGH,
    attack_tactic="Defense Impairment",
    attack_tactic_id="TA0112",
    attack_technique="T1685.005",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "command_line",
        "host",
        "timestamp",
    ],
    threshold="wevtutil cl command present",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative log maintenance",
        "Automated log rotation scripts",
    ],
    investigation_instructions=[
        "Identify who cleared the log and from where",
        "Check for prior suspicious activity before the clearing",
        "Correlate with other defense impairment events",
    ],
    external_references=["MITRE ATT&CK T1685.005"],
    test_references=[
        "tests/test_sentinelforge.py::test_event_log_clearing_detects",
        "tests/test_sentinelforge.py::test_event_log_clearing_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
