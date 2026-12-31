"""Suspicious Scheduled Task detection rule (ported from SentinelForge, MIT License).

Detects creation of scheduled tasks via schtasks.exe, a common persistence
mechanism (T1053.005). A single schtasks invocation is not suspicious by
itself; the rule requires suspicious indicators such as hidden tasks, SYSTEM
context, or execution from unusual paths.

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

SUSPICIOUS_SCHTASKS_PATTERNS: dict[str, re.Pattern[str]] = {
    "hidden_task": re.compile(r"/HIDESTART|/RL\s*HIGHEST", re.IGNORECASE),
    "system_context": re.compile(r"/RU\s+(?:SYSTEM|Administrator)", re.IGNORECASE),
    "unusual_trigger": re.compile(r"/SC\s+(?:ONSTART|ONLOGON|ONEVENT)", re.IGNORECASE),
    "suspicious_action": re.compile(
        r"(?:powershell|cmd|mshta|rundll32|regsvr32|wscript|cscript)",
        re.IGNORECASE,
    ),
    "suspicious_task_action": re.compile(
        r"(?:\\temp\\|\\\\server|/tmp/)", re.IGNORECASE
    ),
}

SUSPICIOUS_SCHTASKS_PARENTS = frozenset(
    {
        "cmd",
        "powershell",
        "pwsh",
        "mshta",
        "wscript",
        "cscript",
        "regsvr32",
        "rundll32",
        "certutil",
        "bitsadmin",
    }
)


def _basename(path_or_name: str | None) -> str | None:
    if not path_or_name:
        return None
    text = path_or_name.strip()
    text = text.replace("/", "\\")
    parts = text.split("\\")
    return parts[-1].lower() if parts else None


def _is_schtasks(process_name: str | None) -> bool:
    if not process_name:
        return False
    return process_name.strip().lower() in {"schtasks", "schtasks.exe"}


def _match_patterns(command_line: str | None) -> list[str]:
    if not command_line:
        return []
    hits: list[str] = []
    for category, pattern in SUSPICIOUS_SCHTASKS_PATTERNS.items():
        if pattern.search(command_line):
            hits.append(category)
    return hits


@dataclass
class ScheduledTaskRule(DetectionRule):
    """Flags suspicious scheduled task creation via schtasks.exe."""

    rule_id: str = "sentinelforge.detection.scheduled_task"
    name: str = "Suspicious Scheduled Task"
    description: str = (
        "Scheduled task creation via schtasks.exe with suspicious indicators "
        "(hidden task, SYSTEM context, unusual trigger, suspicious action)"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1053.005",
            "mitre_attack_tactic": "Persistence",
            "mitre_attack_tactic_id": "TA0003",
            "mitre_attack_mapping_confidence": "high",
            "mitre_attack_mapping_rationale": "Scheduled task creation via schtasks.exe with suspicious indicators (hidden task, SYSTEM context, unusual trigger, suspicious action) is consistent with T1053.005, Scheduled Task/Job: Scheduled Task.",
            "mitre_attack_investigation_recommendations": [
                "Review task scheduler for unauthorized tasks",
                "Check task action and trigger details",
                "Correlate with user account activity",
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

        parent_index: dict[int, NormalizedEvent] = {}
        for event in events:
            process = event.process
            if process is None or process.pid is None:
                continue
            parent_index.setdefault(process.pid, event)

        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue

            process = event.process
            if process is None:
                continue
            process_name = _basename(process.name or process.path)
            if not _is_schtasks(process_name):
                continue

            command_line = process.command_line or ""
            hits = _match_patterns(command_line)
            if not hits:
                continue

            parent_name = None
            parent_command_line = None
            parent_found = False
            if process.ppid is not None and process.ppid in parent_index:
                parent_event = parent_index[process.ppid]
                parent_process = parent_event.process
                if parent_process:
                    parent_name = _basename(parent_process.name or parent_process.path)
                    parent_command_line = parent_process.command_line
                    parent_found = True

            suspicious_parent = (
                parent_name in SUSPICIOUS_SCHTASKS_PARENTS if parent_name else False
            )

            seen_ids.add(event_id)

            description = (
                f"Suspicious scheduled task creation via schtasks.exe "
                f"({len(hits)} indicator(s): {', '.join(hits)}) "
                f"from {parent_name or '<unknown>'} (pid={process.pid})"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "parent_name": parent_name,
                    "parent_pid": process.ppid,
                    "parent_command_line": parent_command_line,
                    "parent_found": parent_found,
                    "child_name": process_name,
                    "child_pid": process.pid,
                    "child_command_line": command_line,
                    "suspicious_indicators": hits,
                    "suspicious_parent": suspicious_parent,
                    "host": event.host,
                    "user": event.user,
                }
            )

            evidence: list[Evidence] = [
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
            if (
                parent_found
                and process.ppid is not None
                and process.ppid in parent_index
            ):
                parent_event = parent_index[process.ppid]
                evidence.append(
                    Evidence(
                        event_id=parent_event.event_id,
                        timestamp=parent_event.timestamp or "",
                        source=parent_event.source,
                        event_type=parent_event.event_type,
                        user=parent_event.user,
                        host=parent_event.host,
                        source_address=None,
                        raw=parent_event.raw,
                    )
                )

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
    rule_id="sentinelforge.detection.scheduled_task",
    name="Suspicious Scheduled Task",
    version="1.0.0",
    objective=(
        "Detect suspicious scheduled task creation via schtasks.exe "
        "with suspicious indicators"
    ),
    category="persistence",
    severity=Severity.HIGH,
    attack_tactic="Persistence",
    attack_tactic_id="TA0003",
    attack_technique="T1053.005",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "command_line",
        "host",
        "timestamp",
        "pid",
        "ppid",
    ],
    threshold="at least one suspicious schtasks indicator",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative task creation",
        "Software installer creating scheduled tasks",
    ],
    investigation_instructions=[
        "Review task scheduler for unauthorized tasks",
        "Check task action and trigger details",
        "Correlate with user account activity",
    ],
    external_references=["MITRE ATT&CK T1053.005"],
    test_references=[
        "tests/test_sentinelforge.py::test_scheduled_task_suspicious_indicators",
        "tests/test_sentinelforge.py::test_scheduled_task_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
