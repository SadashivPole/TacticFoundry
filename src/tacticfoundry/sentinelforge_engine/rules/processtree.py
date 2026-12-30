"""Suspicious parent-child process detection rule (ported from SentinelForge, MIT License).

Flags configurable suspicious process relationships, for example a Microsoft
Office application spawning PowerShell.

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from tacticfoundry.core.config import settings
from tacticfoundry.sentinelforge_engine.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    Severity,
)
from tacticfoundry.sentinelforge_engine.normalizer import NormalizedEvent

DEFAULT_SUSPICIOUS_RELATIONSHIPS: list[tuple[str, str]] = [
    ("winword", "powershell"),
    ("winword", "pwsh"),
    ("excel", "powershell"),
    ("excel", "pwsh"),
    ("wscript", "powershell"),
    ("wscript", "pwsh"),
    ("mshta", "powershell"),
    ("mshta", "pwsh"),
]

FILE_ACTIVITY_TYPES = {
    "file.create",
    "file.created",
    "file.open",
    "file.opened",
    "file.write",
    "file.written",
    "file.modify",
    "file.modified",
    "file_access",
    "fileaccess",
    "file.download",
    "file.downloaded",
}

_FILE_PATH_KEYS = (
    "FileName",
    "file_name",
    "file_path",
    "FilePath",
    "TargetFilename",
    "Image",
    "path",
    "filename",
    "File",
    "file",
)


def _parse_timestamp(value: str | None):
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _extract_file_path(raw: dict | None) -> str | None:
    if not raw or not isinstance(raw, dict):
        return None
    for key in _FILE_PATH_KEYS:
        value = raw.get(key)
        if value and isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _normalize_file_path(path: str | None) -> str | None:
    if not path:
        return None
    text = path.strip().lower().replace("/", "\\")
    while text.endswith("\\") and len(text) > 1:
        text = text[:-1]
    return text or None


def _extract_file_operands(command_line: str | None) -> list[str]:
    if not command_line:
        return []
    parts = command_line.strip().split()
    if len(parts) < 2:
        return []
    operands: list[str] = []
    i = 1
    skip_next = False
    while i < len(parts):
        token = parts[i]
        if skip_next:
            skip_next = False
            if not token.startswith(("-", "/")):
                operands.append(token)
            i += 1
            continue
        if token.lower() in {
            "-executionpolicy",
            "-ep",
            "-file",
            "-f",
            "-command",
            "-c",
            "-encodedcommand",
            "-enc",
            "-windowstyle",
        }:
            skip_next = True
            i += 1
            continue
        if not token.startswith(("-", "/")):
            operands.append(token)
        i += 1
    return operands


def _build_file_activity_index(events: list[NormalizedEvent]) -> dict:
    index: dict = {}
    for event in events:
        if event.event_type and event.event_type.strip().lower() in FILE_ACTIVITY_TYPES:
            file_path = _normalize_file_path(
                _extract_file_path(event.raw)
                or (event.process.command_line if event.process else None)
            )
            if not file_path:
                continue
            key = (event.host, event.user, file_path)
            index.setdefault(key, []).append(event)
    return index


def _has_correlated_file_activity(
    file_activity_index: dict,
    child_host: str | None,
    child_user: str | None,
    file_operands: list[str],
    child_timestamp,
    window_seconds: int,
) -> bool:
    if not file_operands or child_timestamp is None:
        return False
    for operand in file_operands:
        norm_path = _normalize_file_path(operand)
        if not norm_path:
            continue
        key = (child_host, child_user, norm_path)
        for file_event in file_activity_index.get(key, []):
            file_ts = _parse_timestamp(file_event.timestamp)
            if file_ts is None:
                continue
            if file_ts <= child_timestamp:
                delta = (child_timestamp - file_ts).total_seconds()
                if 0 <= delta <= window_seconds:
                    return True
    return False


CONFIDENCE_HIGH = "high"
CONFIDENCE_LOW = "low"


def _normalize_process_name(name: str | None) -> str | None:
    if not name:
        return None
    text = name.strip()
    text = os.path.basename(text.replace("/", "\\"))
    for ext in (".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js"):
        if text.lower().endswith(ext):
            text = text[: -len(ext)]
            break
    return text.lower() or None


def _build_parent_index(events: list[NormalizedEvent]) -> dict[int, NormalizedEvent]:
    index: dict[int, NormalizedEvent] = {}
    for event in events:
        process = event.process
        if process is None or process.pid is None:
            continue
        index.setdefault(process.pid, event)
    return index


@dataclass
class SuspiciousProcessTreeRule(DetectionRule):
    """Flags suspicious parent-child process relationships."""

    rule_id: str = "sentinelforge.detection.suspicious_processtree"
    name: str = "Suspicious Parent-Child Process"
    description: str = (
        "A child process was spawned by a suspicious parent process "
        "(e.g. Office application launching PowerShell)"
    )
    severity: Severity = Severity.MEDIUM
    suspicious_relationships: list[tuple[str, str]] = field(
        default_factory=lambda: list(DEFAULT_SUSPICIOUS_RELATIONSHIPS)
    )
    file_activity_window_seconds: int = field(
        default_factory=lambda: settings.login_rate_limit_window_seconds
    )
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1204",
            "mitre_attack_tactic": "Execution",
            "mitre_attack_tactic_id": "TA0002",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "Suspicious parent-child process relationships (e.g., Office application launching PowerShell) are consistent with T1204, User Execution, under Execution (TA0002).",
            "mitre_attack_investigation_recommendations": [
                "Examine parent and child command lines",
                "Check file-activity events preceding process execution",
            ],
            "mitre_attack_catalogue_version": "v20.1",
        }
    )

    def __post_init__(self) -> None:
        if self.metadata is None:
            self.metadata = {}
        self.metadata = dict(self.metadata)
        self._normalized_relationships = [
            (_normalize_process_name(parent), _normalize_process_name(child))
            for parent, child in self.suspicious_relationships
            if _normalize_process_name(parent) and _normalize_process_name(child)
        ]

    def _confidence(
        self,
        child_command_line: str | None,
        parent_command_line: str | None,
        parent_found: bool,
    ) -> str:
        score = 0
        if parent_found:
            score += 1
        if child_command_line:
            score += 1
        if parent_command_line:
            score += 1
        if score >= 2:
            return CONFIDENCE_HIGH
        return CONFIDENCE_LOW

    def evaluate(self, events: list[NormalizedEvent]) -> list[DetectionResult]:
        results: list[DetectionResult] = []
        seen_child_ids: set[str] = set()

        parent_index = _build_parent_index(events)
        file_activity_index = _build_file_activity_index(events)
        window_seconds = self.file_activity_window_seconds

        for event in events:
            event_id = event.event_id
            if event_id in seen_child_ids:
                continue

            process = event.process
            if process is None or process.ppid is None:
                continue

            child_name = _normalize_process_name(process.name or process.path)
            if not child_name:
                continue

            parent_event = parent_index.get(process.ppid)
            if parent_event is None:
                parent_name = None
                parent_command_line = None
                parent_found = False
            else:
                parent_process = parent_event.process
                parent_name = (
                    _normalize_process_name(parent_process.name or parent_process.path)
                    if parent_process
                    else None
                )
                parent_command_line = (
                    parent_process.command_line if parent_process else None
                )
                parent_found = True

            matched = False
            for rel_parent, rel_child in self._normalized_relationships:
                if rel_parent == parent_name and rel_child == child_name:
                    matched = True
                    break
            if not matched:
                continue

            seen_child_ids.add(event_id)

            child_command_line = process.command_line
            confidence = self._confidence(
                child_command_line, parent_command_line, parent_found
            )

            description = (
                f"Suspicious process relationship: "
                f"{parent_name or '<unknown>'} (ppid={process.ppid}) -> "
                f"{child_name} (pid={process.pid}) [{confidence} confidence]"
            )

            rule_metadata = dict(self.metadata)
            file_operands = _extract_file_operands(child_command_line)
            child_ts = _parse_timestamp(event.timestamp)
            if _has_correlated_file_activity(
                file_activity_index,
                event.host,
                event.user,
                file_operands,
                child_ts,
                window_seconds,
            ):
                rule_metadata.update(
                    {
                        "mitre_attack_technique": "T1204",
                        "mitre_attack_subtechnique": "T1204.002",
                        "mitre_attack_tactic": "Execution",
                        "mitre_attack_tactic_id": "TA0002",
                        "mitre_attack_mapping_confidence": "medium",
                        "mitre_attack_mapping_rationale": "Office application spawning PowerShell with correlated file activity is consistent with User Execution: Malicious File.",
                        "mitre_attack_investigation_recommendations": [
                            "Check email attachments and web downloads",
                            "Review parent process context",
                            "Correlate with file creation events",
                        ],
                        "mitre_attack_catalogue_version": "v20.1",
                    }
                )
            rule_metadata.update(
                {
                    "parent_name": parent_name,
                    "parent_pid": process.ppid,
                    "parent_command_line": parent_command_line,
                    "parent_found": parent_found,
                    "child_name": child_name,
                    "child_pid": process.pid,
                    "child_command_line": child_command_line,
                    "confidence": confidence,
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
            if parent_event is not None:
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
    rule_id="sentinelforge.detection.suspicious_processtree",
    name="Suspicious Parent-Child Process",
    version="1.0.0",
    objective=(
        "Flag suspicious parent-child process relationships with confidence scoring"
    ),
    category="execution",
    severity=Severity.MEDIUM,
    attack_tactic="Execution",
    attack_tactic_id="TA0002",
    attack_technique="T1204.002",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon)",
    required_fields=[
        "event_type",
        "process_name",
        "parent_process",
        "host",
        "timestamp",
        "ppid",
        "pid",
    ],
    threshold="configured suspicious relationships",
    time_window_seconds="settings.login_rate_limit_window_seconds",
    false_positive_conditions=[
        "Legitimate administrative automation spawning interpreters",
        "Developer toolchains launching child processes",
    ],
    investigation_instructions=[
        "Examine parent and child command lines",
        "Check file-activity events preceding process execution",
        "Correlate by host and user within the time window",
    ],
    external_references=["MITRE ATT&CK T1204 / T1204.002"],
    test_references=[
        "tests/test_sentinelforge.py::test_word_spawns_powershell_triggers",
        "tests/test_sentinelforge.py::test_normal_process_relationship_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
