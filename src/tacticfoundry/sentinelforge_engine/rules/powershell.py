"""Suspicious PowerShell detection rule (ported from SentinelForge, MIT License).

Detects PowerShell command lines that exhibit common attack indicators:
encoded commands, hidden execution, execution policy bypass, download-and-
execute, and obfuscation.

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

POWERSHELL_PROCESS_NAMES = frozenset(
    {"powershell.exe", "pwsh.exe", "powershell", "pwsh"}
)

INDICATOR_PATTERNS: dict[str, tuple[re.Pattern[str], int]] = {
    "encoded_command": (
        re.compile(
            r"(?:^|\s)-encodedcommand\b|(?:^|\s)-enc\b|(?:^|\s)-e\b",
            re.IGNORECASE,
        ),
        6,
    ),
    "hidden_execution": (
        re.compile(
            r"(?:^|\s)-hidden\b|(?:^|\s)-windowstyle\s+hidden\b", re.IGNORECASE
        ),
        2,
    ),
    "execution_policy_bypass": (
        re.compile(
            r"(?:^|\s)-executionpolicy\s+bypass\b|(?:^|\s)-ep\s+bypass\b"
            r"|set-executionpolicy\s+bypass",
            re.IGNORECASE,
        ),
        6,
    ),
    "download_and_execute": (
        re.compile(
            r"invoke-webrequest|\biwr\b|invoke-expression|\biex\b"
            r"|downloadstring|net\.webclient|\.downloadfile\b",
            re.IGNORECASE,
        ),
        6,
    ),
    "obfuscation": (
        re.compile(
            r"frombase64string|\[convert\]::|\[char\]|-join\s|convertto-securestring",
            re.IGNORECASE,
        ),
        2,
    ),
}

SCORE_LOW = 2
SCORE_MEDIUM = 4
SCORE_HIGH = 6


def _is_powershell_process(process_name: str | None) -> bool:
    if not process_name:
        return False
    return process_name.strip().lower() in POWERSHELL_PROCESS_NAMES


def _basename(path_or_name: str | None) -> str | None:
    if not path_or_name:
        return None
    text = path_or_name.strip()
    text = text.replace("/", "\\")
    parts = text.split("\\")
    return parts[-1].lower() if parts else None


def _match_indicators(command_line: str | None) -> list[tuple[str, int]]:
    if not command_line:
        return []
    hits: list[tuple[str, int]] = []
    for category, (pattern, weight) in INDICATOR_PATTERNS.items():
        if pattern.search(command_line):
            hits.append((category, weight))
    return hits


@dataclass
class SuspiciousPowerShellRule(DetectionRule):
    """Flags PowerShell command lines with suspicious indicators."""

    rule_id: str = "sentinelforge.detection.suspicious_powershell"
    name: str = "Suspicious PowerShell"
    description: str = (
        "PowerShell command line contains encoded, hidden, bypass, "
        "download-and-execute or obfuscation indicators"
    )
    severity: Severity = Severity.HIGH
    threshold: int = field(default=4)
    enabled_categories: set[str] = field(
        default_factory=lambda: set(INDICATOR_PATTERNS.keys())
    )
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1059.001",
            "mitre_attack_tactic": "Execution",
            "mitre_attack_tactic_id": "TA0002",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "PowerShell process execution with suspicious indicators (encoded command, execution policy bypass, download-and-execute) is consistent with T1059.001, but benign administrative PowerShell usage can also contain encoded commands.",
            "mitre_attack_investigation_recommendations": [
                "Decode encoded commands",
                "Check user account activity",
                "Review PowerShell transcription logs",
                "Isolate host if command is malicious",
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
            process_name = _basename(process.name or process.path)
            if not _is_powershell_process(process_name):
                continue

            command_line = process.command_line
            hits = [
                (category, weight)
                for category, weight in _match_indicators(command_line)
                if category in self.enabled_categories
            ]
            if not hits:
                continue

            total_weight = sum(weight for _, weight in hits)
            if total_weight < self.threshold:
                continue

            seen_ids.add(event_id)

            severity = self._severity_for_score(total_weight, len(hits))
            categories = sorted({category for category, _ in hits})
            description = (
                f"Suspicious PowerShell ({process_name or 'unknown'}) with "
                f"{len(hits)} indicator(s): {', '.join(categories)} "
                f"(weight {total_weight}, threshold {self.threshold})"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process_name,
                    "process_path": process.path,
                    "command_line": command_line,
                    "indicators": categories,
                    "indicator_weights": {
                        category: weight for category, weight in hits
                    },
                    "total_weight": total_weight,
                    "threshold": self.threshold,
                    "host": event.host,
                    "user": event.user,
                }
            )

            results.append(
                DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    severity=severity,
                    description=description,
                    evidence=[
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
                    ],
                    metadata=rule_metadata,
                )
            )

        return results

    @staticmethod
    def _severity_for_score(total_weight: int, indicator_count: int) -> Severity:
        if total_weight >= SCORE_HIGH or indicator_count >= 3:
            return Severity.HIGH
        if total_weight >= SCORE_MEDIUM or indicator_count >= 2:
            return Severity.MEDIUM
        return Severity.LOW


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.suspicious_powershell",
    name="Suspicious PowerShell",
    version="1.0.0",
    objective=(
        "Flag PowerShell command lines exhibiting encoded, hidden, bypass, "
        "download-and-execute, or obfuscation indicators"
    ),
    category="execution",
    severity=Severity.HIGH,
    attack_tactic="Execution",
    attack_tactic_id="TA0002",
    attack_technique="T1059.001",
    attack_technique_id=None,
    required_data_source="process execution logs (PowerShell operational, Sysmon)",
    required_fields=[
        "event_type",
        "process_name",
        "command_line",
        "host",
        "timestamp",
    ],
    threshold="indicator weight >= 4",
    time_window_seconds=None,
    false_positive_conditions=[
        "Benign administrative PowerShell using encoded commands",
        "Signed scripts with encoded content for obfuscation-free delivery",
    ],
    investigation_instructions=[
        "Decode encoded commands",
        "Check user account activity",
        "Review PowerShell transcription logs",
    ],
    external_references=["MITRE ATT&CK T1059.001"],
    test_references=[
        "tests/test_sentinelforge.py::test_encoded_powershell_triggers",
        "tests/test_sentinelforge.py::test_normal_administrative_powershell_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
