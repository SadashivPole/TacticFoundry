"""Suspicious Windows Command Shell detection rule (ported from SentinelForge, MIT License).

Detects suspicious cmd.exe execution based on parent-child process
relationships and command-line behavior. A single cmd.exe invocation is
not suspicious by itself; the rule requires both a suspicious parent
context and suspicious command-line indicators.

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

SUSPICIOUS_PARENTS = frozenset(
    {
        "winword",
        "excel",
        "powerpnt",
        "msaccess",
        "outlook",
        "wscript",
        "mshta",
        "chrome",
        "firefox",
        "iexplore",
        "edge",
        "acrord32",
        "acrord64",
        "notepad",
        "wordpad",
    }
)

SUSPICIOUS_CMD_PATTERNS: dict[str, re.Pattern[str]] = {
    "certutil_download": re.compile(
        r"certutil\s.*-(?:urlcache|decode|-f)", re.IGNORECASE
    ),
    "bitsadmin_download": re.compile(
        r"bitsadmin\s.*/(?:transfer|upload|download)", re.IGNORECASE
    ),
    "curl_download": re.compile(r"curl\s.*(?:-o|-O|--output)", re.IGNORECASE),
    "wget_download": re.compile(r"wget\s.*(?:-O|--output-document)", re.IGNORECASE),
    "powershell_encoded": re.compile(
        r"(?:^|[\s])(?:powershell|pwsh)(?:\.exe)?\s.*(?:-enc|-encodedcommand|-ep|-executionpolicy\s+bypass)",
        re.IGNORECASE,
    ),
    "reverse_shell": re.compile(
        r"(?:/c\s+)?(?:cmd|powershell|pwsh)(?:\.exe)?\s.*(?:nc|ncat|netcat|socat|bash -i|/dev/tcp)",
        re.IGNORECASE,
    ),
}


def _basename(path_or_name: str | None) -> str | None:
    if not path_or_name:
        return None
    text = path_or_name.strip()
    text = text.replace("/", "\\")
    parts = text.split("\\")
    name = parts[-1].lower() if parts else ""
    # Strip common executable extensions for comparison.
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name or None


def _is_cmd(process_name: str | None) -> bool:
    if not process_name:
        return False
    return process_name.strip().lower() in {"cmd", "cmd.exe"}


@dataclass
class WindowsCommandShellRule(DetectionRule):
    """Flags suspicious cmd.exe execution from Office/script-host parents."""

    rule_id: str = "sentinelforge.detection.windows_command_shell"
    name: str = "Suspicious Windows Command Shell"
    description: str = (
        "Suspicious cmd.exe execution from Office/script-host parents or with "
        "indicators of download-and-execute behavior"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1059.003",
            "mitre_attack_tactic": "Execution",
            "mitre_attack_tactic_id": "TA0002",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "Windows Command Shell execution from Office/script-host parents (e.g. winword.exe -> cmd.exe) is consistent with T1059.003. Command-line indicators such as certutil download-and-execute provide additional C2 context.",
            "mitre_attack_investigation_recommendations": [
                "Examine parent process context",
                "Check downloaded files",
                "Review command-line for encoded content",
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

        # Build parent index by pid.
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
            if not _is_cmd(process_name):
                continue

            # Check parent context.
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
                parent_name in SUSPICIOUS_PARENTS if parent_name else False
            )

            # Check command-line indicators.
            command_line = process.command_line or ""
            matched_indicators: list[str] = []
            for category, pattern in SUSPICIOUS_CMD_PATTERNS.items():
                if pattern.search(command_line):
                    matched_indicators.append(category)

            if not suspicious_parent and not matched_indicators:
                continue  # ordinary cmd.exe — no alert

            seen_ids.add(event_id)

            description_parts = []
            if suspicious_parent:
                description_parts.append(
                    f"suspicious parent {parent_name or '<unknown>'}"
                )
            if matched_indicators:
                description_parts.append(
                    f"cmd indicators: {', '.join(matched_indicators)}"
                )
            description = (
                f"Suspicious Windows Command Shell: "
                f"{parent_name or '<unknown>'} (ppid={process.ppid}) -> "
                f"cmd.exe (pid={process.pid}); " + "; ".join(description_parts)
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
                    "matched_indicators": matched_indicators,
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
    rule_id="sentinelforge.detection.windows_command_shell",
    name="Suspicious Windows Command Shell",
    version="1.0.0",
    objective=(
        "Detect suspicious cmd.exe execution from Office/script-host parents "
        "or with download-and-execute command-line indicators"
    ),
    category="execution",
    severity=Severity.HIGH,
    attack_tactic="Execution",
    attack_tactic_id="TA0002",
    attack_technique="T1059.003",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "parent_process",
        "command_line",
        "host",
        "timestamp",
        "pid",
        "ppid",
    ],
    threshold="suspicious parent or command-line indicator present",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative use of cmd.exe",
        "Developer toolchains spawning cmd.exe",
    ],
    investigation_instructions=[
        "Examine parent process context",
        "Check command-line for encoded content or download URLs",
        "Correlate with network events if download indicators present",
    ],
    external_references=["MITRE ATT&CK T1059.003"],
    test_references=[
        "tests/test_sentinelforge.py::test_windows_command_shell_suspicious_parent",
        "tests/test_sentinelforge.py::test_windows_command_shell_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
