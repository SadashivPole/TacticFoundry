"""Suspicious Lolbin Proxy Execution detection rule (ported from SentinelForge, MIT License).

Detects suspicious mshta/rundll32/regsvr32 execution (T1218).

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

LOLBIN_PROCESS_NAMES = frozenset({"mshta", "rundll32", "regsvr32"})


def _basename(path_or_name: str | None) -> str | None:
    if not path_or_name:
        return None
    text = path_or_name.strip()
    text = text.replace("/", "\\")
    parts = text.split("\\")
    name = parts[-1].lower() if parts else ""
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name or None


def _is_lolbin(process_name: str | None) -> bool:
    if not process_name:
        return False
    return process_name.strip().lower() in LOLBIN_PROCESS_NAMES


@dataclass
class LolbinProxyExecutionRule(DetectionRule):
    """Flags suspicious mshta/rundll32/regsvr32 execution."""

    rule_id: str = "sentinelforge.detection.lolbin_proxy_execution"
    name: str = "Lolbin Proxy Execution"
    description: str = (
        "Suspicious mshta/rundll32/regsvr32 execution (T1218)"
    )
    severity: Severity = Severity.HIGH
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1218",
            "mitre_attack_tactic": "Defense Evasion",
            "mitre_attack_tactic_id": "TA0005",
            "mitre_attack_mapping_confidence": "high",
            "mitre_attack_mapping_rationale": "Suspicious mshta/rundll32/regsvr32 execution is consistent with T1218, System Binary Proxy Execution, under Defense Evasion (TA0005).",
            "mitre_attack_investigation_recommendations": [
                "Examine the script or DLL being loaded",
                "Check network connections from the lolbin process",
                "Correlate with file creation events",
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
            if not _is_lolbin(process_name):
                continue

            seen_ids.add(event_id)

            description = (
                f"Suspicious lolbin proxy execution: {process_name} "
                f"(pid={process.pid}) on {event.host or '<unknown>'}"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "process_name": process_name,
                    "process_path": process.path,
                    "command_line": process.command_line,
                    "pid": process.pid,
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
    rule_id="sentinelforge.detection.lolbin_proxy_execution",
    name="Lolbin Proxy Execution",
    version="1.0.0",
    objective=(
        "Detect suspicious mshta/rundll32/regsvr32 execution (T1218)"
    ),
    category="defense_evasion",
    severity=Severity.HIGH,
    attack_tactic="Defense Evasion",
    attack_tactic_id="TA0005",
    attack_technique="T1218",
    attack_technique_id=None,
    required_data_source="process execution logs (Sysmon Event ID 1)",
    required_fields=[
        "event_type",
        "process_name",
        "command_line",
        "host",
        "timestamp",
        "pid",
    ],
    threshold="lolbin process name present",
    time_window_seconds=None,
    false_positive_conditions=[
        "Legitimate administrative use of lolbin binaries",
        "Signed scripts or DLLs loaded by lolbin processes",
    ],
    investigation_instructions=[
        "Examine the script or DLL being loaded",
        "Check network connections from the lolbin process",
        "Correlate with file creation events",
    ],
    external_references=["MITRE ATT&CK T1218"],
    test_references=[
        "tests/test_sentinelforge.py::test_lolbin_proxy_execution_detects",
        "tests/test_sentinelforge.py::test_lolbin_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
