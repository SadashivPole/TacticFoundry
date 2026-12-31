"""Statistical C2 beacon detection rule (ported from SentinelForge, MIT License).

Analyzes outbound network connection intervals to detect potential beaconing
patterns — repeated, periodic connections to a destination that are
characteristic of command-and-control (C2) communication.

The rule does NOT classify traffic as confirmed C2. It flags "Potential C2
Beaconing" for analyst review.

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from __future__ import annotations

import statistics
from datetime import UTC, datetime
from dataclasses import dataclass, field
from typing import Any

from tacticfoundry.sentinelforge_engine.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    Severity,
)
from tacticfoundry.sentinelforge_engine.normalizer import NetworkInfo, NormalizedEvent


def _parse_timestamp(value: str | None):
    from datetime import UTC, datetime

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


def _evidence_from_event(event: NormalizedEvent) -> Evidence:
    net = event.network
    return Evidence(
        event_id=event.event_id,
        timestamp=event.timestamp or "",
        source=event.source,
        event_type=event.event_type,
        user=event.user,
        host=event.host,
        source_address=net.remote_address if net else None,
        raw=event.raw,
    )


def _regularity_score(std_dev: float, mean_interval: float) -> float:
    if mean_interval <= 0:
        return 1.0 if std_dev == 0 else 0.0
    cv = std_dev / mean_interval
    return max(0.0, min(1.0, 1.0 - cv))


def _heuristic_pattern_tier(mean_interval: float) -> str:
    if mean_interval <= 300.0:
        return "short_interval"
    if mean_interval <= 3600.0:
        return "medium_interval"
    return "long_interval"


_APPLICATION_LAYER_PROTOCOLS = {
    "http",
    "https",
    "dns",
    "smb",
    "ssh",
    "ftp",
    "smtp",
    "imap",
    "pop3",
    "ntp",
    "snmp",
    "ldap",
}

_STANDARD_PORTS = {
    "http": {80, 8080},
    "https": {443, 8443},
    "dns": {53},
    "ssh": {22},
    "smtp": {25, 587},
    "ftp": {21},
    "imap": {143, 993},
    "pop3": {110, 995},
    "ldap": {389, 636},
    "ntp": {123},
    "snmp": {161},
    "smb": {445},
}

_SUSPICIOUS_PROCESSES = {
    "powershell",
    "pwsh",
    "cmd",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "certutil",
    "certutil.exe",
    "bitsadmin",
    "bitsadmin.exe",
    "mshta",
    "mshta.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
}


def _is_ip_address(value: str | None) -> bool:
    if not value:
        return False
    text = value.strip()
    parts = text.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return True
    return ":" in text


def _normalize_process_name(name: str | None) -> str | None:
    if not name:
        return None
    text = name.strip().replace("/", "\\")
    parts = text.split("\\")
    name_only = parts[-1].lower() if parts else ""
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name_only.endswith(ext):
            name_only = name_only[: -len(ext)]
            break
    return name_only or None


def _has_suspicious_app_context(net: NetworkInfo, process_name: str | None) -> bool:
    suspicious_process = False
    if process_name:
        proc_norm = process_name.strip().lower()
        for ext in (".exe", ".com", ".bat", ".cmd"):
            if proc_norm.endswith(ext):
                proc_norm = proc_norm[: -len(ext)]
                break
        if proc_norm in _SUSPICIOUS_PROCESSES:
            suspicious_process = True

    raw_ip = False
    if net.remote_address and _is_ip_address(net.remote_address):
        proto = (net.protocol or "").strip().lower()
        if proto in ("http", "https", "dns", "smb"):
            raw_ip = True

    return suspicious_process and raw_ip


def _has_c2_context_evidence(net: NetworkInfo, process_name: str | None = None) -> bool:
    if not net.protocol:
        return False
    proto = net.protocol.strip().lower()
    if proto not in _APPLICATION_LAYER_PROTOCOLS:
        return False
    if net.remote_port is None:
        return False
    standard = _STANDARD_PORTS.get(proto, set())
    if net.remote_port in standard:
        return False
    return _has_suspicious_app_context(net, process_name)


@dataclass
class C2BeaconRule(DetectionRule):
    """Detects potential C2 beaconing from statistical regularity of
    connection intervals."""

    rule_id: str = "sentinelforge.detection.c2_beacon"
    name: str = "Potential C2 Beaconing"
    description: str = (
        "Repeated, periodic outbound connections to a destination consistent "
        "with command-and-control beaconing"
    )
    severity: Severity = Severity.MEDIUM
    min_connections: int = 6  # default beacon minimum connections
    regularity_tolerance: float = 0.25  # default regularity tolerance
    allowlisted_destinations: set[str] = field(default_factory=set)
    allowlisted_ports: set[int] = field(default_factory=set)
    allowlisted_processes: set[str] = field(default_factory=set)
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1071",
            "mitre_attack_tactic": "Command and Control",
            "mitre_attack_tactic_id": "TA0011",
            "mitre_attack_mapping_confidence": "medium",
            "mitre_attack_mapping_rationale": "Periodic outbound connections with non-standard ports and suspicious process context are consistent with C2 beaconing, but legitimate periodic traffic can produce identical patterns.",
            "mitre_attack_investigation_recommendations": [
                "Review connection interval regularity and destination reputation",
                "Check allowlisted destinations/ports/processes",
                "Correlate with process that initiated connections",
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

        connections: list[tuple[NormalizedEvent, datetime, NetworkInfo]] = []
        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue
            net = event.network
            if net is None:
                continue
            if net.remote_address is None:
                continue
            ts = _parse_timestamp(event.timestamp)
            if ts is None:
                continue
            seen_ids.add(event_id)
            connections.append((event, ts, net))

        if not connections:
            return results

        groups: dict[
            tuple[str | None, str | None, int | None],
            list[tuple[NormalizedEvent, datetime, NetworkInfo]],
        ] = {}
        for event, ts, net in connections:
            key = (event.host, net.remote_address, net.remote_port)
            groups.setdefault(key, []).append((event, ts, net))

        for key, group in groups.items():
            host, dest_ip, dest_port = key

            if dest_ip in self.allowlisted_destinations:
                continue
            if dest_port is not None and dest_port in self.allowlisted_ports:
                continue

            process_name = self._group_process_name(group)
            if process_name and process_name.lower() in {
                p.lower() for p in self.allowlisted_processes
            }:
                continue

            if len(group) < self.min_connections:
                continue

            group.sort(key=lambda item: item[1])

            intervals: list[float] = []
            for i in range(1, len(group)):
                delta = (group[i][1] - group[i - 1][1]).total_seconds()
                if delta >= 0:
                    intervals.append(delta)

            if len(intervals) < 1:
                continue

            total_connections = len(group)
            mean_interval = statistics.mean(intervals)
            median_interval = statistics.median(intervals)
            if len(intervals) >= 2:
                std_dev = statistics.pstdev(intervals)
            else:
                std_dev = 0.0
            min_interval = min(intervals)
            max_interval = max(intervals)
            score = _regularity_score(std_dev, mean_interval)

            if score < (1.0 - self.regularity_tolerance):
                continue

            dest = dest_ip or ""
            if dest.startswith("169.254."):
                continue

            evidence = [_evidence_from_event(event) for event, _, _ in group]

            first_ts = group[0][0].timestamp
            last_ts = group[-1][0].timestamp

            pattern_tier = _heuristic_pattern_tier(mean_interval)

            rule_metadata = dict(self.metadata)
            rule_metadata["pattern_tier"] = pattern_tier

            net_sample = group[0][2]
            if _has_c2_context_evidence(net_sample, process_name):
                rule_metadata.update(
                    {
                        "mitre_attack_technique": "T1071",
                        "mitre_attack_tactic": "Command and Control",
                        "mitre_attack_tactic_id": "TA0011",
                        "mitre_attack_mapping_confidence": "medium",
                        "mitre_attack_mapping_rationale": "Periodic outbound connections with non-standard ports and suspicious process context are consistent with C2 beaconing, but legitimate periodic traffic can produce identical patterns.",
                        "mitre_attack_investigation_recommendations": [
                            "Correlate with process execution events on source host",
                            "Check destination reputation",
                            "Review command-line context",
                        ],
                        "mitre_attack_catalogue_version": "v20.1",
                    }
                )
            rule_metadata.update(
                {
                    "detection_id": f"{self.rule_id}.{host}.{dest_ip}.{dest_port}",
                    "host": host,
                    "destination_ip": dest_ip,
                    "destination_port": dest_port,
                    "connection_count": total_connections,
                    "mean_interval_seconds": round(mean_interval, 4),
                    "median_interval_seconds": round(median_interval, 4),
                    "standard_deviation_seconds": round(std_dev, 4),
                    "regularity_score": round(score, 4),
                    "regularity_threshold": round(1.0 - self.regularity_tolerance, 4),
                    "min_interval_seconds": round(min_interval, 4),
                    "max_interval_seconds": round(max_interval, 4),
                    "first_timestamp": first_ts,
                    "last_timestamp": last_ts,
                    "process_name": process_name,
                    "label": "Potential C2 Beaconing",
                    "confirmation": "Not confirmed C2 — requires analyst investigation.",
                }
            )

            description = (
                f"Potential C2 beaconing: {total_connections} connections from "
                f"{host or '<unknown>'} to {dest_ip}:{dest_port or '<any>'} "
                f"with mean interval {mean_interval:.1f}s, regularity "
                f"score {score:.2f} (threshold {1.0 - self.regularity_tolerance:.2f}), "
                f"pattern_tier={pattern_tier}"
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

    @staticmethod
    def _group_process_name(
        group: list[tuple[NormalizedEvent, datetime, NetworkInfo]],
    ) -> str | None:
        from collections import Counter

        names: list[str] = []
        for event, _, _ in group:
            proc = event.process
            if proc is None:
                continue
            name = proc.name or proc.path
            if name:
                names.append(name)
        if not names:
            return None
        return Counter(names).most_common(1)[0][0]


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.c2_beacon",
    name="Potential C2 Beaconing",
    version="1.0.0",
    objective=(
        "Detect repeated, periodic outbound connections to a destination "
        "consistent with command-and-control beaconing"
    ),
    category="command_and_control",
    severity=Severity.MEDIUM,
    attack_tactic="Command and Control",
    attack_tactic_id="TA0011",
    attack_technique="T1071",
    attack_technique_id=None,
    required_data_source="network connection logs",
    required_fields=[
        "event_type",
        "source_address",
        "dest_address",
        "dest_port",
        "timestamp",
        "protocol",
    ],
    threshold="min_connections >= settings.beacon_min_connections",
    time_window_seconds=None,
    false_positive_conditions=[
        "EDR heartbeats, software updates, monitoring agents, scheduled polling",
        "Legitimate periodic API polling from known services",
    ],
    investigation_instructions=[
        "Review connection interval regularity and destination reputation",
        "Check allowlisted destinations/ports/processes",
        "Correlate with process that initiated connections",
    ],
    external_references=["MITRE ATT&CK T1071"],
    test_references=[
        "tests/test_sentinelforge.py::test_c2_beacon_detects_regular_intervals",
        "tests/test_sentinelforge.py::test_c2_beacon_irregular_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
