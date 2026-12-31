"""Failed login burst detection rule (ported from SentinelForge, MIT License).

Detects multiple failed authentication attempts within a configurable time
window, grouped by source IP, username and destination host where available.

Every alert is backed by evidence from the original log events. No automatic
remediation is performed.

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from __future__ import annotations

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


def _parse_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into an aware UTC datetime.

    Returns None when the value is missing or unparseable. We never invent a
    timestamp.
    """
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
    auth = event.authentication
    return Evidence(
        event_id=event.event_id,
        timestamp=event.timestamp or "",
        source=event.source,
        event_type=event.event_type,
        user=event.user,
        host=event.host,
        source_address=auth.source_address if auth else None,
        raw=event.raw,
    )


@dataclass
class FailedLoginBurstRule(DetectionRule):
    """Detects multiple failed authentication attempts within a time window.

    Attempts are grouped by (source_address, username, host), using whatever
    fields are present in the log. Missing fields are represented as ``None``
    in the grouping key so events are never dropped or fabricated.
    """

    rule_id: str = "sentinelforge.detection.failed_login_burst"
    name: str = "Failed Login Burst"
    description: str = (
        "Multiple failed authentication attempts from a source within a time window"
    )
    severity: Severity = Severity.HIGH
    threshold: int = settings.login_rate_limit_attempts
    window_seconds: int = settings.login_rate_limit_window_seconds
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1110",
            "mitre_attack_subtechnique": "T1110.001",
            "mitre_attack_tactic": "Credential Access",
            "mitre_attack_tactic_id": "TA0006",
            "mitre_attack_mapping_confidence": "high",
            "mitre_attack_mapping_rationale": "Multiple failed authentication attempts against one account within a time window is the canonical definition of password guessing/brute force. The FailedLoginBurstRule groups failures by source IP, username, and host within a configurable window.",
            "mitre_attack_investigation_recommendations": [
                "Check for successful logins from source IP",
                "Review account lockout policies",
                "Identify targeted accounts",
            ],
            "mitre_attack_catalogue_version": "v20.1",
        }
    )

    def __post_init__(self) -> None:
        if self.metadata is None:
            self.metadata = {}
        self.metadata = dict(self.metadata)

    def evaluate(self, events: list[NormalizedEvent]) -> list[DetectionResult]:
        """Evaluate failed-login bursts against normalized events."""
        results: list[DetectionResult] = []

        failures: list[tuple[NormalizedEvent, datetime]] = []
        seen_ids: set[str] = set()

        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue

            auth = event.authentication
            if auth is None:
                continue
            if auth.outcome is None or str(auth.outcome).strip().lower() != "failure":
                continue

            ts = _parse_timestamp(event.timestamp)
            if ts is None:
                continue

            seen_ids.add(event_id)
            failures.append((event, ts))

        if not failures:
            return results

        failures.sort(key=lambda item: item[1])

        groups: dict[
            tuple[str | None, str | None, str | None],
            list[tuple[NormalizedEvent, datetime]],
        ] = {}
        for event, ts in failures:
            auth = event.authentication
            key = (
                auth.source_address if auth else None,
                auth.username if auth else None,
                event.host,
            )
            groups.setdefault(key, []).append((event, ts))

        for key, group_events in groups.items():
            bursts = self._find_bursts(
                group_events, self.threshold, self.window_seconds
            )
            if not bursts:
                continue

            for burst in bursts:
                evidence = [_evidence_from_event(event) for event, _ in burst]

                source_address, username, host = key
                group_label = ", ".join(
                    str(value) if value is not None else "<missing>" for value in key
                )
                description = (
                    f"{len(burst)} failed authentication attempts from {group_label} "
                    f"within {self.window_seconds}s (threshold {self.threshold})"
                )

                rule_metadata = dict(self.metadata)
                rule_metadata.update(
                    {
                        "threshold": self.threshold,
                        "window_seconds": self.window_seconds,
                        "count": len(burst),
                        "group_key": {
                            "source_address": source_address,
                            "username": username,
                            "host": host,
                        },
                        "first_timestamp": burst[0][0].timestamp,
                        "last_timestamp": burst[-1][0].timestamp,
                        "burst_count": len(bursts),
                    }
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
    def _find_bursts(
        events: list[tuple[NormalizedEvent, datetime]],
        threshold: int,
        window_seconds: int,
    ) -> list[list[tuple[NormalizedEvent, datetime]]]:
        """Find all non-overlapping bursts of ``threshold``+ events within ``window_seconds``."""
        n = len(events)
        if n < threshold:
            return []

        raw_bursts: list[list[tuple[NormalizedEvent, datetime]]] = []
        i = 0
        while i <= n - threshold:
            j = i
            while (
                j < n
                and (events[j][1] - events[i][1]).total_seconds() <= window_seconds
            ):
                j += 1
            count = j - i
            if count >= threshold:
                raw_bursts.append(events[i:j])
                i = j
            else:
                i += 1

        merged: list[list[tuple[NormalizedEvent, datetime]]] = []
        for burst in raw_bursts:
            if merged:
                last = merged[-1]
                gap = (burst[0][1] - last[-1][1]).total_seconds()
                if gap <= window_seconds:
                    merged[-1] = last + burst
                else:
                    merged.append(burst)
            else:
                merged.append(burst)

        return merged


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.failed_login_burst",
    name="Failed Login Burst",
    version="1.0.0",
    objective=(
        "Detect multiple failed authentication attempts from one source "
        "against one account within a configurable time window"
    ),
    category="authentication",
    severity=Severity.HIGH,
    attack_tactic="Credential Access",
    attack_tactic_id="TA0006",
    attack_technique="T1110",
    attack_technique_id="T1110.001",
    required_data_source="authentication logs",
    required_fields=[
        "event_type",
        "source_address",
        "username",
        "host",
        "timestamp",
        "outcome",
    ],
    threshold="settings.login_rate_limit_attempts",
    time_window_seconds="settings.login_rate_limit_window_seconds",
    false_positive_conditions=[
        "Legitimate repeated login failures (e.g., user forgot password)",
        "Service-account retry storms after credential rotation",
    ],
    investigation_instructions=[
        "Check for successful logins from the same source IP",
        "Review account lockout policies",
        "Identify targeted accounts",
    ],
    external_references=["MITRE ATT&CK T1110 / T1110.001"],
    test_references=[
        "tests/test_sentinelforge.py::test_failed_login_burst_detects",
        "tests/test_sentinelforge.py::test_failed_login_burst_single_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
