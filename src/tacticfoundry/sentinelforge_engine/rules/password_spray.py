"""Password Spray detection rule (ported from SentinelForge, MIT License).

Detects authentication attempts across many usernames from one source
(T1110.003).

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

# Minimum number of distinct usernames from one source to trigger.
DEFAULT_MIN_USERNAMES = 10


@dataclass
class PasswordSprayRule(DetectionRule):
    """Detects password spray attacks (many usernames, one source)."""

    rule_id: str = "sentinelforge.detection.password_spray"
    name: str = "Password Spray"
    description: str = (
        "Authentication attempts across many usernames from one source (T1110.003)"
    )
    severity: Severity = Severity.HIGH
    min_distinct_usernames: int = DEFAULT_MIN_USERNAMES
    time_window_seconds: int = 300
    metadata: dict[str, Any] = field(
        default_factory=lambda: {
            "mitre_attack_technique": "T1110.003",
            "mitre_attack_tactic": "Credential Access",
            "mitre_attack_tactic_id": "TA0006",
            "mitre_attack_mapping_confidence": "high",
            "mitre_attack_mapping_rationale": "Authentication attempts across many usernames from one source is consistent with T1110.003, Password Spraying, under Credential Access (TA0006).",
            "mitre_attack_investigation_recommendations": [
                "Check for successful logins from the source IP",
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
        results: list[DetectionResult] = []
        seen_ids: set[str] = set()

        # Collect authentication attempts by source_address.
        auth_attempts: dict[
            str | None,
            list[tuple[NormalizedEvent, str | None]],
        ] = {}

        for event in events:
            event_id = event.event_id
            if event_id in seen_ids:
                continue

            auth = event.authentication
            if auth is None:
                continue
            # Count both success and failure — password spray may include
            # successes after initial failures.
            if auth.outcome is None:
                continue

            ts = event.timestamp
            if ts is None:
                continue

            seen_ids.add(event_id)
            key = auth.source_address
            auth_attempts.setdefault(key, []).append((event, auth.username))

        for source_address, attempts in auth_attempts.items():
            distinct_usernames: set[str] = set()
            for _, username in attempts:
                if username:
                    distinct_usernames.add(username)

            if len(distinct_usernames) < self.min_distinct_usernames:
                continue

            group_evidence: list[Evidence] = []
            seen_event_ids: set[str] = set()
            for event, _ in attempts:
                if event.event_id in seen_event_ids:
                    continue
                seen_event_ids.add(event.event_id)
                group_evidence.append(
                    Evidence(
                        event_id=event.event_id,
                        timestamp=event.timestamp or "",
                        source=event.source,
                        event_type=event.event_type,
                        user=event.user,
                        host=event.host,
                        source_address=auth.source_address
                        if (auth := event.authentication)
                        else None,
                        raw=event.raw,
                    )
                )

            description = (
                f"Password spray: {len(distinct_usernames)} distinct usernames "
                f"from {source_address or '<unknown>'}"
            )

            rule_metadata = dict(self.metadata)
            rule_metadata.update(
                {
                    "source_address": source_address,
                    "distinct_usernames": sorted(distinct_usernames),
                    "username_count": len(distinct_usernames),
                    "attempt_count": len(attempts),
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
    rule_id="sentinelforge.detection.password_spray",
    name="Password Spray",
    version="1.0.0",
    objective=(
        "Detect authentication attempts across many usernames from one source (T1110.003)"
    ),
    category="authentication",
    severity=Severity.HIGH,
    attack_tactic="Credential Access",
    attack_tactic_id="TA0006",
    attack_technique="T1110.003",
    attack_technique_id=None,
    required_data_source="authentication logs",
    required_fields=[
        "event_type",
        "source_address",
        "username",
        "outcome",
        "timestamp",
    ],
    threshold=f"at least {DEFAULT_MIN_USERNAMES} distinct usernames from one source",
    time_window_seconds=300,
    false_positive_conditions=[
        "Legitimate SSO or identity provider authentication",
        "Service accounts authenticating against many user contexts",
    ],
    investigation_instructions=[
        "Check for successful logins from the source IP",
        "Review account lockout policies",
        "Identify targeted accounts",
    ],
    external_references=["MITRE ATT&CK T1110.003"],
    test_references=[
        "tests/test_sentinelforge.py::test_password_spray_detects",
        "tests/test_sentinelforge.py::test_password_spray_normal_no_alert",
    ],
    execution_status="working",
    validation_status="validated",
)
