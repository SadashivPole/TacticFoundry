"""SentinelForge rule registry — bridges detection rules to TacticFoundry models.

Loads deterministic SentinelForge detection rules and registers them against
TacticFoundry's DetectionRule model from the database. Provides evaluation
against TacticFoundry Event records.

No second database is introduced — uses TacticFoundry's PostgreSQL session.
"""

from __future__ import annotations

from typing import Any

from tacticfoundry.db.models import DetectionRule, Event
from tacticfoundry.sentinelforge_engine.base import (
    DetectionResult,
    RuleRegistry,
)
from tacticfoundry.sentinelforge_engine.normalizer import NormalizedEvent
from tacticfoundry.sentinelforge_engine.rules import (
    AutomatedDiscoveryBurstRule,
    C2BeaconRule,
    DisableDefenderRule,
    EventLogClearingRule,
    FailedLoginBurstRule,
    LolbinProxyExecutionRule,
    LocalAccountCreationRule,
    PasswordSprayRule,
    ScheduledTaskRule,
    SuspiciousPowerShellRule,
    SuspiciousProcessTreeRule,
    WindowsCommandShellRule,
)

# Mapping from SentinelForge rule_id to TacticFoundry DB rule_id.
# SentinelForge rule_ids are namespaced (e.g. sentinelforge.detection.*).
# TacticFoundry DetectionRule.rule_id is the canonical identifier.
SENTINELFORGE_TO_TACTICFOUNDRY_RULE_ID = {
    "sentinelforge.detection.failed_login_burst": "sentinelforge.detection.failed_login_burst",
    "sentinelforge.detection.suspicious_powershell": "sentinelforge.detection.suspicious_powershell",
    "sentinelforge.detection.suspicious_processtree": "sentinelforge.detection.suspicious_processtree",
    "sentinelforge.detection.c2_beacon": "sentinelforge.detection.c2_beacon",
    "sentinelforge.detection.windows_command_shell": "sentinelforge.detection.windows_command_shell",
    "sentinelforge.detection.scheduled_task": "sentinelforge.detection.scheduled_task",
    "sentinelforge.detection.local_account_creation": "sentinelforge.detection.local_account_creation",
    "sentinelforge.detection.event_log_clearing": "sentinelforge.detection.event_log_clearing",
    "sentinelforge.detection.disable_defender": "sentinelforge.detection.disable_defender",
    "sentinelforge.detection.lolbin_proxy_execution": "sentinelforge.detection.lolbin_proxy_execution",
    "sentinelforge.detection.automated_discovery_burst": "sentinelforge.detection.automated_discovery_burst",
    "sentinelforge.detection.password_spray": "sentinelforge.detection.password_spray",
}


def _event_to_normalized(event: Event) -> NormalizedEvent:
    """Convert a TacticFoundry Event DB record to a NormalizedEvent.

    TacticFoundry stores events as raw JSON in the ``data`` column with
    OCSF-aligned typed columns. The raw JSON is preserved verbatim under
    ``NormalizedEvent.raw``.
    """
    raw = dict(event.data) if isinstance(event.data, dict) else {}
    raw["event_id"] = str(event.id)
    if event.event_time is not None:
        raw["timestamp"] = event.event_time.isoformat()
    if event.actor_username:
        raw.setdefault("user", event.actor_username)
    if event.source:
        raw.setdefault("source", event.source)
    if event.event_type_name:
        raw.setdefault("event_type", event.event_type_name)

    return NormalizedEvent(
        event_id=str(event.id),
        source=event.source or "unknown",
        raw=raw,
        timestamp=raw.get("timestamp"),
        event_type=raw.get("event_type"),
        user=raw.get("user"),
        host=raw.get("host"),
    )


class SentinelForgeRuleRegistry(RuleRegistry):
    """Registry that loads SentinelForge detection rules and evaluates them
    against TacticFoundry Event records.

    Rules are instantiated from the SentinelForge deterministic rule classes
    and registered with their SentinelForge rule_id. The registry can also
    sync rules to/from TacticFoundry's DetectionRule model.
    """

    def __init__(self) -> None:
        super().__init__()
        self._register_all_rules()

    def _register_all_rules(self) -> None:
        """Instantiate and register all SentinelForge detection rules."""
        rule_classes = [
            FailedLoginBurstRule,
            SuspiciousPowerShellRule,
            SuspiciousProcessTreeRule,
            C2BeaconRule,
            WindowsCommandShellRule,
            ScheduledTaskRule,
            LocalAccountCreationRule,
            EventLogClearingRule,
            DisableDefenderRule,
            LolbinProxyExecutionRule,
            AutomatedDiscoveryBurstRule,
            PasswordSprayRule,
        ]
        for rule_cls in rule_classes:
            rule = rule_cls()
            self.register(rule)

    def sync_to_database(self, db) -> int:
        """Create DetectionRule rows in TacticFoundry for all registered rules.

        Returns the number of rules created or updated. Existing rules with
        the same rule_id are updated in place (no duplicates).
        """
        count = 0
        for rule in self.all():
            tactic_id = SENTINELFORGE_TO_TACTICFOUNDRY_RULE_ID.get(
                rule.rule_id, rule.rule_id
            )
            existing = db.execute(
                __import__("sqlalchemy").select(DetectionRule).where(
                    DetectionRule.rule_id == tactic_id
                )
            ).scalar_one_or_none()

            metadata = dict(rule.metadata)
            mitre_tactic = metadata.get("mitre_attack_tactic")
            mitre_technique = metadata.get("mitre_attack_technique")
            mitre_sub = metadata.get("mitre_attack_subtechnique")

            if existing:
                existing.name = rule.name
                existing.description = rule.description
                existing.mitre_tactic = mitre_tactic
                existing.mitre_technique = mitre_technique
                existing.mitre_technique_sub = mitre_sub
                existing.severity = rule.severity.value
                existing.source = "sentinelforge"
                existing.status = "active"
                existing.is_enabled = True
                existing.detection = {
                    "rule_id": rule.rule_id,
                    "metadata": metadata,
                }
            else:
                new_rule = DetectionRule(
                    rule_id=tactic_id,
                    name=rule.name,
                    description=rule.description,
                    author="Sadashiv Pole",
                    source="sentinelforge",
                    status="active",
                    mitre_tactic=mitre_tactic,
                    mitre_technique=mitre_technique,
                    mitre_technique_sub=mitre_sub,
                    detection={
                        "rule_id": rule.rule_id,
                        "metadata": metadata,
                    },
                    references=metadata.get("external_references", []),
                    severity=rule.severity.value,
                    is_enabled=True,
                )
                db.add(new_rule)
            count += 1

        db.commit()
        return count

    def evaluate_events(self, events: list[Event]) -> list[DetectionResult]:
        """Evaluate all registered rules against TacticFoundry Event records.

        Converts each Event to a NormalizedEvent and runs all rules.
        Returns a list of DetectionResult objects.
        """
        normalized = [_event_to_normalized(e) for e in events]
        return self.evaluate_all(normalized)
