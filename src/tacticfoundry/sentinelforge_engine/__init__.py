"""SentinelForge detection engine — ported into TacticFoundry.

Deterministic Python detection rules with traceable evidence, MITRE ATT&CK
metadata, and detection quality evaluation. MIT License (SentinelForge).
Attribution preserved per SentinelForge LICENSE.

This package does NOT introduce a second database. It reuses TacticFoundry's
PostgreSQL models (Event, DetectionRule, Alert, Incident) and auth/RBAC.
"""

from tacticfoundry.sentinelforge_engine.attack import (
    ATTACKCatalogue,
    TechniqueEntry,
    VALID_CONFIDENCE_LEVELS,
    VALID_STATUSES,
)
from tacticfoundry.sentinelforge_engine.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    RuleRegistry,
    Severity,
)
from tacticfoundry.sentinelforge_engine.evaluation import (
    AlertLevelMetrics,
    EventLevelMetrics,
    EvaluationResults,
    RuleAlertMetrics,
    RuleEventMetrics,
    evaluate_detections,
)
from tacticfoundry.sentinelforge_engine.normalizer import (
    AuthenticationInfo,
    NetworkInfo,
    NormalizedEvent,
    ProcessInfo,
)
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
from tacticfoundry.sentinelforge_engine.registry import (
    SENTINELFORGE_TO_TACTICFOUNDRY_RULE_ID,
    SentinelForgeRuleRegistry,
    _event_to_normalized,
)

__all__ = [
    "DetectionResult",
    "DetectionRule",
    "Evidence",
    "RuleCatalogEntry",
    "RuleRegistry",
    "Severity",
    "AuthenticationInfo",
    "NetworkInfo",
    "NormalizedEvent",
    "ProcessInfo",
    "SentinelForgeRuleRegistry",
    "SENTINELFORGE_TO_TACTICFOUNDRY_RULE_ID",
    "_event_to_normalized",
    "ATTACKCatalogue",
    "TechniqueEntry",
    "VALID_CONFIDENCE_LEVELS",
    "VALID_STATUSES",
    "AlertLevelMetrics",
    "EventLevelMetrics",
    "EvaluationResults",
    "RuleAlertMetrics",
    "RuleEventMetrics",
    "evaluate_detections",
    "AutomatedDiscoveryBurstRule",
    "C2BeaconRule",
    "DisableDefenderRule",
    "EventLogClearingRule",
    "FailedLoginBurstRule",
    "LolbinProxyExecutionRule",
    "LocalAccountCreationRule",
    "PasswordSprayRule",
    "ScheduledTaskRule",
    "SuspiciousPowerShellRule",
    "SuspiciousProcessTreeRule",
    "WindowsCommandShellRule",
]
