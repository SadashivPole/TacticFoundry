"""SentinelForge detection engine — ported into TacticFoundry.

Deterministic Python detection rules with traceable evidence, MITRE ATT&CK
metadata, and detection quality evaluation. MIT License (SentinelForge).
Attribution preserved per SentinelForge LICENSE.

This package does NOT introduce a second database. It reuses TacticFoundry's
PostgreSQL models (Event, DetectionRule, Alert, Incident) and auth/RBAC.
"""

from tacticfoundry.sentinelforge_engine.attack import (
    VALID_CONFIDENCE_LEVELS,
    VALID_STATUSES,
    ATTACKCatalogue,
    TechniqueEntry,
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
    EvaluationResults,
    EventLevelMetrics,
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
from tacticfoundry.sentinelforge_engine.registry import (
    SENTINELFORGE_TO_TACTICFOUNDRY_RULE_ID,
    SentinelForgeRuleRegistry,
    _event_to_normalized,
)
from tacticfoundry.sentinelforge_engine.rules import (
    AutomatedDiscoveryBurstRule,
    C2BeaconRule,
    DisableDefenderRule,
    EventLogClearingRule,
    FailedLoginBurstRule,
    LocalAccountCreationRule,
    LolbinProxyExecutionRule,
    PasswordSprayRule,
    ScheduledTaskRule,
    SuspiciousPowerShellRule,
    SuspiciousProcessTreeRule,
    WindowsCommandShellRule,
)

__all__ = [
    "SENTINELFORGE_TO_TACTICFOUNDRY_RULE_ID",
    "VALID_CONFIDENCE_LEVELS",
    "VALID_STATUSES",
    "ATTACKCatalogue",
    "AlertLevelMetrics",
    "AuthenticationInfo",
    "AutomatedDiscoveryBurstRule",
    "C2BeaconRule",
    "DetectionResult",
    "DetectionRule",
    "DisableDefenderRule",
    "EvaluationResults",
    "EventLevelMetrics",
    "EventLogClearingRule",
    "Evidence",
    "FailedLoginBurstRule",
    "LocalAccountCreationRule",
    "LolbinProxyExecutionRule",
    "NetworkInfo",
    "NormalizedEvent",
    "PasswordSprayRule",
    "ProcessInfo",
    "RuleAlertMetrics",
    "RuleCatalogEntry",
    "RuleEventMetrics",
    "RuleRegistry",
    "ScheduledTaskRule",
    "SentinelForgeRuleRegistry",
    "Severity",
    "SuspiciousPowerShellRule",
    "SuspiciousProcessTreeRule",
    "TechniqueEntry",
    "WindowsCommandShellRule",
    "_event_to_normalized",
    "evaluate_detections",
]
