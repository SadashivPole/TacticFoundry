"""Deterministic detection rules (ported from SentinelForge, MIT License).

Each rule subclasses :class:`tacticfoundry.sentinelforge_engine.base.DetectionRule`
and produces :class:`DetectionResult` objects backed by traceable evidence.

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from tacticfoundry.sentinelforge_engine.rules.automated_discovery_burst import (
    AutomatedDiscoveryBurstRule,
)
from tacticfoundry.sentinelforge_engine.rules.c2_beacon import C2BeaconRule
from tacticfoundry.sentinelforge_engine.rules.disable_defender import (
    DisableDefenderRule,
)
from tacticfoundry.sentinelforge_engine.rules.event_log_clearing import (
    EventLogClearingRule,
)
from tacticfoundry.sentinelforge_engine.rules.failed_logins import (
    FailedLoginBurstRule,
)
from tacticfoundry.sentinelforge_engine.rules.local_account_creation import (
    LocalAccountCreationRule,
)
from tacticfoundry.sentinelforge_engine.rules.lolbin_proxy_execution import (
    LolbinProxyExecutionRule,
)
from tacticfoundry.sentinelforge_engine.rules.password_spray import (
    PasswordSprayRule,
)
from tacticfoundry.sentinelforge_engine.rules.powershell import (
    SuspiciousPowerShellRule,
)
from tacticfoundry.sentinelforge_engine.rules.processtree import (
    SuspiciousProcessTreeRule,
)
from tacticfoundry.sentinelforge_engine.rules.scheduled_task import (
    ScheduledTaskRule,
)
from tacticfoundry.sentinelforge_engine.rules.windows_command_shell import (
    WindowsCommandShellRule,
)

__all__ = [
    "AutomatedDiscoveryBurstRule",
    "C2BeaconRule",
    "DisableDefenderRule",
    "EventLogClearingRule",
    "FailedLoginBurstRule",
    "LocalAccountCreationRule",
    "LolbinProxyExecutionRule",
    "PasswordSprayRule",
    "ScheduledTaskRule",
    "SuspiciousPowerShellRule",
    "SuspiciousProcessTreeRule",
    "WindowsCommandShellRule",
]
