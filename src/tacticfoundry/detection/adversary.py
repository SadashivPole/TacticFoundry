"""Adversary simulation engine.

Implements atomic attack simulation (MITRE ATT&CK technique simulations)
for validating detection rules. Atomic tests produce simulated events that
detection rules are evaluated against — no actual system commands are
executed, making this safe for CI/CD pipelines.

Each atomic test maps to a MITRE ATT&CK technique and defines:
  - The technique ID and name
  - The simulated events it would produce
  - The detection rules that should fire
"""

from __future__ import annotations

from typing import Any


class AtomicTest:
    """A single atomic test simulating a MITRE ATT&CK technique."""

    def __init__(
        self,
        technique_id: str,
        technique_name: str,
        name: str,
        description: str,
        simulated_events: list[dict[str, Any]],
        expected_detection_rule_ids: list[str] | None = None,
    ):
        self.technique_id = technique_id
        self.technique_name = technique_name
        self.name = name
        self.description = description
        self.simulated_events = simulated_events
        self.expected_detection_rule_ids = expected_detection_rule_ids or []

    def run(self) -> list[dict[str, Any]]:
        """Execute the atomic test and return simulated events.

        Does NOT execute any actual system commands — returns the
        predefined simulated events that this technique would produce.
        """
        return list(self.simulated_events)


# Built-in atomic tests for common MITRE ATT&CK techniques
ATOMIC_TESTS: dict[str, AtomicTest] = {
    "T1059.003": AtomicTest(
        technique_id="T1059.003",
        technique_name="PowerShell",
        name="PowerShell Base64 Encoded Command",
        description="Simulates base64-encoded PowerShell command execution",
        simulated_events=[
            {
                "EventID": 4688,
                "CommandLine": "powershell -EncodedCommand aAB0AG0AbABvAHQA",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "User": "NT AUTHORITY\\SYSTEM",
            },
            {
                "EventID": 4688,
                "CommandLine": "cmd /c echo hello",
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "User": "NT AUTHORITY\\SYSTEM",
            },
        ],
        expected_detection_rule_ids=["T1059.003"],
    ),
    "T1003.001": AtomicTest(
        technique_id="T1003.001",
        technique_name="LSASS Memory Dump",
        name="LSASS Memory Dump via ProcDump",
        description="Simulates dumping LSASS process memory for credential extraction",
        simulated_events=[
            {
                "EventID": 4688,
                "CommandLine": "procdump -ma lsass.exe",
                "Image": "C:\\Tools\\procdump.exe",
                "User": "NT AUTHORITY\\SYSTEM",
            }
        ],
        expected_detection_rule_ids=["T1003.001"],
    ),
    "T1566.001": AtomicTest(
        technique_id="T1566.001",
        technique_name="Spearphishing Attachment",
        name="Spearphishing Attachment via Email",
        description="Simulates a spearphishing email with malicious attachment",
        simulated_events=[
            {
                "EventID": 1,
                "ProcessName": "OUTLOOK.EXE",
                "FileName": "C:\\Users\\user\\Downloads\\invoice.pdf.exe",
                "User": "DOMAIN\\user",
            }
        ],
        expected_detection_rule_ids=["T1566.001"],
    ),
}


def list_atomic_tests() -> list[dict[str, Any]]:
    """List all available atomic tests."""
    return [
        {
            "technique_id": t.technique_id,
            "technique_name": t.technique_name,
            "name": t.name,
            "description": t.description,
            "expected_detection_rule_ids": t.expected_detection_rule_ids,
        }
        for t in ATOMIC_TESTS.values()
    ]


def get_atomic_test(technique_id: str) -> AtomicTest | None:
    """Get an atomic test by MITRE ATT&CK technique ID."""
    return ATOMIC_TESTS.get(technique_id)


def simulate_technique(
    technique_id: str,
) -> list[dict[str, Any]] | None:
    """Run an atomic test and return simulated events.

    Returns None if the technique ID is not found.
    """
    test = get_atomic_test(technique_id)
    if test is None:
        return None
    return test.run()


class AdversarySimulationError(Exception):
    """Raised when adversary simulation fails."""
