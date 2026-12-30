"""MITRE ATT&CK catalogue loader (ported from SentinelForge, MIT License).

Loads technique entries from a JSON manifest and provides queryable access.
Catalogue definitions are stored separately from detection records.

Attribution: Original code from SentinelForge (MIT License,
https://github.com/SadashivPole/sentinelforge-ai).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class TechniqueEntry:
    """A single MITRE ATT&CK technique or sub-technique catalogue entry."""

    technique_id: str
    technique_name: str
    technique_description: str
    tactic_ids: list[str]
    tactic_names: list[str]
    subtechnique_parent_id: str | None
    platforms: list[str]
    attack_version: str
    source_url: str
    applicable_log_sources: list[str]
    required_telemetry: list[str]
    available_telemetry: list[str]
    evidence_fields: list[str]
    associated_detection_rule_ids: list[str]
    detection_status: str
    mapping_confidence: str
    mapping_rationale: str
    investigation_recommendations: list[str]
    validation_status: str
    last_reviewed: str
    revoked: bool = False
    x_mitre_deprecated: bool = False
    revoked_replacement: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TechniqueEntry":
        return cls(
            technique_id=data["technique_id"],
            technique_name=data["technique_name"],
            technique_description=data.get("technique_description", ""),
            tactic_ids=data.get("tactic_ids", []),
            tactic_names=data.get("tactic_names", []),
            subtechnique_parent_id=data.get("subtechnique_parent_id"),
            platforms=data.get("platforms", []),
            attack_version=data.get("attack_version", "v20.1"),
            source_url=data.get("source_url", ""),
            applicable_log_sources=data.get("applicable_log_sources", []),
            required_telemetry=data.get("required_telemetry", []),
            available_telemetry=data.get("available_telemetry", []),
            evidence_fields=data.get("evidence_fields", []),
            associated_detection_rule_ids=data.get("associated_detection_rule_ids", []),
            detection_status=data.get("detection_status", ""),
            mapping_confidence=data.get("mapping_confidence", ""),
            mapping_rationale=data.get("mapping_rationale", ""),
            investigation_recommendations=data.get("investigation_recommendations", []),
            validation_status=data.get("validation_status", ""),
            last_reviewed=data.get("last_reviewed", ""),
            revoked=data.get("revoked", False),
            x_mitre_deprecated=data.get("x_mitre_deprecated", False),
            revoked_replacement=data.get("revoked_replacement"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "technique_description": self.technique_description,
            "tactic_ids": self.tactic_ids,
            "tactic_names": self.tactic_names,
            "subtechnique_parent_id": self.subtechnique_parent_id,
            "platforms": self.platforms,
            "attack_version": self.attack_version,
            "source_url": self.source_url,
            "applicable_log_sources": self.applicable_log_sources,
            "required_telemetry": self.required_telemetry,
            "available_telemetry": self.available_telemetry,
            "evidence_fields": self.evidence_fields,
            "associated_detection_rule_ids": self.associated_detection_rule_ids,
            "detection_status": self.detection_status,
            "mapping_confidence": self.mapping_confidence,
            "mapping_rationale": self.mapping_rationale,
            "investigation_recommendations": self.investigation_recommendations,
            "validation_status": self.validation_status,
            "last_reviewed": self.last_reviewed,
            "revoked": self.revoked,
            "x_mitre_deprecated": self.x_mitre_deprecated,
            "revoked_replacement": self.revoked_replacement,
        }


VALID_STATUSES = {
    "IMPLEMENTED_AND_TESTED",
    "IMPLEMENTED_NEEDS_VALIDATION",
    "TELEMETRY_AVAILABLE_NO_DETECTION",
    "PLANNED_REQUIRES_TELEMETRY",
    "UNSUPPORTED_BY_CURRENT_TELEMETRY",
}

VALID_CONFIDENCE_LEVELS = {"high", "medium", "low", "none"}

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_ID_RE = re.compile(r"^TA\d{4}$")


class ATTACKCatalogue:
    """In-memory registry of MITRE ATT&CK technique catalogue entries.

    Entries are loaded from a JSON manifest. The catalogue is a reference
    inventory only — catalogue membership is never treated as implemented
    detection coverage.
    """

    def __init__(self, entries: list[TechniqueEntry]) -> None:
        self._by_id: dict[str, TechniqueEntry] = {}
        self._duplicate_ids: set[str] = set()
        self._by_tactic: dict[str, list[TechniqueEntry]] = {}
        self._by_status: dict[str, list[TechniqueEntry]] = {}
        self._by_rule: dict[str, list[TechniqueEntry]] = {}
        for entry in entries:
            if entry.technique_id in self._by_id:
                self._duplicate_ids.add(entry.technique_id)
            self._by_id[entry.technique_id] = entry
            for tactic_id in entry.tactic_ids:
                self._by_tactic.setdefault(tactic_id, []).append(entry)
            self._by_status.setdefault(entry.detection_status, []).append(entry)
            for rule_id in entry.associated_detection_rule_ids:
                self._by_rule.setdefault(rule_id, []).append(entry)

    @classmethod
    def from_json(cls, path: str | Path) -> "ATTACKCatalogue":
        """Load a catalogue from a JSON manifest file."""
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        entries = [TechniqueEntry.from_dict(item) for item in data.get("entries", [])]
        return cls(entries)

    def get(self, technique_id: str) -> TechniqueEntry | None:
        return self._by_id.get(technique_id)

    def all(self) -> list[TechniqueEntry]:
        return list(self._by_id.values())

    def by_tactic(self, tactic_id: str) -> list[TechniqueEntry]:
        return list(self._by_tactic.get(tactic_id, []))

    def by_status(self, status: str) -> list[TechniqueEntry]:
        return list(self._by_status.get(status, []))

    def by_rule(self, rule_id: str) -> list[TechniqueEntry]:
        return list(self._by_rule.get(rule_id, []))

    def implemented_and_tested(self) -> list[TechniqueEntry]:
        return self.by_status("IMPLEMENTED_AND_TESTED")

    def count(self) -> int:
        return len(self._by_id)

    def count_by_status(self) -> dict[str, int]:
        return {status: len(entries) for status, entries in self._by_status.items()}

    def count_by_tactic(self) -> dict[str, int]:
        return {tactic: len(entries) for tactic, entries in self._by_tactic.items()}

    def validate(self) -> list[str]:
        errors: list[str] = []
        ids: set[str] = set()

        # Check for duplicates detected during construction.
        for dup_id in self._duplicate_ids:
            errors.append(f"Duplicate technique_id: {dup_id}")

        for entry in self.all():
            if entry.technique_id in ids:
                errors.append(f"Duplicate technique_id: {entry.technique_id}")
            ids.add(entry.technique_id)

            if not TECHNIQUE_ID_RE.match(entry.technique_id):
                errors.append(f"Invalid technique_id format: {entry.technique_id}")

            for tactic_id in entry.tactic_ids:
                if not TACTIC_ID_RE.match(tactic_id):
                    errors.append(
                        f"Invalid tactic_id format: {tactic_id} "
                        f"(in {entry.technique_id})"
                    )

            if (
                entry.subtechnique_parent_id is not None
                and entry.subtechnique_parent_id not in ids
            ):
                errors.append(
                    f"Sub-technique {entry.technique_id} references "
                    f"nonexistent parent {entry.subtechnique_parent_id}"
                )

            if entry.detection_status not in VALID_STATUSES:
                errors.append(
                    f"Invalid detection_status '{entry.detection_status}' "
                    f"for {entry.technique_id}"
                )

            if entry.mapping_confidence not in VALID_CONFIDENCE_LEVELS:
                errors.append(
                    f"Invalid mapping_confidence '{entry.mapping_confidence}' "
                    f"for {entry.technique_id}"
                )

            if (
                entry.detection_status == "IMPLEMENTED_AND_TESTED"
                and not entry.associated_detection_rule_ids
            ):
                errors.append(
                    f"IMPLEMENTED_AND_TESTED entry {entry.technique_id} "
                    f"has no associated detection rules"
                )

            if (
                entry.detection_status
                in (
                    "IMPLEMENTED_AND_TESTED",
                    "IMPLEMENTED_NEEDS_VALIDATION",
                    "TELEMETRY_AVAILABLE_NO_DETECTION",
                )
                and not entry.mapping_rationale.strip()
            ):
                errors.append(f"Entry {entry.technique_id} has empty mapping_rationale")

        return errors
