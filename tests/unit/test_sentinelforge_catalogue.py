"""Unit tests for SentinelForge MITRE ATT&CK catalogue (ported from SentinelForge).

Runs without PostgreSQL — tests ATTACKCatalogue and TechniqueEntry.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from tacticfoundry.sentinelforge_engine.attack import (
    VALID_CONFIDENCE_LEVELS,
    VALID_STATUSES,
    ATTACKCatalogue,
    TechniqueEntry,
)


def _make_entry(
    technique_id: str = "T1110",
    detection_status: str = "IMPLEMENTED_AND_TESTED",
    mapping_confidence: str = "high",
    rule_ids: list[str] | None = None,
    tactic_ids: list[str] | None = None,
) -> TechniqueEntry:
    return TechniqueEntry(
        technique_id=technique_id,
        technique_name="Brute Force",
        technique_description="Adversaries may use brute force techniques",
        tactic_ids=tactic_ids or ["TA0006"],
        tactic_names=["Credential Access"],
        subtechnique_parent_id=None,
        platforms=["Windows", "Linux"],
        attack_version="v20.1",
        source_url="https://attack.mitre.org/techniques/T1110/",
        applicable_log_sources=["authentication logs"],
        required_telemetry=["event_type", "outcome"],
        available_telemetry=["event_type", "outcome", "username"],
        evidence_fields=["event_id", "timestamp", "source_address"],
        associated_detection_rule_ids=rule_ids
        if rule_ids is not None
        else ["sentinelforge.detection.failed_login_burst"],
        detection_status=detection_status,
        mapping_confidence=mapping_confidence,
        mapping_rationale="Brute force authentication attempts",
        investigation_recommendations=["Check for successful logins"],
        validation_status="validated",
        last_reviewed="2024-01-15",
    )


def _write_catalogue(entries: list[dict]) -> str:
    data = {"entries": entries}
    fd, path = tempfile.mkstemp(suffix=".json")
    with open(fd, "w") as f:
        json.dump(data, f)
    return path


# ---------------------------------------------------------------------------
# TechniqueEntry tests
# ---------------------------------------------------------------------------


class TestTechniqueEntry:
    def test_from_dict(self):
        data = {
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "technique_description": "Adversaries may abuse PowerShell",
            "tactic_ids": ["TA0002"],
            "tactic_names": ["Execution"],
            "subtechnique_parent_id": "T1059",
            "platforms": ["Windows"],
            "attack_version": "v20.1",
            "detection_status": "IMPLEMENTED_AND_TESTED",
            "mapping_confidence": "medium",
            "mapping_rationale": "PowerShell execution detected",
        }
        entry = TechniqueEntry.from_dict(data)
        assert entry.technique_id == "T1059.001"
        assert entry.subtechnique_parent_id == "T1059"
        assert entry.detection_status == "IMPLEMENTED_AND_TESTED"

    def test_to_dict_roundtrip(self):
        entry = _make_entry()
        d = entry.to_dict()
        assert d["technique_id"] == "T1110"
        assert d["detection_status"] == "IMPLEMENTED_AND_TESTED"
        assert d["mapping_confidence"] == "high"

    def test_valid_statuses(self):
        assert "IMPLEMENTED_AND_TESTED" in VALID_STATUSES
        assert "TELEMETRY_AVAILABLE_NO_DETECTION" in VALID_STATUSES

    def test_valid_confidence_levels(self):
        assert "high" in VALID_CONFIDENCE_LEVELS
        assert "medium" in VALID_CONFIDENCE_LEVELS
        assert "low" in VALID_CONFIDENCE_LEVELS
        assert "none" in VALID_CONFIDENCE_LEVELS


# ---------------------------------------------------------------------------
# ATTACKCatalogue tests
# ---------------------------------------------------------------------------


class TestATTACKCatalogue:
    def test_from_json(self):
        entries = [
            _make_entry(technique_id="T1110"),
            _make_entry(technique_id="T1059.001"),
        ]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            assert catalogue.count() == 2
            assert catalogue.get("T1110") is not None
            assert catalogue.get("T1059.001") is not None
            assert catalogue.get("T9999") is None
        finally:
            Path(path).unlink()

    def test_by_tactic(self):
        entries = [
            _make_entry(technique_id="T1110", tactic_ids=["TA0006"]),
            _make_entry(technique_id="T1059.001", tactic_ids=["TA0002"]),
        ]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            ta0006 = catalogue.by_tactic("TA0006")
            assert len(ta0006) == 1
            assert ta0006[0].technique_id == "T1110"
        finally:
            Path(path).unlink()

    def test_by_status(self):
        entries = [
            _make_entry(
                technique_id="T1110", detection_status="IMPLEMENTED_AND_TESTED"
            ),
            _make_entry(
                technique_id="T1059.001", detection_status="PLANNED_REQUIRES_TELEMETRY"
            ),
        ]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            implemented = catalogue.implemented_and_tested()
            assert len(implemented) == 1
            assert implemented[0].technique_id == "T1110"
        finally:
            Path(path).unlink()

    def test_by_rule(self):
        entries = [
            _make_entry(
                technique_id="T1110",
                rule_ids=["sentinelforge.detection.failed_login_burst"],
            ),
        ]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            by_rule = catalogue.by_rule("sentinelforge.detection.failed_login_burst")
            assert len(by_rule) == 1
        finally:
            Path(path).unlink()

    def test_validate_duplicate_ids(self):
        entries = [
            _make_entry(technique_id="T1110"),
            _make_entry(technique_id="T1110"),  # duplicate
        ]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            errors = catalogue.validate()
            assert any("Duplicate" in e for e in errors)
        finally:
            Path(path).unlink()

    def test_validate_invalid_technique_id(self):
        entries = [_make_entry(technique_id="INVALID")]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            errors = catalogue.validate()
            assert any("Invalid technique_id" in e for e in errors)
        finally:
            Path(path).unlink()

    def test_validate_implemented_without_rules(self):
        entries = [_make_entry(technique_id="T1110", rule_ids=[])]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            errors = catalogue.validate()
            assert any("no associated detection rules" in e for e in errors)
        finally:
            Path(path).unlink()

    def test_count_by_status(self):
        entries = [
            _make_entry(
                technique_id="T1110", detection_status="IMPLEMENTED_AND_TESTED"
            ),
            _make_entry(
                technique_id="T1059.001", detection_status="PLANNED_REQUIRES_TELEMETRY"
            ),
            _make_entry(
                technique_id="T1071", detection_status="PLANNED_REQUIRES_TELEMETRY"
            ),
        ]
        path = _write_catalogue([e.to_dict() for e in entries])
        try:
            catalogue = ATTACKCatalogue.from_json(path)
            counts = catalogue.count_by_status()
            assert counts["IMPLEMENTED_AND_TESTED"] == 1
            assert counts["PLANNED_REQUIRES_TELEMETRY"] == 2
        finally:
            Path(path).unlink()
