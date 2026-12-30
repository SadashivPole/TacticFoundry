"""Unit tests for SentinelForge detection evaluation metrics.

Runs without PostgreSQL — tests AlertLevelMetrics, EventLevelMetrics,
EvaluationResults, and evaluate_detections().
"""

from __future__ import annotations

from dataclasses import asdict

import pytest

from tacticfoundry.sentinelforge_engine.base import (
    DetectionResult,
    Evidence,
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


def _make_result(
    rule_id: str,
    rule_name: str,
    severity: str = "high",
    evidence_event_ids: list[str] | None = None,
    mitre_technique: str | None = None,
) -> DetectionResult:
    evidence = [
        Evidence(
            event_id=eid,
            timestamp="2024-01-15T10:30:00+00:00",
            source="json",
            host="host-1",
            raw={},
        )
        for eid in (evidence_event_ids or [])
    ]
    metadata: dict = {}
    if mitre_technique:
        metadata["mitre_attack_technique"] = mitre_technique
    return DetectionResult(
        rule_id=rule_id,
        rule_name=rule_name,
        severity=Severity[severity.upper()],
        description="test",
        evidence=evidence,
        metadata=metadata,
    )


# ---------------------------------------------------------------------------
# Metric dataclass tests
# ---------------------------------------------------------------------------


class TestAlertLevelMetrics:
    def test_to_dict(self):
        m = AlertLevelMetrics(
            total_alerts=10,
            true_positive_alerts=7,
            false_positive_alerts=2,
            attribution_error_alerts=1,
            unassessed_alerts=0,
            assessed_alerts=10,
            precision=0.7,
            assessment_coverage=1.0,
        )
        d = m.to_dict()
        assert d["total_alerts"] == 10
        assert d["precision"] == 0.7


class TestEventLevelMetrics:
    def test_to_dict(self):
        m = EventLevelMetrics(
            total_suspicious_events=20,
            detected_suspicious_events=15,
            undetected_suspicious_events=5,
            recall=0.75,
        )
        d = m.to_dict()
        assert d["recall"] == 0.75


# ---------------------------------------------------------------------------
# evaluate_detections tests
# ---------------------------------------------------------------------------


class TestEvaluateDetections:
    def test_alert_level_tp_fp(self):
        results = [
            _make_result(
                rule_id="sentinelforge.detection.failed_login_burst",
                rule_name="Failed Login Burst",
                evidence_event_ids=["evt-suspicious-1"],
                mitre_technique="T1110.001",
            ),
            _make_result(
                rule_id="sentinelforge.detection.suspicious_powershell",
                rule_name="Suspicious PowerShell",
                evidence_event_ids=["evt-benign-1"],
                mitre_technique="T1059.001",
            ),
        ]

        ground_truth = {
            "entries": [
                {
                    "event_id": "evt-suspicious-1",
                    "classification": "suspicious",
                    "expected_detection_categories": ["t1110.001"],
                },
                {
                    "event_id": "evt-benign-1",
                    "classification": "benign",
                },
            ]
        }

        eval_results = evaluate_detections(
            dataset_id="test-ds",
            detection_results=results,
            event_ground_truth=ground_truth,
        )

        assert eval_results.alert_level.total_alerts == 2
        assert eval_results.alert_level.true_positive_alerts == 1
        assert eval_results.alert_level.false_positive_alerts == 1
        assert eval_results.event_level.total_suspicious_events == 1
        assert eval_results.event_level.detected_suspicious_events == 1

    def test_attribution_error(self):
        """Alert on suspicious evidence with wrong category = attribution error."""
        results = [
            _make_result(
                rule_id="sentinelforge.detection.suspicious_powershell",
                rule_name="Suspicious PowerShell",
                evidence_event_ids=["evt-suspicious-1"],
                mitre_technique="T1059.001",  # wrong category for this event
            ),
        ]

        ground_truth = {
            "entries": [
                {
                    "event_id": "evt-suspicious-1",
                    "classification": "suspicious",
                    "expected_detection_categories": ["t1110.001"],  # expects T1110
                }
            ]
        }

        eval_results = evaluate_detections(
            dataset_id="test-ds",
            detection_results=results,
            event_ground_truth=ground_truth,
        )

        assert eval_results.alert_level.attribution_error_alerts == 1
        assert eval_results.alert_level.true_positive_alerts == 0
        assert eval_results.alert_level.false_positive_alerts == 0

    def test_unlabeled_evidence_unassessed(self):
        results = [
            _make_result(
                rule_id="sentinelforge.detection.failed_login_burst",
                rule_name="Failed Login Burst",
                evidence_event_ids=["evt-unlabeled-1"],
                mitre_technique="T1110.001",
            ),
        ]

        ground_truth = {
            "entries": [
                {
                    "event_id": "evt-unlabeled-1",
                    "classification": "unlabeled",
                }
            ]
        }

        eval_results = evaluate_detections(
            dataset_id="test-ds",
            detection_results=results,
            event_ground_truth=ground_truth,
        )

        assert eval_results.alert_level.unassessed_alerts == 1
        assert eval_results.alert_level.assessed_alerts == 0

    def test_event_level_recall(self):
        results = [
            _make_result(
                rule_id="sentinelforge.detection.failed_login_burst",
                rule_name="Failed Login Burst",
                evidence_event_ids=["evt-suspicious-1"],
                mitre_technique="T1110.001",
            ),
            # No detection for evt-suspicious-2
        ]

        ground_truth = {
            "entries": [
                {
                    "event_id": "evt-suspicious-1",
                    "classification": "suspicious",
                    "expected_detection_categories": ["t1110.001"],
                },
                {
                    "event_id": "evt-suspicious-2",
                    "classification": "suspicious",
                    "expected_detection_categories": ["t1110.001"],
                },
            ]
        }

        eval_results = evaluate_detections(
            dataset_id="test-ds",
            detection_results=results,
            event_ground_truth=ground_truth,
        )

        assert eval_results.event_level.total_suspicious_events == 2
        assert eval_results.event_level.detected_suspicious_events == 1
        assert eval_results.event_level.undetected_suspicious_events == 1
        assert eval_results.event_level.recall == 0.5

    def test_f1_invalid_alert_level(self):
        results = [
            _make_result(
                rule_id="sentinelforge.detection.failed_login_burst",
                rule_name="Failed Login Burst",
                evidence_event_ids=["evt-1"],
                mitre_technique="T1110.001",
            ),
        ]

        ground_truth = {
            "entries": [
                {
                    "event_id": "evt-1",
                    "classification": "suspicious",
                }
            ]
        }

        eval_results = evaluate_detections(
            dataset_id="test-ds",
            detection_results=results,
            event_ground_truth=ground_truth,
        )

        assert eval_results.f1_alert.valid is False
        assert eval_results.f1_event.valid is False

    def test_empty_results(self):
        eval_results = evaluate_detections(
            dataset_id="test-ds",
            detection_results=[],
            event_ground_truth={"entries": []},
        )

        assert eval_results.alert_level.total_alerts == 0
        assert eval_results.event_level.total_suspicious_events == 0
        assert eval_results.total_events == 0
