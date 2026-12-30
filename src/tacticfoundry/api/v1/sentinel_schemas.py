"""Pydantic schemas for SentinelForge detection engine API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class NormalizedEventIn(BaseModel):
    """Input event for detection evaluation."""

    event_id: str = Field(..., description="Unique event identifier")
    source: str = Field("json", description="Event source (json, jsonl, sysmon)")
    raw: dict[str, Any] = Field(..., description="Original raw log payload")
    timestamp: str | None = Field(None, description="ISO-8601 UTC timestamp")
    event_type: str | None = Field(None, description="Normalized event type")
    user: str | None = Field(None, description="User associated with the event")
    host: str | None = Field(None, description="Host associated with the event")


class EvidenceOut(BaseModel):
    """Evidence output for a detection result."""

    event_id: str
    timestamp: str
    source: str
    event_type: str | None = None
    user: str | None = None
    host: str | None = None
    source_address: str | None = None
    raw: dict[str, Any] = {}


class DetectionResultOut(BaseModel):
    """Detection result output."""

    detection_id: str
    rule_id: str
    rule_name: str
    severity: str
    description: str
    evidence: list[EvidenceOut]
    triggered_at: str
    metadata: dict[str, Any] = {}


class EvaluateRequest(BaseModel):
    """Request to evaluate detection rules against events."""

    events: list[NormalizedEventIn] = Field(
        ..., description="List of normalized events to evaluate"
    )


class EvaluateResponse(BaseModel):
    """Response from detection rule evaluation."""

    results: list[DetectionResultOut]
    total_results: int
    rules_evaluated: int


class RuleCatalogOut(BaseModel):
    """Catalog entry output for a detection rule."""

    rule_id: str
    name: str
    version: str
    objective: str
    category: str
    severity: str
    attack_tactic: str | None = None
    attack_tactic_id: str | None = None
    attack_technique: str | None = None
    attack_technique_id: str | None = None
    required_data_source: str | None = None
    required_fields: list[str] = []
    execution_status: str = "working"
    validation_status: str = "unvalidated"


class RulesListResponse(BaseModel):
    """List of registered detection rules."""

    rules: list[RuleCatalogOut]
    total: int


class EvaluationMetricOut(BaseModel):
    """Evaluation metric output."""

    dataset_id: str
    total_events: int
    labeled_events: int
    benign_events: int
    suspicious_events: int
    unlabeled_events: int
    alert_level: dict[str, Any]
    event_level: dict[str, Any]
    rule_alert_metrics: list[dict[str, Any]]
    rule_event_metrics: list[dict[str, Any]]
    f1_alert: dict[str, Any]
    f1_event: dict[str, Any]
    per_classification_breakdown: dict[str, dict[str, int]]
