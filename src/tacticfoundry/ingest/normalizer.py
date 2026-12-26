"""Event normalization service.

Converts raw source events to OCSF-aligned format using registered
event mappings, then enriches with MITRE ATT&CK tactics and techniques.
"""

from __future__ import annotations

from typing import Any

from tacticfoundry.db.models import Event, EventMapping
from tacticfoundry.db.models.base import utc_now
from tacticfoundry.ingest.mitre import MitreAttackMapping


class NormalizationService:
    """Normalizes pending events to OCSF format using source mappings."""

    def __init__(self, db_session):
        self.db = db_session

    def normalize_event(self, event: Event) -> dict[str, Any]:
        """Normalize a single event using its source mapping.

        Returns the normalized OCSF-aligned dict, or raises ValueError
        if no mapping exists for the event's source.
        """
        mapping = (
            self.db.query(EventMapping)
            .filter(EventMapping.source == event.source, EventMapping.is_active.is_(True))
            .order_by(EventMapping.mapping_version.desc())
            .first()
        )

        if mapping is None:
            raise ValueError(f"No active mapping found for source: {event.source}")

        mapping_data = mapping.mapping_data
        field_map = mapping_data.get("fields", {})
        transforms = mapping_data.get("transforms", {})

        normalized: dict[str, Any] = {}

        # Apply field mappings: source_path -> ocsf_field
        for ocsf_field, source_path in field_map.items():
            value = self._get_nested(event.data, source_path)
            if value is not None:
                # Apply transform if configured
                transform = transforms.get(ocsf_field)
                if transform:
                    value = self._apply_transform(value, transform)
                normalized[ocsf_field] = value

        # Copy over any OCSF fields already present in source data
        ocsf_fields = {
            "event_type_id", "event_type_name", "category_uid", "category_name",
            "class_uid", "class_name", "severity_id", "severity_name",
            "activity_id", "activity_name",
        }
        for field in ocsf_fields:
            if field not in normalized and field in event.data:
                normalized[field] = event.data[field]

        # Enrich with MITRE ATT&CK
        mitre = MitreAttackMapping.enrich(
            normalized.get("event_type_name"), normalized.get("category_uid")
        )
        normalized["mitre_attack"] = mitre

        # Add normalization metadata
        normalized["_normalization"] = {
            "mapping_source": event.source,
            "mapping_version": mapping.mapping_version,
            "normalized_at": utc_now().isoformat(),
        }

        return normalized

    def normalize_pending_events(self, limit: int = 100) -> dict[str, int]:
        """Normalize all pending events up to limit.

        Returns a dict with counts: normalized, failed, skipped.
        """
        pending = (
            self.db.query(Event)
            .filter(Event.normalization_status == "pending")
            .limit(limit)
            .all()
        )

        counts = {"normalized": 0, "failed": 0, "skipped": 0}

        for event in pending:
            try:
                normalized = self.normalize_event(event)
                event.normalized_data = normalized
                event.normalization_status = "normalized"
                counts["normalized"] += 1
            except ValueError as exc:
                # No mapping for this source — mark as skipped
                event.normalization_status = "skipped"
                event.normalized_data = {"error": str(exc)}
                counts["skipped"] += 1
            except Exception as exc:
                # Unexpected error — mark as failed
                event.normalization_status = "failed"
                event.normalized_data = {"error": str(exc)}
                counts["failed"] += 1

        self.db.commit()
        return counts

    def _get_nested(self, data: dict[str, Any], path: str) -> Any:
        """Retrieve a value from a nested dict using dot notation.

        E.g., _get_nested({"a": {"b": 1}}, "a.b") returns 1.
        """
        if not path:
            return None
        parts = path.split(".")
        current: Any = data
        for part in parts:
            if not isinstance(current, dict) or part not in current:
                return None
            current = current[part]
        return current

    def _apply_transform(self, value: Any, transform: dict[str, Any]) -> Any:
        """Apply a configured transform to a mapped value.

        Supported transforms:
          - type: "uppercase" -> str(value).upper()
          - type: "lowercase" -> str(value).lower()
          - type: "int" -> int(value)
          - type: "map" -> transform["mapping"].get(value, value)
        """
        transform_type = transform.get("type")
        if transform_type == "uppercase":
            return str(value).upper()
        if transform_type == "lowercase":
            return str(value).lower()
        if transform_type == "int":
            return int(value)
        if transform_type == "map":
            mapping = transform.get("mapping", {})
            return mapping.get(str(value), value)
        return value
