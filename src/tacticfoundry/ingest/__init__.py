"""Telemetry ingestion and normalization package.

Provides the NormalizationService for converting raw source events to
OCSF-aligned format, and MITRE ATT&CK enrichment mappings.
"""

from tacticfoundry.ingest.mitre import MitreAttackMapping  # noqa: F401
from tacticfoundry.ingest.normalizer import NormalizationService  # noqa: F401

__all__ = ["MitreAttackMapping", "NormalizationService"]
