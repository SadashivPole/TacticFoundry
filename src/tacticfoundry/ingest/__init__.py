"""Telemetry ingestion and normalization package.

Provides the NormalizationService for converting raw source events to
OCSF-aligned format, and MITRE ATT&CK enrichment mappings.
"""

from tacticfoundry.ingest.mitre import MitreAttackMapping  # noqa: F401
from tacticfoundry.ingest.normalizer import NormalizationService  # noqa: F401
from tacticfoundry.ingest.outbox_consumer import (  # noqa: F401
    OutboxPublishError,
    OutboxPublisher,
)

__all__ = [
    "MitreAttackMapping",
    "NormalizationService",
    "OutboxPublishError",
    "OutboxPublisher",
]
