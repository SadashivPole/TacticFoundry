"""Module G: Detection & Correlation Engine.

Correlates multiple ingested events over time or sequence to detect complex multi-stage attacks.
"""

from __future__ import annotations

from typing import Any


class CorrelationRule:
    """A rule that correlates multiple events."""

    def __init__(
        self,
        correlation_id: str,
        name: str,
        sequence: list[dict[str, Any]],
        timeframe_seconds: int = 300,
    ):
        self.correlation_id = correlation_id
        self.name = name
        self.sequence = sequence  # List of event match criteria
        self.timeframe_seconds = timeframe_seconds

    def evaluate(self, events: list[dict[str, Any]]) -> bool:
        """Evaluate whether a stream of events matches the correlation sequence in order."""
        if not self.sequence or not events:
            return False

        seq_idx = 0
        for event in events:
            current_criteria = self.sequence[seq_idx]
            match = True
            for k, expected in current_criteria.items():
                if event.get(k) != expected:
                    match = False
                    break
            if match:
                seq_idx += 1
                if seq_idx >= len(self.sequence):
                    return True
        return False
