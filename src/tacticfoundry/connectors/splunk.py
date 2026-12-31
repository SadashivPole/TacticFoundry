"""Splunk HEC connector.

Ingests events from Splunk via HTTP Event Collector (HEC) into TacticFoundry's
event ingestion pipeline. Converts Splunk event format to OCSF-aligned events.

Splunk HEC event format:
{
    "event": { ...raw event data... },
    "sourcetype": "syslog",
    "source": "udp:514",
    "host": "webserver01",
    "index": "main",
    "time": "2024-01-15T10:30:00Z"
}
"""

from __future__ import annotations

from datetime import datetime
from typing import Any


def splunk_event_to_ocsf(hec_event: dict[str, Any]) -> dict[str, Any]:
    """Convert a Splunk HEC event to TacticFoundry event format.

    Maps Splunk HEC fields to OCSF-aligned event fields:
      - hec.event → data (raw event payload)
      - hec.sourcetype → source
      - hec.source → source_event_id context
      - hec.host → observer_name
      - hec.time → event_time
      - hec.index → data.index

    Returns a dict suitable for EventIngestRequest.
    """
    event_data = hec_event.get("event", {})
    if not isinstance(event_data, dict):
        event_data = {"raw": event_data}

    # Preserve Splunk metadata in the data payload
    enriched_data = dict(event_data)
    enriched_data["_splunk"] = {
        "sourcetype": hec_event.get("sourcetype"),
        "source": hec_event.get("source"),
        "host": hec_event.get("host"),
        "index": hec_event.get("index"),
    }

    # Parse event time
    event_time = None
    time_val = hec_event.get("time")
    if time_val:
        try:
            event_time = datetime.fromisoformat(
                str(time_val).replace("Z", "+00:00")
            )
        except (ValueError, AttributeError):
            event_time = None

    return {
        "source": hec_event.get("sourcetype", "splunk"),
        "source_event_id": hec_event.get("source"),
        "data": enriched_data,
        "event_time": event_time,
        "ingested_by": "splunk-hec-connector",
    }


def splunk_hec_to_events(hec_payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert a Splunk HEC payload (batch or single event) to TacticFoundry events.

    Splunk HEC can send a single event or a batch (JSON array of events).
    Top-level metadata (sourcetype, source, host, index, time) applies to
    all events in a batch.
    Returns a list of event dicts ready for ingestion.
    """
    if not hec_payload or not isinstance(hec_payload, dict):
        return []

    # Extract HEC metadata that applies to all events in a batch
    hec_metadata = {
        k: hec_payload[k]
        for k in ("sourcetype", "source", "host", "index", "time")
        if k in hec_payload
    }

    # A valid Splunk HEC payload must contain an "event" key (single event
    # dict or batch list). Payloads without it are malformed.
    if "event" not in hec_payload:
        return []

    events = hec_payload.get("event")
    if isinstance(events, dict):
        # Single event — wrap data under "event" key with metadata
        merged = dict(hec_metadata)
        merged["event"] = events
        return [splunk_event_to_ocsf(merged)]
    if isinstance(events, list):
        # Batch — merge metadata into each event, wrap data under "event"
        result = []
        for event in events:
            if isinstance(event, dict):
                merged = dict(hec_metadata)
                merged["event"] = event
                result.append(splunk_event_to_ocsf(merged))
        return result
    return []


class SplunkHECConfig:
    """Configuration for Splunk HEC connector."""

    def __init__(
        self,
        hec_token: str,
        hec_host: str = "localhost",
        hec_port: int = 8088,
        hec_ssl: bool = True,
        index: str = "main",
    ):
        self.hec_token = hec_token
        self.hec_host = hec_host
        self.hec_port = hec_port
        self.hec_ssl = hec_ssl
        self.index = index

    def headers(self) -> dict[str, str]:
        """Return HTTP headers for Splunk HEC requests."""
        return {
            "Authorization": f"Splunk {self.hec_token}",
            "Content-Type": "application/json",
        }

    def event_url(self) -> str:
        """Return the Splunk HEC event endpoint URL."""
        scheme = "https" if self.hec_ssl else "http"
        return f"{scheme}://{self.hec_host}:{self.hec_port}/services/collector/event"
