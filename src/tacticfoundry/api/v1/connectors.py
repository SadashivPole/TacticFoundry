"""Connector management API.

Endpoints:
- GET /api/v1/connectors — list configured connectors
- POST /api/v1/connectors/splunk/ingest — Ingest Splunk HEC events
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from tacticfoundry.api.deps import DBSession
from tacticfoundry.auth.dependencies import CurrentUser
from tacticfoundry.connectors.splunk import (
    SplunkHECConfig,
    splunk_hec_to_events,
)

router = APIRouter(prefix="/connectors", tags=["connectors"])


@router.get(
    "",
    status_code=status.HTTP_200_OK,
)
def list_connectors(
    current_user: CurrentUser,
):
    """List configured connectors."""
    return [
        {
            "name": "splunk",
            "type": "siem",
            "description": "Splunk HTTP Event Collector (HEC) connector",
            "capabilities": ["ingest", "forward"],
        },
    ]


@router.post(
    "/splunk/ingest",
    status_code=status.HTTP_202_ACCEPTED,
)
def ingest_splunk_events(
    body: dict,
    db: DBSession,
    current_user: CurrentUser,
):
    """Ingest Splunk HEC events into TacticFoundry.

    Request body: Splunk HEC event payload (single event or batch).

    Converts Splunk events to OCSF-aligned format and returns them.
    Actual forwarding to the ingestion pipeline is handled by the caller.
    """
    try:
        events = splunk_hec_to_events(body)
    except Exception as exc:  # noqa: BLE001 — surface parse errors as 400
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse Splunk HEC payload: {exc}",
        ) from exc

    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No valid events found in Splunk HEC payload",
        )

    return {
        "connector": "splunk",
        "events_ingested": len(events),
        "events": events,
    }
