"""Unit tests for event ingestion API schemas.

Runs without PostgreSQL — pure Pydantic validation tests.
"""

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from tacticfoundry.api.v1.event_schemas import (
    EventBatchIngestRequest,
    EventBatchIngestResponse,
    EventIngestRequest,
    EventIngestResponse,
    EventMappingRequest,
    EventMappingResponse,
    EventResponse,
    NormalizationResponse,
    OutboxPublishResponse,
    OutboxResponse,
)


class TestEventIngestRequest:
    """Tests for EventIngestRequest schema."""

    def test_valid_request(self):
        """Valid request passes validation."""
        req = EventIngestRequest(
            source="splunk",
            source_event_id="evt_001",
            data={"event_type": "Process Activity"},
            ingested_by="user1",
        )
        assert req.source == "splunk"
        assert req.source_event_id == "evt_001"
        assert req.data == {"event_type": "Process Activity"}
        assert req.ingested_by == "user1"

    def test_source_required(self):
        """Source is required."""
        with pytest.raises(ValidationError):
            EventIngestRequest(data={"event_type": "Process Activity"})

    def test_source_whitespace_stripped(self):
        """Source whitespace is stripped."""
        req = EventIngestRequest(source="  splunk  ", data={})
        assert req.source == "splunk"

    def test_source_empty_rejected(self):
        """Empty source is rejected."""
        with pytest.raises(ValidationError):
            EventIngestRequest(source="", data={})

    def test_source_too_long_rejected(self):
        """Source longer than 100 chars is rejected."""
        with pytest.raises(ValidationError):
            EventIngestRequest(source="x" * 101, data={})

    def test_source_max_length_accepted(self):
        """Source exactly 100 chars is accepted."""
        req = EventIngestRequest(source="x" * 100, data={})
        assert len(req.source) == 100

    def test_source_event_id_optional(self):
        """source_event_id is optional."""
        req = EventIngestRequest(source="splunk", data={})
        assert req.source_event_id is None

    def test_ingested_by_optional(self):
        """ingested_by is optional."""
        req = EventIngestRequest(source="splunk", data={})
        assert req.ingested_by is None

    def test_ingested_by_too_long_rejected(self):
        """ingested_by longer than 255 chars is rejected."""
        with pytest.raises(ValidationError):
            EventIngestRequest(source="splunk", data={}, ingested_by="x" * 256)

    def test_data_required(self):
        """data is required."""
        with pytest.raises(ValidationError):
            EventIngestRequest(source="splunk")


class TestEventIngestResponse:
    """Tests for EventIngestResponse schema."""

    def test_valid_response(self):
        """Valid response passes validation."""
        resp = EventIngestResponse(
            status="accepted",
            event_id=str(uuid4()),
            normalization_status="pending",
        )
        assert resp.status == "accepted"
        assert resp.normalization_status == "pending"

    def test_normalization_status_values(self):
        """Various normalization status values are accepted."""
        for status in ["pending", "normalized", "failed", "skipped"]:
            resp = EventIngestResponse(
                status="accepted",
                event_id=str(uuid4()),
                normalization_status=status,
            )
            assert resp.normalization_status == status


class TestEventBatchIngestRequest:
    """Tests for EventBatchIngestRequest schema."""

    def test_valid_batch(self):
        """Valid batch request passes validation."""
        req = EventBatchIngestRequest(
            events=[
                EventIngestRequest(source="splunk", data={"a": 1}),
                EventIngestRequest(source="sentinel", data={"b": 2}),
            ]
        )
        assert len(req.events) == 2

    def test_events_required(self):
        """events is required."""
        with pytest.raises(ValidationError):
            EventBatchIngestRequest()

    def test_events_min_length_one(self):
        """events must have at least one item."""
        with pytest.raises(ValidationError):
            EventBatchIngestRequest(events=[])

    def test_events_max_length_thousand(self):
        """events max 1000 items."""
        events = [EventIngestRequest(source="splunk", data={}) for _ in range(1000)]
        req = EventBatchIngestRequest(events=events)
        assert len(req.events) == 1000

    def test_events_one_over_thousand_rejected(self):
        """1001 events is rejected."""
        events = [EventIngestRequest(source="splunk", data={}) for _ in range(1001)]
        with pytest.raises(ValidationError):
            EventBatchIngestRequest(events=events)


class TestEventBatchIngestResponse:
    """Tests for EventBatchIngestResponse schema."""

    def test_valid_response(self):
        """Valid response passes validation."""
        resp = EventBatchIngestResponse(
            status="accepted",
            accepted=2,
            rejected=0,
            event_ids=[str(uuid4()), str(uuid4())],
        )
        assert resp.accepted == 2
        assert resp.rejected == 0
        assert len(resp.event_ids) == 2


class TestEventMappingRequest:
    """Tests for EventMappingRequest schema."""

    def test_valid_request(self):
        """Valid mapping request passes validation."""
        req = EventMappingRequest(
            source="qualys",
            source_version="1.0",
            mapping_data={"fields": {"title": "event_type_name"}},
            is_active=True,
        )
        assert req.source == "qualys"
        assert req.source_version == "1.0"
        assert req.is_active is True

    def test_source_required(self):
        """Source is required."""
        with pytest.raises(ValidationError):
            EventMappingRequest(mapping_data={})

    def test_source_whitespace_stripped(self):
        """Source whitespace is stripped."""
        req = EventMappingRequest(source="  qualys  ", mapping_data={})
        assert req.source == "qualys"

    def test_is_active_defaults_true(self):
        """is_active defaults to True."""
        req = EventMappingRequest(source="qualys", mapping_data={})
        assert req.is_active is True

    def test_mapping_data_required(self):
        """mapping_data is required."""
        with pytest.raises(ValidationError):
            EventMappingRequest(source="qualys")


class TestEventMappingResponse:
    """Tests for EventMappingResponse schema."""

    def test_valid_response(self):
        """Valid response passes validation."""
        resp = EventMappingResponse(
            source="qualys",
            source_version="1.0",
            mapping_version=1,
            mapping_data={"fields": {}},
            is_active=True,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        assert resp.source == "qualys"
        assert resp.mapping_version == 1


class TestOutboxResponse:
    """Tests for OutboxResponse schema."""

    def test_valid_response(self):
        """Valid response passes validation."""
        resp = OutboxResponse(
            id=str(uuid4()),
            event_id=uuid4(),
            destination="splunk",
            status="published",
            attempts=1,
            last_error=None,
            next_retry_at=None,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        assert resp.destination == "splunk"
        assert resp.status == "published"

    def test_status_values(self):
        """Various status values are accepted."""
        for status in ["pending", "published", "failed", "dead_letter"]:
            resp = OutboxResponse(
                id=str(uuid4()),
                event_id=uuid4(),
                destination="splunk",
                status=status,
                attempts=0,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
            assert resp.status == status


class TestNormalizationResponse:
    """Tests for NormalizationResponse schema."""

    def test_valid_response(self):
        """Valid response passes validation."""
        resp = NormalizationResponse(
            status="completed",
            normalized=5,
            failed=1,
            skipped=2,
        )
        assert resp.normalized == 5
        assert resp.failed == 1
        assert resp.skipped == 2

    def test_zero_counts(self):
        """Zero counts are valid."""
        resp = NormalizationResponse(status="completed", normalized=0, failed=0, skipped=0)
        assert resp.normalized == 0


class TestOutboxPublishResponse:
    """Tests for OutboxPublishResponse schema."""

    def test_valid_response(self):
        """Valid response passes validation."""
        resp = OutboxPublishResponse(
            status="completed",
            published=3,
            failed=1,
            retried=2,
            dead_lettered=1,
        )
        assert resp.published == 3
        assert resp.failed == 1
        assert resp.retried == 2
        assert resp.dead_lettered == 1

    def test_zero_counts(self):
        """Zero counts are valid."""
        resp = OutboxPublishResponse(status="completed", published=0, failed=0, retried=0, dead_lettered=0)
        assert resp.published == 0


class TestEventResponse:
    """Tests for EventResponse schema."""

    def test_valid_response(self):
        """Valid response passes validation."""
        resp = EventResponse(
            id=str(uuid4()),
            source="splunk",
            source_event_id="evt_001",
            event_type_id=1,
            event_type_name="Process Activity",
            category_uid=2,
            category_name="User Activity",
            class_uid=3,
            class_name="Process Activity",
            severity_id=3,
            severity_name="Medium",
            activity_id=1,
            activity_name="Create",
            event_time=datetime.now(timezone.utc),
            normalization_status="normalized",
            actor_user_id=uuid4(),
            actor_username="analyst",
            observer_name="splunk_forwarder",
            observer_version="8.2.0",
            ingested_at=datetime.now(timezone.utc),
            ingested_by="user1",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        assert resp.source == "splunk"
        assert resp.normalization_status == "normalized"
        assert resp.actor_username == "analyst"

    def test_optional_fields_none(self):
        """Optional fields can be None."""
        resp = EventResponse(
            id=str(uuid4()),
            source="splunk",
            source_event_id=None,
            event_type_id=None,
            event_type_name=None,
            category_uid=None,
            category_name=None,
            class_uid=None,
            class_name=None,
            severity_id=None,
            severity_name=None,
            activity_id=None,
            activity_name=None,
            event_time=None,
            normalization_status="pending",
            actor_user_id=None,
            actor_username=None,
            observer_name=None,
            observer_version=None,
            ingested_at=datetime.now(timezone.utc),
            ingested_by=None,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        assert resp.source_event_id is None
        assert resp.actor_user_id is None
