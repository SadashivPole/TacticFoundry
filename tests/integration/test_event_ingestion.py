"""M4 Stage 1 integration tests for event ingestion API.

Tests run against a real PostgreSQL service via the db_session fixture.
Covers event ingestion, batch ingestion, retrieval, listing, mappings,
and outbox listing.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from tacticfoundry.api.app import app
from tacticfoundry.core.config import settings
from tacticfoundry.db.models import Event, EventMapping, Organization, Session as DBSession, User, UserOrganization, UserRole
from tacticfoundry.db.models.base import utc_now


def _make_user_and_session(db_session, username_suffix: str = "e"):
    """Create org + user + session, return (composite_token, csrf_raw, session_id)."""
    from tacticfoundry.auth.service import hash_password

    org = (
        db_session.query(Organization)
        .filter(Organization.name == "default")
        .first()
    )
    if org is None:
        org = Organization(name="default", display_name="Default Org")
        db_session.add(org)
        db_session.commit()

    user = User(
        username=f"evtuser{username_suffix}",
        email=f"evtuser{username_suffix}@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    db_session.add(
        UserOrganization(user_id=user.id, organization_id=org.id)
    )
    db_session.commit()

    db_session.add(
        UserRole(user_id=user.id, role_id=1, organization_id=org.id)
    )
    db_session.commit()

    # Create a session
    session = DBSession(
        user_id=user.id,
        selector=f"evt_sel_{username_suffix}",
        secret_digest="x" * 64,
        expires_at=utc_now(),
        is_revoked=False,
        token_version=1,
    )
    db_session.add(session)
    db_session.commit()
    db_session.refresh(session)

    composite_token = f"{session.selector}:dummysecret"
    return composite_token, session.id


@pytest.mark.integration
class TestEventIngestion:
    """Tests for event ingestion API endpoints."""

    def test_ingest_single_event(self, db_session):
        """POST /api/v1/events ingests a single event."""
        composite_token, session_id = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
                json={
                    "source": "test_scanner",
                    "source_event_id": "evt_001",
                    "data": {
                        "event_type_name": "Process Activity",
                        "severity_name": "Medium",
                        "message": "test event",
                    },
                    "ingested_by": "test_user",
                },
            )
            assert resp.status_code == 202, f"Ingest failed: {resp.text}"
            body = resp.json()
            assert body["status"] == "accepted"
            assert body["normalization_status"] == "pending"
            assert "event_id" in body

            # Verify event was persisted
            db_session.expire_all()
            events = (
                db_session.query(Event)
                .filter(Event.source == "test_scanner")
                .all()
            )
            assert len(events) == 1
            assert events[0].source_event_id == "evt_001"
            assert events[0].data["message"] == "test event"
        finally:
            client.close()

    def test_ingest_batch_events(self, db_session):
        """POST /api/v1/events/batch ingests multiple events."""
        composite_token, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events/batch",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
                json={
                    "events": [
                        {
                            "source": "batch_test",
                            "source_event_id": "batch_001",
                            "data": {"msg": "first"},
                        },
                        {
                            "source": "batch_test",
                            "source_event_id": "batch_002",
                            "data": {"msg": "second"},
                        },
                    ]
                },
            )
            assert resp.status_code == 202, f"Batch ingest failed: {resp.text}"
            body = resp.json()
            assert body["status"] == "accepted"
            assert body["accepted"] == 2
            assert body["rejected"] == 0
            assert len(body["event_ids"]) == 2

            # Verify both events persisted
            db_session.expire_all()
            events = (
                db_session.query(Event)
                .filter(Event.source == "batch_test")
                .all()
            )
            assert len(events) == 2
        finally:
            client.close()

    def test_get_event_by_id(self, db_session):
        """GET /api/v1/events/{event_id} returns a single event."""
        composite_token, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            # Ingest an event first
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
                json={
                    "source": "get_test",
                    "data": {"msg": "retrieve me"},
                },
            )
            assert resp.status_code == 202
            event_id = resp.json()["event_id"]

            # Retrieve it
            resp2 = client.get(
                f"/api/v1/events/{event_id}",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
            )
            assert resp2.status_code == 200, f"Get failed: {resp2.text}"
            body = resp2.json()
            assert body["id"] == event_id
            assert body["source"] == "get_test"
            assert body["data"] is not None or body["normalization_status"] == "pending"
        finally:
            client.close()

    def test_get_nonexistent_event(self, db_session):
        """GET /api/v1/events/{event_id} returns 404 for missing event."""
        composite_token, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            resp = client.get(
                f"/api/v1/events/{uuid4()}",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
            )
            assert resp.status_code == 404
        finally:
            client.close()

    def test_list_events_with_filter(self, db_session):
        """GET /api/v1/events lists events with source filtering."""
        composite_token, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            # Ingest events from two sources
            for src in ["src_a", "src_b"]:
                client.post(
                    "/api/v1/events",
                    headers={
                        "Cookie": f"{settings.session_cookie_name}={composite_token}",
                        "Origin": "http://localhost:3000",
                    },
                    json={"source": src, "data": {"msg": src}},
                )

            # List all
            resp = client.get(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["count"] == 2

            # Filter by source
            resp2 = client.get(
                "/api/v1/events?source=src_a",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
            )
            assert resp2.status_code == 200
            body2 = resp2.json()
            assert body2["count"] == 1
            assert body2["events"][0]["source"] == "src_a"
        finally:
            client.close()

    def test_create_event_mapping(self, db_session):
        """POST /api/v1/events/mappings creates a normalization mapping."""
        composite_token, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events/mappings",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
                json={
                    "source": "qualys",
                    "source_version": "1.0",
                    "mapping_data": {
                        "fields": {
                            "title": "event_type_name",
                            "severity": "severity_name",
                        }
                    },
                    "is_active": True,
                },
            )
            assert resp.status_code == 201, f"Mapping create failed: {resp.text}"
            body = resp.json()
            assert body["source"] == "qualys"
            assert body["mapping_version"] == 1
            assert body["is_active"] is True

            # Verify persisted
            db_session.expire_all()
            mappings = (
                db_session.query(EventMapping)
                .filter(EventMapping.source == "qualys")
                .all()
            )
            assert len(mappings) == 1
        finally:
            client.close()

    def test_list_outbox(self, db_session):
        """GET /api/v1/events/outbox lists outbox entries."""
        composite_token, session_id = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            # Ingest an event to get an event_id for outbox
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
                json={
                    "source": "outbox_test",
                    "data": {"msg": "outbox"},
                },
            )
            assert resp.status_code == 202
            event_id = resp.json()["event_id"]

            # Manually insert an outbox entry (testing the list endpoint)
            from tacticfoundry.db.models import Outbox
            outbox_entry = Outbox(
                event_id=event_id,
                destination="splunk",
                payload={"event_id": str(event_id)},
                status="pending",
            )
            db_session.add(outbox_entry)
            db_session.commit()

            # List outbox
            resp2 = client.get(
                "/api/v1/events/outbox",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                },
            )
            assert resp2.status_code == 200
            body = resp2.json()
            assert body["count"] == 1
            assert body["entries"][0]["destination"] == "splunk"
            assert body["entries"][0]["status"] == "pending"
        finally:
            client.close()

    def test_ingest_requires_auth(self, db_session):
        """POST /api/v1/events requires authentication."""
        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events",
                headers={"Origin": "http://localhost:3000"},
                json={"source": "test", "data": {}},
            )
            # Without authentication, should be 401
            assert resp.status_code == 401
        finally:
            client.close()
