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


def _make_user_and_session(db_session, username_suffix: str | None = None):
    """Create org + user + session + CSRF token, return
    (composite_token, csrf_raw, session_id)."""
    from tacticfoundry.auth.service import (
        create_csrf_token,
        create_session,
        hash_password,
    )
    from tacticfoundry.db.models import Role

    if username_suffix is None:
        username_suffix = str(uuid4())[:8]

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
        email=f"evtuser{username_suffix}@{uuid4().hex[:8]}.example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    db_session.add(
        UserOrganization(user_id=user.id, organization_id=org.id)
    )
    db_session.commit()

    # Look up an existing role instead of using hardcoded integer ID
    role = db_session.query(Role).filter(Role.name == "soc_l1_analyst").first()
    if role is None:
        role = Role(name="soc_l1_analyst", description="SOC L1 Analyst", is_system=True)
        db_session.add(role)
        db_session.commit()

    db_session.add(
        UserRole(user_id=user.id, role_id=role.id, organization_id=org.id)
    )
    db_session.commit()

    # Use create_session from auth service (proper session creation)
    _, composite_token = create_session(db_session, user, ttl_seconds=3600)
    selector = composite_token.split(":")[0]
    db_session_obj = (
        db_session.query(DBSession)
        .filter(DBSession.selector == selector)
        .first()
    )
    csrf_raw = create_csrf_token(db_session, db_session_obj)
    return composite_token, csrf_raw, db_session_obj.id


@pytest.mark.integration
class TestEventIngestion:
    """Tests for event ingestion API endpoints."""

    def test_ingest_single_event(self, db_session):
        """POST /api/v1/events ingests a single event."""
        composite_token, csrf_raw, session_id = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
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
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events/batch",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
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
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            # Ingest an event first
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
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
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)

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
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)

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
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events/mappings",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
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
        composite_token, csrf_raw, session_id = _make_user_and_session(db_session)

        client = TestClient(app)
        try:
            # Ingest an event to get an event_id for outbox
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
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


@pytest.mark.integration
class TestEventNormalization:
    """Tests for event normalization endpoints and service."""

    def test_normalize_pending_events_with_mapping(self, db_session):
        """POST /api/v1/events/normalize normalizes pending events."""
        composite_token, csrf_raw, _ = self._make_user_and_session(db_session, "n1")

        client = TestClient(app)
        try:
            # Ingest an event without normalizing
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={
                    "source": "test_scanner",
                    "source_event_id": "norm_001",
                    "data": {
                        "event_type_name": "Process Activity",
                        "severity_name": "Medium",
                        "message": "test process",
                    },
                },
            )
            assert resp.status_code == 202

            # Create a mapping for the source
            map_resp = client.post(
                "/api/v1/events/mappings",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={
                    "source": "test_scanner",
                    "source_version": "1.0",
                    "mapping_data": {
                        "fields": {
                            "event_type_name": "data.event_type_name",
                            "severity_name": "data.severity_name",
                        }
                    },
                    "is_active": True,
                },
            )
            assert map_resp.status_code == 201

            # Trigger normalization
            norm_resp = client.post(
                "/api/v1/events/normalize",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={"limit": 100},
            )
            assert norm_resp.status_code == 200, f"Normalize failed: {norm_resp.text}"
            body = norm_resp.json()
            assert body["status"] == "completed"
            assert body["normalized"] == 1
            assert body["failed"] == 0
            assert body["skipped"] == 0

            # Verify the event was normalized
            db_session.expire_all()
            events = (
                db_session.query(Event)
                .filter(Event.source == "test_scanner")
                .all()
            )
            assert len(events) == 1
            assert events[0].normalization_status == "normalized"
            assert events[0].normalized_data is not None
            assert events[0].normalized_data["event_type_name"] == "Process Activity"
            assert events[0].normalized_data["severity_name"] == "Medium"
            assert "mitre_attack" in events[0].normalized_data
            assert events[0].normalized_data["mitre_attack"]["tactic"] == "Execution"
        finally:
            client.close()

    def test_normalize_no_mapping_skips(self, db_session):
        """Events with no mapping are skipped, not failed."""
        composite_token, csrf_raw, _ = self._make_user_and_session(db_session, "n2")

        client = TestClient(app)
        try:
            # Ingest an event from an unmapped source
            resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={
                    "source": "unmapped_source",
                    "data": {"foo": "bar"},
                },
            )
            assert resp.status_code == 202

            # Trigger normalization - should skip since no mapping exists
            norm_resp = client.post(
                "/api/v1/events/normalize",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={"limit": 100},
            )
            assert norm_resp.status_code == 200
            body = norm_resp.json()
            assert body["normalized"] == 0
            assert body["failed"] == 0
            assert body["skipped"] == 1

            # Verify event was marked as skipped
            db_session.expire_all()
            events = (
                db_session.query(Event)
                .filter(Event.source == "unmapped_source")
                .all()
            )
            assert len(events) == 1
            assert events[0].normalization_status == "skipped"
        finally:
            client.close()

    def test_normalize_empty_pending(self, db_session):
        """Normalizing with no pending events returns zero counts."""
        composite_token, csrf_raw, _ = self._make_user_and_session(db_session, "n3")

        client = TestClient(app)
        try:
            norm_resp = client.post(
                "/api/v1/events/normalize",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={"limit": 100},
            )
            assert norm_resp.status_code == 200
            body = norm_resp.json()
            assert body["normalized"] == 0
            assert body["failed"] == 0
            assert body["skipped"] == 0
        finally:
            client.close()

    def test_normalize_requires_auth(self, db_session):
        """POST /api/v1/events/normalize requires authentication."""
        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events/normalize",
                headers={"Origin": "http://localhost:3000"},
                json={"limit": 100},
            )
            assert resp.status_code == 401
        finally:
            client.close()

    def test_mitre_enrichment_unknown_type(self):
        """MITRE enrichment returns empty tactic for unknown event types."""
        from tacticfoundry.ingest.mitre import MitreAttackMapping

        result = MitreAttackMapping.enrich("Unknown Event Type", 999)
        assert result["tactic"] is None
        assert result["tactic_id"] is None
        assert result["techniques"] == []

    def test_mitre_enrichment_known_type(self):
        """MITRE enrichment returns correct tactic for known event types."""
        from tacticfoundry.ingest.mitre import MitreAttackMapping

        result = MitreAttackMapping.enrich("Process Activity", None)
        assert result["tactic"] == "Execution"
        assert result["tactic_id"] == "TA0002"
        assert len(result["techniques"]) == 1
        assert result["techniques"][0]["technique_id"] == "T1059"

    def test_mitre_enrichment_category_fallback(self):
        """MITRE enrichment falls back to category_uid mapping."""
        from tacticfoundry.ingest.mitre import MitreAttackMapping

        result = MitreAttackMapping.enrich(None, 5)
        assert result["tactic"] == "Defense Evasion"
        assert result["tactic_id"] == "TA0005"

    def _make_user_and_session(self, db_session, username_suffix: str = "e"):
        """Create org + user + session, return (composite_token, session_id)."""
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
class TestOutboxConsumer:
    """Tests for the durable outbox consumer / publisher."""

    def test_publish_outbox_entries(self, db_session):
        """POST /api/v1/events/outbox/publish publishes pending entries."""
        composite_token, csrf_raw, _ = self._make_user_and_session(db_session, "o1")

        client = TestClient(app)
        try:
            # Ingest an event to get an event_id
            ingest_resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={
                    "source": "outbox_test",
                    "data": {"msg": "publish me"},
                },
            )
            assert ingest_resp.status_code == 202
            event_id = ingest_resp.json()["event_id"]

            # Manually insert an outbox entry (bypassing the API since
            # there's no endpoint to create outbox entries directly yet)
            from tacticfoundry.db.models import Outbox
            outbox_entry = Outbox(
                event_id=event_id,
                destination="splunk",
                payload={"event_id": str(event_id), "msg": "publish me"},
                status="pending",
            )
            db_session.add(outbox_entry)
            db_session.commit()

            # Publish outbox entries
            publish_resp = client.post(
                "/api/v1/events/outbox/publish",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={"limit": 100},
            )
            assert publish_resp.status_code == 200, f"Publish failed: {publish_resp.text}"
            body = publish_resp.json()
            assert body["status"] == "completed"
            assert body["published"] == 1
            assert body["failed"] == 0
            assert body["retried"] == 0
            assert body["dead_lettered"] == 0

            # Verify entry was marked as published
            db_session.expire_all()
            entries = (
                db_session.query(Outbox)
                .filter(Outbox.destination == "splunk")
                .all()
            )
            assert len(entries) == 1
            assert entries[0].status == "published"
            assert entries[0].payload["_published_to"] == "splunk"
        finally:
            client.close()

    def test_publish_retry_with_backoff(self, db_session):
        """Failing destination is retried with exponential backoff."""
        composite_token, csrf_raw, _ = self._make_user_and_session(db_session, "o2")

        client = TestClient(app)
        try:
            # Ingest an event
            ingest_resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={
                    "source": "retry_test",
                    "data": {"msg": "retry me"},
                },
            )
            assert ingest_resp.status_code == 202
            event_id = ingest_resp.json()["event_id"]

            # Insert an outbox entry with a failing destination
            from tacticfoundry.db.models import Outbox
            outbox_entry = Outbox(
                event_id=event_id,
                destination="fail_always",
                payload={"event_id": str(event_id)},
                status="pending",
                attempts=0,
            )
            db_session.add(outbox_entry)
            db_session.commit()

            # First publish attempt - should fail and retry
            publish_resp = client.post(
                "/api/v1/events/outbox/publish",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={"limit": 100},
            )
            assert publish_resp.status_code == 200
            body = publish_resp.json()
            assert body["retried"] == 1
            assert body["dead_lettered"] == 0

            # Verify entry is marked as failed with next_retry_at set
            db_session.expire_all()
            entries = (
                db_session.query(Outbox)
                .filter(Outbox.destination == "fail_always")
                .all()
            )
            assert len(entries) == 1
            assert entries[0].status == "failed"
            assert entries[0].attempts == 1
            assert entries[0].next_retry_at is not None
            assert entries[0].last_error is not None
            assert "unreachable" in entries[0].last_error
        finally:
            client.close()

    def test_publish_dead_letter_after_max_attempts(self, db_session):
        """Entries are dead-lettered after MAX_ATTEMPTS failures."""
        composite_token, csrf_raw, _ = self._make_user_and_session(db_session, "o3")

        client = TestClient(app)
        try:
            # Ingest an event
            ingest_resp = client.post(
                "/api/v1/events",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={
                    "source": "dead_letter_test",
                    "data": {"msg": "dead letter me"},
                },
            )
            assert ingest_resp.status_code == 202
            event_id = ingest_resp.json()["event_id"]

            # Insert an outbox entry already at max attempts - 1
            from tacticfoundry.db.models import Outbox
            outbox_entry = Outbox(
                event_id=event_id,
                destination="fail_always",
                payload={"event_id": str(event_id)},
                status="pending",
                attempts=4,  # One more attempt will hit MAX_ATTEMPTS=5
                next_retry_at=utc_now(),  # Due now
            )
            db_session.add(outbox_entry)
            db_session.commit()

            # Publish - should dead-letter
            publish_resp = client.post(
                "/api/v1/events/outbox/publish",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={"limit": 100},
            )
            assert publish_resp.status_code == 200
            body = publish_resp.json()
            assert body["dead_lettered"] == 1
            assert body["published"] == 0

            # Verify entry is dead-lettered
            db_session.expire_all()
            entries = (
                db_session.query(Outbox)
                .filter(Outbox.destination == "fail_always")
                .all()
            )
            assert len(entries) == 1
            assert entries[0].status == "dead_letter"
            assert entries[0].attempts == 5
        finally:
            client.close()

    def test_publish_empty_outbox(self, db_session):
        """Publishing with no pending entries returns zero counts."""
        composite_token, csrf_raw, _ = self._make_user_and_session(db_session, "o4")

        client = TestClient(app)
        try:
            publish_resp = client.post(
                "/api/v1/events/outbox/publish",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "Origin": "http://localhost:3000",
                    "X-CSRF-Token": csrf_raw,
                },
                json={"limit": 100},
            )
            assert publish_resp.status_code == 200
            body = publish_resp.json()
            assert body["published"] == 0
            assert body["failed"] == 0
            assert body["retried"] == 0
            assert body["dead_lettered"] == 0
        finally:
            client.close()

    def test_publish_requires_auth(self, db_session):
        """POST /api/v1/events/outbox/publish requires authentication."""
        client = TestClient(app)
        try:
            resp = client.post(
                "/api/v1/events/outbox/publish",
                headers={"Origin": "http://localhost:3000"},
                json={"limit": 100},
            )
            assert resp.status_code == 401
        finally:
            client.close()

    def test_outbox_publisher_service_direct(self, db_session):
        """Test OutboxPublisher service directly without API."""
        from tacticfoundry.ingest.outbox_consumer import OutboxPublisher

        # Insert an event first, then an outbox entry referencing it
        from tacticfoundry.db.models import Event, Outbox
        event = Event(
            source="test_direct",
            data={"msg": "direct test"},
            normalization_status="pending",
        )
        db_session.add(event)
        db_session.commit()

        entry = Outbox(
            event_id=event.id,
            destination="test_dest",
            payload={"event_id": str(event.id), "msg": "direct test"},
            status="pending",
        )
        db_session.add(entry)
        db_session.commit()

        publisher = OutboxPublisher(db_session)
        counts = publisher.publish_due(limit=100)

        assert counts["published"] == 1
        assert counts["failed"] == 0
        assert counts["retried"] == 0
        assert counts["dead_lettered"] == 0

        # Verify entry was published
        db_session.expire_all()
        entries = (
            db_session.query(Outbox)
            .filter(Outbox.destination == "test_dest")
            .all()
        )
        assert len(entries) == 1
        assert entries[0].status == "published"
