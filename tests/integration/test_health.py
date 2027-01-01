"""Integration tests for health endpoints and audit event persistence.

Requires a real PostgreSQL service (docker compose up) and is marked
accordingly. Does not write to the running production database — uses
isolated test transactions.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tacticfoundry.api.app import app


def test_health_ready_successful(db_session) -> None:
    """Readiness endpoint returns 200 when database is reachable."""
    client = TestClient(app)
    response = client.get("/health/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["database"] == "ready"


def test_health_compatibility_endpoint_ready(db_session) -> None:
    """The /health endpoint reflects readiness when database is up."""
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["database"] == "ready"


def test_audit_event_persistence(db_session) -> None:
    """Audit events are persisted to the database and retrievable."""
    from tacticfoundry.db.models import AuditEvent
    from tacticfoundry.db.models.base import utc_now

    event = AuditEvent(
        actor_id=None,
        action="auth.login",
        target="test_user",
        outcome="success",
        ip_address="127.0.0.1",
        user_agent="test-agent",
        created_at=utc_now(),
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)

    assert event.id is not None

    # Verify the event is retrievable
    retrieved = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.action == "auth.login")
        .filter(AuditEvent.target == "test_user")
        .first()
    )
    assert retrieved is not None
    assert retrieved.outcome == "success"
    assert retrieved.ip_address == "127.0.0.1"
