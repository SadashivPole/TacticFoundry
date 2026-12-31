"""Health endpoint tests — liveness, readiness, secret leakage.

Unit tests run without PostgreSQL. Integration tests require a real
PostgreSQL service and are marked accordingly.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tacticfoundry.api.app import app


def test_health_live_without_database() -> None:
    """Liveness endpoint returns 200 without database dependency."""
    client = TestClient(app)
    response = client.get("/health/live")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "tacticfoundry"


def test_health_ready_no_secret_leakage_on_failure() -> None:
    """Readiness failure response (503) must not leak secret values.

    When the database is unavailable, the response body must not
    contain secret key names, connection strings, or password material.
    """
    client = TestClient(app)
    response = client.get("/health/ready")
    if response.status_code == 503:
        body = response.text.lower()
        assert "secret_key" not in body
        assert "session_token_pepper" not in body
        assert "csrf_secret_key" not in body
        assert "rate_limit_key" not in body
        assert "database_url" not in body
        assert "password" not in body
        assert "postgres" not in body


def test_health_compatibility_endpoint() -> None:
    """The /health endpoint mirrors /health/ready behavior."""
    client = TestClient(app)
    ready_response = client.get("/health/ready")
    compat_response = client.get("/health")
    assert ready_response.status_code == compat_response.status_code
    assert ready_response.json() == compat_response.json()
