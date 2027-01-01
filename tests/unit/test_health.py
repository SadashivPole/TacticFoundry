"""Health endpoint tests — liveness, readiness, secret leakage.

Unit tests run without PostgreSQL. Integration tests require a real
PostgreSQL service and are marked accordingly.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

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


def test_health_ready_successful_without_database() -> None:
    """Readiness endpoint returns 200 when SessionLocal.execute succeeds."""
    mock_session = MagicMock()
    mock_session.execute.return_value = None
    mock_session.commit.return_value = None
    mock_session.rollback.return_value = None
    mock_session.close.return_value = None

    with patch("tacticfoundry.api.app.SessionLocal", return_value=mock_session):
        client = TestClient(app)
        response = client.get("/health/ready")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["service"] == "tacticfoundry"
        assert data["database"] == "ready"


def test_health_ready_failure_no_secret_leakage() -> None:
    """Readiness failure returns 503 with generic message only, no secrets."""
    mock_session = MagicMock()
    mock_session.execute.side_effect = Exception(
        "connection refused: SECRET_KEY=fake-s...345, "
        "SESSION_TOKEN_PEPPER=fake-p...678, "
        "DATABASE_URL=postgresql://admin:***@evil.example.com:5432/tacticfoundry"
    )
    mock_session.commit.return_value = None
    mock_session.rollback.return_value = None
    mock_session.close.return_value = None

    with patch("tacticfoundry.api.app.SessionLocal", return_value=mock_session):
        client = TestClient(app)
        response = client.get("/health/ready")
        assert response.status_code == 503
        body = response.text.lower()
        assert "database unavailable" in body
        assert "secret_key" not in body
        assert "session_token_pepper" not in body
        assert "csrf_secret_key" not in body
        assert "rate_limit_key" not in body
        assert "database_url" not in body
        assert "password" not in body
        assert "postgres" not in body


def test_health_compatibility_endpoint() -> None:
    """The /health endpoint mirrors /health/ready behavior without database."""
    mock_session = MagicMock()
    mock_session.execute.return_value = None
    mock_session.commit.return_value = None
    mock_session.rollback.return_value = None
    mock_session.close.return_value = None

    with patch("tacticfoundry.api.app.SessionLocal", return_value=mock_session):
        client = TestClient(app)
        ready_response = client.get("/health/ready")
        compat_response = client.get("/health")
        assert ready_response.status_code == compat_response.status_code
        assert ready_response.json() == compat_response.json()
