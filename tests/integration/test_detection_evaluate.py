"""Integration tests for Detection Rule evaluation API.

Runs against a real PostgreSQL database via the test fixtures.
"""

from __future__ import annotations

from uuid import uuid4

from tacticfoundry.auth.service import create_csrf_token, create_session
from tacticfoundry.db.models import DetectionRule, Role, User, UserRole
from sqlalchemy import select


def _make_user_and_session(db_session) -> tuple[str, str, str]:
    """Create a test user and session, returning (composite_token, csrf_raw, session_id)."""
    email = f"test-{uuid4().hex[:8]}@example.com"
    user = User(
        id=uuid4(),
        email=email,
        username=f"testuser-{uuid4().hex[:8]}",
        password_hash="dummy",
        is_active=True,
    )
    db_session.add(user)
    db_session.flush()

    role = db_session.execute(select(Role).limit(1)).scalar_one_or_none()
    if not role:
        role = Role(
            id=uuid4(),
            name="tester",
            description="Test role",
        )
        db_session.add(role)
        db_session.flush()

    user_role = UserRole(
        id=uuid4(),
        user_id=user.id,
        role_id=role.id,
    )
    db_session.add(user_role)
    db_session.flush()

    db_session_obj, composite_token = create_session(
        db_session, user, ip_address="127.0.0.1", user_agent="test-agent"
    )
    csrf_raw = create_csrf_token(db_session, db_session_obj)
    return composite_token, csrf_raw, str(user.id)


class TestDetectionRuleEvaluateAPI:
    """Integration tests for detection rule evaluation."""

    def test_evaluate_rule_matches(self, client, db_session, auth_headers):
        """POST /api/v1/detection-rules/{rule_id}/evaluate returns fired=true."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create a rule
        create_resp = client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "TEST-EVAL-001",
                "name": "Test Eval Rule",
                "detection": {
                    "selection": {
                        "EventID": 4624,
                        "CommandLine|contains": "EncodedCommand",
                    },
                    "condition": "selection",
                },
                "severity": "high",
            },
        )
        assert create_resp.status_code == 201

        # Evaluate with matching event
        resp = client.post(
            "/api/v1/detection-rules/TEST-EVAL-001/evaluate",
            headers=headers,
            json={
                "data": {
                    "EventID": 4624,
                    "CommandLine": "powershell -EncodedCommand AAA==",
                },
            },
        )
        assert resp.status_code == 200, f"Evaluate failed: {resp.text}"
        body = resp.json()
        assert body["rule_id"] == "TEST-EVAL-001"
        assert body["fired"] is True
        assert body["matched"] is True
        assert body["rule_name"] == "Test Eval Rule"
        assert body["severity"] == "high"

    def test_evaluate_rule_no_match(self, client, db_session, auth_headers):
        """POST /api/v1/detection-rules/{rule_id}/evaluate returns fired=false."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create a rule
        client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "TEST-EVAL-002",
                "name": "No Match Rule",
                "detection": {
                    "selection": {
                        "EventID": 4624,
                    },
                    "condition": "selection",
                },
            },
        )

        # Evaluate with non-matching event
        resp = client.post(
            "/api/v1/detection-rules/TEST-EVAL-002/evaluate",
            headers=headers,
            json={"data": {"EventID": 4625}},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["rule_id"] == "TEST-EVAL-002"
        assert body["fired"] is False
        assert body["matched"] is False

    def test_evaluate_rule_not_found(self, client, db_session, auth_headers):
        """POST /api/v1/detection-rules/{rule_id}/evaluate returns 404 for missing rule."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/detection-rules/NONEXISTENT/evaluate",
            headers=headers,
            json={"data": {"EventID": 1}},
        )
        assert resp.status_code == 404

    def test_evaluate_rule_missing_data(self, client, db_session, auth_headers):
        """POST /api/v1/detection-rules/{rule_id}/evaluate returns 400 without data."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create a rule
        client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "TEST-EVAL-003",
                "name": "Missing Data Rule",
                "detection": {"selection": {"EventID": 1}, "condition": "selection"},
            },
        )

        # Evaluate without data field
        resp = client.post(
            "/api/v1/detection-rules/TEST-EVAL-003/evaluate",
            headers=headers,
            json={},
        )
        assert resp.status_code == 400

    def test_evaluate_rule_updates_fire_count(self, client, db_session, auth_headers):
        """Evaluating a matching rule increments fire_count."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create a rule
        client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "TEST-EVAL-004",
                "name": "Fire Count Rule",
                "detection": {"selection": {"EventID": 1}, "condition": "selection"},
            },
        )

        # Evaluate with matching event
        resp = client.post(
            "/api/v1/detection-rules/TEST-EVAL-004/evaluate",
            headers=headers,
            json={"data": {"EventID": 1}},
        )
        assert resp.status_code == 200
        assert resp.json()["fired"] is True

        # Evaluate again with matching event
        resp = client.post(
            "/api/v1/detection-rules/TEST-EVAL-004/evaluate",
            headers=headers,
            json={"data": {"EventID": 1}},
        )
        assert resp.status_code == 200
        assert resp.json()["fired"] is True

        # Verify fire_count via GET
        get_resp = client.get(
            "/api/v1/detection-rules/TEST-EVAL-004",
            headers=headers,
        )
        assert get_resp.status_code == 200
        body = get_resp.json()
        assert body["fire_count"] == 2
