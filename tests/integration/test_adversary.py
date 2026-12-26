"""Integration tests for Adversary simulation API.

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


class TestAdversaryListTests:
    """Integration tests for GET /api/v1/adversary/tests."""

    def test_list_adversary_tests(self, client, db_session, auth_headers):
        """GET /api/v1/adversary/tests lists available atomic tests."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.get(
            "/api/v1/adversary/tests",
            headers=headers,
        )
        assert resp.status_code == 200, f"List failed: {resp.text}"
        body = resp.json()
        assert isinstance(body, list)
        assert len(body) > 0
        # Check structure of first test
        first = body[0]
        assert "technique_id" in first
        assert "technique_name" in first
        assert "name" in first


class TestAdversarySimulate:
    """Integration tests for POST /api/v1/adversary/simulate."""

    def test_simulate_technique_with_matching_rule(self, client, db_session, auth_headers):
        """POST /api/v1/adversary/simulate evaluates detection rules."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create a detection rule that matches T1059.003 simulated events
        client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "T1059.003",
                "name": "PowerShell Base64 Detection",
                "detection": {
                    "selection": {
                        "EventID": 4688,
                        "CommandLine|contains": "EncodedCommand",
                    },
                    "condition": "selection",
                },
                "severity": "high",
                "source": "native",
            },
        )

        # Simulate T1059.003 technique
        resp = client.post(
            "/api/v1/adversary/simulate",
            headers=headers,
            json={"technique_id": "T1059.003"},
        )
        assert resp.status_code == 200, f"Simulate failed: {resp.text}"
        body = resp.json()
        assert body["technique_id"] == "T1059.003"
        assert body["technique_name"] == "PowerShell"
        assert body["events_generated"] == 2
        assert body["rules_evaluated"] == 1
        assert body["rules_fired"] == 1
        assert len(body["expected_rules_missed"]) == 0
        assert body["detection_coverage"] == 100.0
        # Check the rule result
        rule_result = body["results"][0]
        assert rule_result["rule_id"] == "T1059.003"
        assert rule_result["fired"] is True
        assert rule_result["matched_event_count"] == 1  # Only 1 of 2 events matches

    def test_simulate_technique_with_no_matching_rule(self, client, db_session, auth_headers):
        """POST /api/v1/adversary/simulate with no matching detection rules."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Simulate T1003.001 without any matching rule
        resp = client.post(
            "/api/v1/adversary/simulate",
            headers=headers,
            json={"technique_id": "T1003.001"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["technique_id"] == "T1003.001"
        assert body["events_generated"] == 1
        assert body["rules_evaluated"] == 0  # No rules exist
        assert body["rules_fired"] == 0

    def test_simulate_technique_not_found(self, client, db_session, auth_headers):
        """POST /api/v1/adversary/simulate returns 404 for unknown technique."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/adversary/simulate",
            headers=headers,
            json={"technique_id": "T9999.9999"},
        )
        assert resp.status_code == 404

    def test_simulate_technique_missing_field(self, client, db_session, auth_headers):
        """POST /api/v1/adversary/simulate returns 400 without technique_id."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/adversary/simulate",
            headers=headers,
            json={},
        )
        assert resp.status_code == 400

    def test_simulate_technique_expected_rules_missed(self, client, db_session, auth_headers):
        """POST /api/v1/adversary/simulate reports expected rules that missed."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Simulate T1059.003 without creating the matching rule
        resp = client.post(
            "/api/v1/adversary/simulate",
            headers=headers,
            json={"technique_id": "T1059.003"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["events_generated"] == 2
        assert body["rules_fired"] == 0
        # T1059.003 is an expected detection rule but no rule exists
        assert "T1059.003" in body["expected_rules_missed"]
        assert body["detection_coverage"] == 0.0
