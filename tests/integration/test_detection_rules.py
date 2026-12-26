"""Integration tests for Detection Rule API.

Runs against a real PostgreSQL database via the test fixtures.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from tacticfoundry.api.app import app
from tacticfoundry.db.models import DetectionRule
from tacticfoundry.db.models.base import utc_now
from tacticfoundry.db.session import create_session
from tacticfoundry.tests.conftest import _make_user_and_session


class TestDetectionRuleAPI:
    """Integration tests for Detection Rule CRUD API."""

    def test_create_detection_rule(self, client, db_session, auth_headers):
        """POST /api/v1/detection-rules creates a new rule."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "T1059.003",
                "name": "PowerShell Base64 Encoded Command",
                "description": "Detects base64-encoded PowerShell commands",
                "author": "security-team",
                "source": "native",
                "status": "draft",
                "mitre_tactic": "execution",
                "mitre_technique": "T1059",
                "mitre_technique_sub": "T1059.003",
                "detection": {"selection": {"CommandLine|contains": "EncodedCommand"}},
                "tags": ["powershell", "base64"],
                "false_positive_rate": 0.1,
                "severity": "high",
                "is_enabled": True,
            },
        )
        assert resp.status_code == 201, f"Create failed: {resp.text}"
        body = resp.json()
        assert body["rule_id"] == "T1059.003"
        assert body["name"] == "PowerShell Base64 Encoded Command"
        assert body["status"] == "draft"
        assert body["is_enabled"] is True
        assert body["severity"] == "high"
        assert body["false_positive_rate"] == 0.1
        assert "id" in body
        assert "created_at" in body

    def test_create_detection_rule_duplicate_id(self, client, db_session, auth_headers):
        """POST /api/v1/detection-rules rejects duplicate rule_id."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create first rule
        resp1 = client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "T1059.003",
                "name": "First Rule",
                "detection": {"test": True},
            },
        )
        assert resp1.status_code == 201

        # Try to create duplicate
        resp2 = client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "T1059.003",
                "name": "Duplicate Rule",
                "detection": {"test": True},
            },
        )
        assert resp2.status_code == 409, f"Expected 409, got {resp2.status_code}"

    def test_list_detection_rules(self, client, db_session, auth_headers):
        """GET /api/v1/detection-rules lists rules with pagination."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create multiple rules
        for i in range(5):
            client.post(
                "/api/v1/detection-rules",
                headers=headers,
                json={
                    "rule_id": f"RULE-{i:03d}",
                    "name": f"Rule {i}",
                    "detection": {"test": True},
                    "status": "active" if i < 3 else "draft",
                },
            )

        # List all rules
        resp = client.get(
            "/api/v1/detection-rules",
            headers=headers,
        )
        assert resp.status_code == 200, f"List failed: {resp.text}"
        body = resp.json()
        assert body["total"] == 5
        assert len(body["rules"]) == 5
        assert body["limit"] == 100
        assert body["offset"] == 0

    def test_list_detection_rules_with_filter(self, client, db_session, auth_headers):
        """GET /api/v1/detection-rules supports filtering."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        # Create rules with different statuses
        client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "RULE-ACTIVE",
                "name": "Active Rule",
                "detection": {"test": True},
                "status": "active",
                "severity": "high",
            },
        )
        client.post(
            "/api/v1/detection-rules",
            headers=headers,
            json={
                "rule_id": "RULE-DRAFT",
                "name": "Draft Rule",
                "detection": {"test": True},
                "status": "draft",
                "severity": "low",
            },
        )

        # Filter by status
        resp = client.get(
            "/api/v1/detection-rules",
            headers=headers,
            params={"status": "active"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 1
        assert body["rules"][0]["rule_id"] == "RULE-ACTIVE"

        # Filter by severity
        resp = client.get(
            "/api/v1/detection-rules",
            headers=headers,
            params={"severity": "low"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 1
        assert body["rules"][0]["rule_id"] == "RULE-DRAFT"

    def test_get_detection_rule(self, client, db_session, auth_headers):
        """GET /api/v1/detection-rules/{rule_id} returns a single rule."""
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
                "rule_id": "T1059.003",
                "name": "PowerShell Base64",
                "detection": {"selection": {"CommandLine|contains": "EncodedCommand"}},
            },
        )
        assert create_resp.status_code == 201

        # Get the rule
        resp = client.get(
            "/api/v1/detection-rules/T1059.003",
            headers=headers,
        )
        assert resp.status_code == 200, f"Get failed: {resp.text}"
        body = resp.json()
        assert body["rule_id"] == "T1059.003"
        assert body["name"] == "PowerShell Base64"

    def test_get_detection_rule_not_found(self, client, db_session, auth_headers):
        """GET /api/v1/detection-rules/{rule_id} returns 404 for missing rule."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.get(
            "/api/v1/detection-rules/NONEXISTENT",
            headers=headers,
        )
        assert resp.status_code == 404

    def test_update_detection_rule(self, client, db_session, auth_headers):
        """PUT /api/v1/detection-rules/{rule_id} updates a rule."""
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
                "rule_id": "T1059.003",
                "name": "Original Name",
                "detection": {"test": True},
                "status": "draft",
            },
        )

        # Update the rule
        resp = client.put(
            "/api/v1/detection-rules/T1059.003",
            headers=headers,
            json={
                "name": "Updated Name",
                "status": "active",
                "severity": "critical",
            },
        )
        assert resp.status_code == 200, f"Update failed: {resp.text}"
        body = resp.json()
        assert body["name"] == "Updated Name"
        assert body["status"] == "active"
        assert body["severity"] == "critical"
        # rule_id should not change
        assert body["rule_id"] == "T1059.003"

    def test_delete_detection_rule(self, client, db_session, auth_headers):
        """DELETE /api/v1/detection-rules/{rule_id} deletes a rule."""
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
                "rule_id": "T1059.003",
                "name": "To Be Deleted",
                "detection": {"test": True},
            },
        )

        # Delete the rule
        resp = client.delete(
            "/api/v1/detection-rules/T1059.003",
            headers=headers,
        )
        assert resp.status_code == 204, f"Delete failed: {resp.text}"

        # Verify rule is gone
        resp = client.get(
            "/api/v1/detection-rules/T1059.003",
            headers=headers,
        )
        assert resp.status_code == 404
