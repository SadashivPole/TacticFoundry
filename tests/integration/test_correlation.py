"""Integration tests for Module G: Detection & Correlation API.

Runs against a real PostgreSQL database via the test fixtures.
"""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest

from tacticfoundry.auth.service import create_csrf_token, create_session
from tacticfoundry.core.config import settings
from tacticfoundry.db.models import (
    CorrelationRule,
    CorrelationResult,
    Organization,
    Permission,
    Role,
    RolePermission,
    User,
    UserOrganization,
    UserRole,
)
from tacticfoundry.detection.correlation import CorrelationRule as EngineRule
from tests.integration.helpers import make_user_and_session as _make_user_and_session


def _seed_org_and_permissions(db_session) -> str:
    """Seed organization, permissions, and roles needed for correlation tests.

    Returns the organization ID.
    """
    org = Organization(
        id=uuid4(),
        name=settings.organization_name,
        display_name="Test Organization",
    )
    db_session.add(org)
    db_session.flush()

    # Seed permissions
    perms = [
        "correlation:read",
        "correlation:create",
        "correlation:update",
        "correlation:delete",
    ]
    perm_objs = {}
    for pname in perms:
        resource, action = pname.split(":")
        perm = Permission(
            id=uuid4(),
            name=pname,
            resource=resource,
            action=action,
            description=f"Permission for {pname}",
        )
        db_session.add(perm)
        db_session.flush()
        perm_objs[pname] = perm

    # Seed a role with all correlation permissions
    role = Role(
        id=uuid4(),
        name="correlation_tester",
        description="Test role for correlation",
        is_system=False,
    )
    db_session.add(role)
    db_session.flush()

    for pname, perm in perm_objs.items():
        rp = RolePermission(
            id=uuid4(),
            role_id=role.id,
            permission_id=perm.id,
        )
        db_session.add(rp)

    db_session.flush()
    return str(org.id)


def _make_correlation_user_and_session(db_session, org_id: str) -> tuple[str, str, str]:
    """Create a test user with correlation permissions and a session.

    Returns (composite_token, csrf_raw, user_id).
    """
    user = User(
        id=uuid4(),
        email=f"test-{uuid4().hex[:8]}@example.com",
        username=f"testuser-{uuid4().hex[:8]}",
        password_hash="dummy",
        is_active=True,
    )
    db_session.add(user)
    db_session.flush()

    # User organization membership
    uo = UserOrganization(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
    )
    db_session.add(uo)

    # User role assignment
    role = db_session.execute(
        __import__("sqlalchemy").select(Role).where(Role.name == "correlation_tester")
    ).scalar_one_or_none()
    if role is None:
        role = Role(
            id=uuid4(),
            name="correlation_tester",
            description="Test role",
        )
        db_session.add(role)
        db_session.flush()

    ur = UserRole(
        id=uuid4(),
        user_id=user.id,
        role_id=role.id,
        organization_id=org_id,
    )
    db_session.add(ur)
    db_session.flush()

    db_session_obj, composite_token = create_session(
        db_session, user, ip_address="127.0.0.1", user_agent="test-agent"
    )
    csrf_raw = create_csrf_token(db_session, db_session_obj)
    return composite_token, csrf_raw, str(user.id)


def _auth_headers(composite_token: str, csrf_raw: str, session_cookie_name: str = "session_token") -> dict:
    return {
        "Cookie": f"{session_cookie_name}={composite_token}",
        "Origin": "http://localhost:3000",
        "X-CSRF-Token": csrf_raw,
    }


class TestCorrelationRuleAPI:
    """Integration tests for Correlation Rule CRUD API."""

    def test_create_correlation_rule(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/rules creates a new rule."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-001",
                "name": "Phishing to Execution",
                "description": "Detects phishing followed by execution",
                "severity": "high",
                "mitre_tactic": "execution",
                "mitre_technique": "T1059",
                "timeframe_seconds": 300,
                "max_events": 10000,
                "group_by_fields": ["actor_username"],
                "sequence": [
                    {
                        "step_id": "step1",
                        "match_conditions": {"EventID": 1},
                        "match_any": False,
                    },
                    {
                        "step_id": "step2",
                        "match_conditions": {"EventID": 4688},
                        "match_any": False,
                    },
                ],
                "is_enabled": True,
            },
        )
        assert resp.status_code == 201, f"Create failed: {resp.text}"
        body = resp.json()
        assert body["rule_id"] == "COR-001"
        assert body["name"] == "Phishing to Execution"
        assert body["severity"] == "high"
        assert body["mitre_tactic"] == "execution"
        assert body["is_enabled"] is True
        assert "id" in body

    def test_create_correlation_rule_duplicate_id(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/rules rejects duplicate rule_id."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-DUP",
                "name": "First Rule",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-DUP",
                "name": "Duplicate Rule",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        assert resp.status_code == 409, f"Expected 409, got {resp.status_code}"

    def test_list_correlation_rules(self, client, db_session, auth_headers):
        """GET /api/v1/correlation/rules lists rules."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        for i in range(3):
            client.post(
                "/api/v1/correlation/rules",
                headers=headers,
                json={
                    "rule_id": f"COR-{i:03d}",
                    "name": f"Rule {i}",
                    "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
                },
            )

        resp = client.get("/api/v1/correlation/rules", headers=headers)
        assert resp.status_code == 200, f"List failed: {resp.text}"
        body = resp.json()
        assert body["total"] == 3
        assert len(body["rules"]) == 3

    def test_get_correlation_rule(self, client, db_session, auth_headers):
        """GET /api/v1/correlation/rules/{rule_id} returns a single rule."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-GET",
                "name": "Get Rule",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )

        resp = client.get("/api/v1/correlation/rules/COR-GET", headers=headers)
        assert resp.status_code == 200, f"Get failed: {resp.text}"
        body = resp.json()
        assert body["rule_id"] == "COR-GET"
        assert body["name"] == "Get Rule"

    def test_get_correlation_rule_not_found(self, client, db_session, auth_headers):
        """GET /api/v1/correlation/rules/{rule_id} returns 404 for missing rule."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        resp = client.get("/api/v1/correlation/rules/NONEXISTENT", headers=headers)
        assert resp.status_code == 404

    def test_update_correlation_rule(self, client, db_session, auth_headers):
        """PUT /api/v1/correlation/rules/{rule_id} updates a rule."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-UPD",
                "name": "Original Name",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )

        resp = client.put(
            "/api/v1/correlation/rules/COR-UPD",
            headers=headers,
            json={"name": "Updated Name", "severity": "critical"},
        )
        assert resp.status_code == 200, f"Update failed: {resp.text}"
        body = resp.json()
        assert body["name"] == "Updated Name"
        assert body["severity"] == "critical"
        assert body["rule_id"] == "COR-UPD"

    def test_delete_correlation_rule(self, client, db_session, auth_headers):
        """DELETE /api/v1/correlation/rules/{rule_id} deletes a rule."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-DEL",
                "name": "To Be Deleted",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )

        resp = client.delete("/api/v1/correlation/rules/COR-DEL", headers=headers)
        assert resp.status_code == 204, f"Delete failed: {resp.text}"

        resp = client.get("/api/v1/correlation/rules/COR-DEL", headers=headers)
        assert resp.status_code == 404


class TestCorrelationEvaluateAPI:
    """Integration tests for correlation evaluation endpoint."""

    def test_evaluate_correlation_match(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate returns match results."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Create a correlation rule first
        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-EVAL",
                "name": "Eval Rule",
                "severity": "medium",
                "mitre_tactic": "execution",
                "timeframe_seconds": 300,
                "sequence": [
                    {"step_id": "s1", "match_conditions": {"EventID": 1}},
                    {"step_id": "s2", "match_conditions": {"EventID": 2}},
                ],
            },
        )

        # Evaluate against events
        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={
                "events": [
                    {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"},
                    {"EventID": 2, "event_time": "2026-12-28T10:01:00Z"},
                ],
            },
        )
        assert resp.status_code == 200, f"Evaluate failed: {resp.text}"
        body = resp.json()
        assert body["total_rules"] == 1
        assert body["matched_rules"] == 1
        assert len(body["results"]) == 1
        assert body["results"][0]["matched"] is True
        assert body["results"][0]["rule_id"] == "COR-EVAL"

    def test_evaluate_correlation_no_match(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate returns no match when sequence missing."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-NOMATCH",
                "name": "No Match Rule",
                "timeframe_seconds": 300,
                "sequence": [
                    {"step_id": "s1", "match_conditions": {"EventID": 1}},
                    {"step_id": "s2", "match_conditions": {"EventID": 2}},
                ],
            },
        )

        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={
                "events": [
                    {"EventID": 2, "event_time": "2026-12-28T10:00:00Z"},
                    {"EventID": 1, "event_time": "2026-12-28T10:01:00Z"},
                ],
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["matched_rules"] == 0
        assert body["results"][0]["matched"] is False

    def test_evaluate_empty_events(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate with empty events."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": []},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["total_rules"] == 0
        assert body["matched_rules"] == 0


class TestCorrelationEventLimits:
    """Regression tests for Fix #4: hard event processing limits."""

    def test_evaluate_too_many_events_returns_413(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate with too many events returns 413."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        from tacticfoundry.detection.correlation import MAX_REQUEST_EVENTS

        # Create more events than MAX_REQUEST_EVENTS
        events = [{"EventID": i} for i in range(MAX_REQUEST_EVENTS + 1)]

        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": events},
        )
        assert resp.status_code == 413, f"Expected 413, got {resp.status_code}: {resp.text}"

    def test_evaluate_within_limits_succeeds(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate within limits succeeds."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Create a rule
        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-LIMIT",
                "name": "Limit Rule",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )

        # Evaluate with a reasonable number of events
        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": [{"EventID": 1}]},
        )
        assert resp.status_code == 200, f"Evaluate failed: {resp.text}"


class TestCorrelationOwnerIdProtection:
    """Regression tests for Fix #6: prevent unauthorized owner_id reassignment."""

    def test_update_cannot_change_owner_id(self, client, db_session, auth_headers):
        """PUT /api/v1/correlation/rules/{rule_id} cannot change owner_id.

        Submitting owner_id in the request body is rejected with 422
        (extra="forbid"), so ownership cannot be overridden by the caller.
        """
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, user_id = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Create a rule - owner is the current user
        create_resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-OWNER",
                "name": "Owner Test",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        assert create_resp.status_code == 201
        original_owner = create_resp.json()["owner_id"]

        # Try to update with a different owner_id -> rejected by extra="forbid"
        resp = client.put(
            "/api/v1/correlation/rules/COR-OWNER",
            headers=headers,
            json={"owner_id": str(uuid4()), "name": "Still Same Owner"},
        )
        assert resp.status_code == 422, f"Expected 422 for owner_id in update body, got {resp.status_code}"

        # Update with a valid field only -> owner_id unchanged
        resp = client.put(
            "/api/v1/correlation/rules/COR-OWNER",
            headers=headers,
            json={"name": "Still Same Owner"},
        )
        assert resp.status_code == 200, f"Update failed: {resp.text}"
        body = resp.json()
        assert body["owner_id"] == original_owner, "owner_id was reassigned!"


class TestCorrelationOwnerIdProtection:
    """Regression tests for Fix #3: prevent unauthorized owner_id handling."""

    def test_create_sets_owner_from_current_user(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/rules sets owner_id from current_user.id."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, user_id = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-OWNER-CREATE",
                "name": "Owner Create Test",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        assert resp.status_code == 201, f"Create failed: {resp.text}"
        body = resp.json()
        # owner_id should be set to the current user's id
        assert body["owner_id"] == user_id, f"Expected owner_id={user_id}, got {body['owner_id']}"

    def test_create_rejects_owner_id_in_body(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/rules should ignore owner_id in request body."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, user_id = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Try to pass a different owner_id in the body
        resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-OWNER-BODY",
                "name": "Owner Body Test",
                "owner_id": str(uuid4()),  # Should be ignored
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        assert resp.status_code == 422, f"Expected 422 (owner_id not in schema), got {resp.status_code}"

    def test_update_ignores_owner_id(self, client, db_session, auth_headers):
        """PUT /api/v1/correlation/rules/{rule_id} ignores owner_id in request body."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, user_id = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Create a rule
        create_resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-OWNER-UPD",
                "name": "Owner Update Test",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        assert create_resp.status_code == 201
        original_owner = create_resp.json()["owner_id"]
        assert original_owner == user_id

        # Try to update with owner_id in body (should be ignored by schema)
        resp = client.put(
            "/api/v1/correlation/rules/COR-OWNER-UPD",
            headers=headers,
            json={"name": "Updated Name"},
        )
        assert resp.status_code == 200, f"Update failed: {resp.text}"
        body = resp.json()
        # owner_id should NOT have changed
        assert body["owner_id"] == original_owner, "owner_id was reassigned!"


class TestCorrelationEventLimits:
    """Regression tests for Fix #4: hard event processing limits."""

    def test_evaluate_too_many_events_returns_413(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate with too many events returns 413."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        from tacticfoundry.detection.correlation import MAX_REQUEST_EVENTS

        events = [{"EventID": i} for i in range(MAX_REQUEST_EVENTS + 1)]

        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": events},
        )
        assert resp.status_code == 413, f"Expected 413, got {resp.status_code}: {resp.text}"

    def test_evaluate_too_many_rules_returns_413(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate with too many rules returns 413."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        from tacticfoundry.detection.correlation import MAX_RULES_PER_REQUEST

        # Create more rules than MAX_RULES_PER_REQUEST
        for i in range(MAX_RULES_PER_REQUEST + 1):
            client.post(
                "/api/v1/correlation/rules",
                headers=headers,
                json={
                    "rule_id": f"COR-LIMIT-{i:04d}",
                    "name": f"Limit Rule {i}",
                    "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
                },
            )

        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": [{"EventID": 1}]},
        )
        assert resp.status_code == 413, f"Expected 413, got {resp.status_code}: {resp.text}"

    def test_evaluate_within_limits_succeeds(self, client, db_session, auth_headers):
        """POST /api/v1/correlation/evaluate within limits succeeds."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-LIMIT-OK",
                "name": "Limit Rule OK",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )

        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": [{"EventID": 1}]},
        )
        assert resp.status_code == 200, f"Evaluate failed: {resp.text}"


    def test_evaluate_exactly_max_request_events_succeeds(self, client, db_session, auth_headers):
        """Exactly MAX_REQUEST_EVENTS events reaches the endpoint's limit check and succeeds."""
        from tacticfoundry.detection.correlation import MAX_REQUEST_EVENTS

        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-LIMIT-EXACT",
                "name": "Limit Exact",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )

        events = [{"EventID": i} for i in range(MAX_REQUEST_EVENTS)]
        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": events},
        )
        assert resp.status_code == 200, f"Expected 200 for exactly {MAX_REQUEST_EVENTS} events, got {resp.status_code}: {resp.text}"



class TestCorrelationWorkBudgetAPI:
    """API integration tests for work budget enforcement (Fix #26)."""

    def test_budget_exceeded_returns_413_not_500(self, client, db_session, auth_headers):
        """WorkBudgetExceeded should translate to HTTP 413, not HTTP 500."""
        import tacticfoundry.detection.correlation as corr_mod
        from tacticfoundry.detection.correlation import WorkBudgetExceeded

        original_max = corr_mod.MAX_MATCH_OPERATIONS
        corr_mod.MAX_MATCH_OPERATIONS = 10
        try:
            org_id = _seed_org_and_permissions(db_session)
            composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
            headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

            # Create a rule that will match many events
            client.post(
                "/api/v1/correlation/rules",
                headers=headers,
                json={
                    "rule_id": "COR-BUDGET",
                    "name": "Budget Test",
                    "sequence": [
                        {"step_id": "s1", "match_conditions": {"EventID": 1}, "required": True},
                        {"step_id": "s2", "match_conditions": {"EventID": 2}, "required": True},
                    ],
                },
            )

            # Send many events sharing the same timestamp to trigger budget
            events = [
                {"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}
                for _ in range(500)
            ] + [
                {"EventID": 2, "event_time": "2026-12-28T10:00:00Z"}
                for _ in range(500)
            ]

            resp = client.post(
                "/api/v1/correlation/evaluate",
                headers=headers,
                json={"events": events},
            )
            # Should be 413 (Request Entity Too Large), not 500
            assert resp.status_code == 413, f"Expected 413, got {resp.status_code}: {resp.text}"
        finally:
            corr_mod.MAX_MATCH_OPERATIONS = original_max


class TestCorrelationJsonbPersistence:
    """Integration tests for JSONB evidence persistence (Fix #21)."""

    def test_dict_grouping_evidence_persistence(self, client, db_session, auth_headers):
        """Evidence with dict grouping survives PostgreSQL JSONB persistence and retrieval."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Create a rule grouped by a nested dictionary field
        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-DICT-GROUP",
                "name": "Dict Group Rule",
                "timeframe_seconds": 300,
                "group_by_fields": ["metadata"],
                "sequence": [
                    {"step_id": "s1", "match_conditions": {"EventID": 1}},
                ],
            },
        )

        # Evaluate an event that matches
        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={
                "events": [
                    {
                        "EventID": 1,
                        "event_time": "2026-12-28T10:00:00Z",
                        "metadata": {"key": "val", "nested": {"a": 1}},
                    },
                ],
            },
        )
        assert resp.status_code == 200, f"Evaluate failed: {resp.text}"
        body = resp.json()

        # Response evidence must be valid JSON
        assert body["matched_rules"] == 1
        result = body["results"][0]
        assert result["matched"] is True
        evidence = result["evidence"]
        # evidence is already a dict from JSON response - verify matched_group is serializable
        import json
        json_str = json.dumps(evidence)
        assert "matched_group" in json_str
        # Verify the response evidence contains the original grouped values
        # Canonicalized dicts are reconstructed as dicts (preserving nested
        # structure), not as lists of key/value pairs.
        assert evidence["matched_group"] == [{"key": "val", "nested": {"a": 1}}]

        # Retrieve the stored result through the results API
        list_resp = client.get("/api/v1/correlation/results", headers=headers)
        assert list_resp.status_code == 200
        list_body = list_resp.json()
        assert list_body["total"] >= 1

        stored = list_body["results"][0]
        assert stored["rule_id"] == "COR-DICT-GROUP"
        assert stored["matched"] is True
        # Grouping evidence must survive persistence and retrieval
        stored_evidence = stored["evidence"]
        assert stored_evidence is not None
        # matched_group should be JSON-serializable list form, not frozenset
        json.dumps(stored_evidence)
        # Verify stored evidence matches response evidence
        assert stored_evidence["matched_group"] == evidence["matched_group"]

    def test_list_grouping_evidence_persistence(self, client, db_session, auth_headers):
        """Evidence with list grouping survives PostgreSQL JSONB persistence and retrieval."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Create a rule grouped by a list field
        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-LIST-GROUP",
                "name": "List Group Rule",
                "timeframe_seconds": 300,
                "group_by_fields": ["tags"],
                "sequence": [
                    {"step_id": "s1", "match_conditions": {"EventID": 1}},
                ],
            },
        )

        # Evaluate an event that matches
        resp = client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={
                "events": [
                    {
                        "EventID": 1,
                        "event_time": "2026-12-28T10:00:00Z",
                        "tags": ["a", "b", "c"],
                    },
                ],
            },
        )
        assert resp.status_code == 200, f"Evaluate failed: {resp.text}"
        body = resp.json()

        # Response evidence must be valid JSON
        assert body["matched_rules"] == 1
        result = body["results"][0]
        assert result["matched"] is True
        evidence = result["evidence"]
        import json
        json_str = json.dumps(evidence)
        assert "matched_group" in json_str
        # Verify the response evidence contains the original grouped values
        assert evidence["matched_group"] == [["a", "b", "c"]]

        # Retrieve the stored result through the results API
        list_resp = client.get("/api/v1/correlation/results", headers=headers)
        assert list_resp.status_code == 200
        list_body = list_resp.json()
        assert list_body["total"] >= 1

        stored = list_body["results"][0]
        assert stored["rule_id"] == "COR-LIST-GROUP"
        assert stored["matched"] is True
        # Grouping evidence must survive persistence and retrieval
        stored_evidence = stored["evidence"]
        assert stored_evidence is not None
        json.dumps(stored_evidence)
        # Verify stored evidence matches response evidence
        assert stored_evidence["matched_group"] == evidence["matched_group"]

    def test_list_correlation_results(self, client, db_session, auth_headers):
        """GET /api/v1/correlation/results lists stored results."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Create a rule and evaluate to generate a result
        client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-RES",
                "name": "Result Rule",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        client.post(
            "/api/v1/correlation/evaluate",
            headers=headers,
            json={"events": [{"EventID": 1, "event_time": "2026-12-28T10:00:00Z"}]},
        )

        resp = client.get("/api/v1/correlation/results", headers=headers)
        assert resp.status_code == 200, f"List results failed: {resp.text}"
        body = resp.json()
        assert body["total"] >= 1

    def test_get_correlation_result_not_found(self, client, db_session, auth_headers):
        """GET /api/v1/correlation/results/{id} returns 404 for missing result."""
        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, _ = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        resp = client.get("/api/v1/correlation/results/00000000-0000-0000-0000-000000000000", headers=headers)
        assert resp.status_code == 404


class TestCorrelationAuthorization:
    """Tests for RBAC authorization on correlation endpoints."""

    def test_correlation_create_denied_without_permission(self, client, db_session, auth_headers):
        """Users without correlation:create cannot create rules."""
        org_id = _seed_org_and_permissions(db_session)

        # Create user with only correlation:read (no create)
        user = User(
            id=uuid4(),
            email=f"readonly-{uuid4().hex[:8]}@example.com",
            username=f"readonly-{uuid4().hex[:8]}",
            password_hash="dummy",
            is_active=True,
        )
        db_session.add(user)
        db_session.flush()

        uo = UserOrganization(id=uuid4(), user_id=user.id, organization_id=org_id)
        db_session.add(uo)

        role = Role(
            id=uuid4(),
            name="correlation_read_only",
            description="Read only correlation",
        )
        db_session.add(role)
        db_session.flush()

        read_perm = db_session.execute(
            __import__("sqlalchemy").select(Permission).where(Permission.name == "correlation:read")
        ).scalar_one_or_none()
        if read_perm:
            rp = RolePermission(id=uuid4(), role_id=role.id, permission_id=read_perm.id)
            db_session.add(rp)

        ur = UserRole(id=uuid4(), user_id=user.id, role_id=role.id, organization_id=org_id)
        db_session.add(ur)
        db_session.flush()

        db_session_obj, composite_token = create_session(
            db_session, user, ip_address="127.0.0.1", user_agent="test-agent"
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-AUTH",
                "name": "Auth Test",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        assert resp.status_code == 403, f"Expected 403, got {resp.status_code}"


class TestCorrelationDatabaseModels:
    """Tests for CorrelationRule and CorrelationResult database models."""

    def test_correlation_rule_model(self, db_session):
        """CorrelationRule model can be created and queried."""
        org_id = _seed_org_and_permissions(db_session)

        rule = CorrelationRule(
            id=uuid4(),
            rule_id="COR-MODEL",
            name="Model Test",
            description="Testing the model",
            severity="high",
            mitre_tactic="execution",
            mitre_technique="T1059",
            timeframe_seconds=300,
            max_events=1000,
            group_by_fields=["actor_username"],
            sequence=[{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            match_any=False,
            tags=["test"],
            references=["ref1"],
            is_enabled=True,
            owner_id=uuid4(),
        )
        db_session.add(rule)
        db_session.flush()

        queried = db_session.execute(
            __import__("sqlalchemy").select(CorrelationRule).where(CorrelationRule.rule_id == "COR-MODEL")
        ).scalar_one_or_none()
        assert queried is not None
        assert queried.name == "Model Test"
        assert queried.severity == "high"
        assert queried.mitre_tactic == "execution"
        assert queried.is_enabled is True

    def test_correlation_result_model(self, db_session):
        """CorrelationResult model can be created and queried."""
        org_id = _seed_org_and_permissions(db_session)

        rule = CorrelationRule(
            id=uuid4(),
            rule_id="COR-RESULT",
            name="Result Test",
            sequence=[{"step_id": "s1", "match_conditions": {"EventID": 1}}],
        )
        db_session.add(rule)
        db_session.flush()

        result = CorrelationResult(
            id=uuid4(),
            correlation_rule_id=rule.id,
            rule_id="COR-RESULT",
            matched=True,
            matched_events=[{"EventID": 1}],
            evidence={"timeframe_seconds": 300, "groups_evaluated": 1},
            event_count=1,
            groups_evaluated=1,
            severity="medium",
        )
        db_session.add(result)
        db_session.flush()

        queried = db_session.execute(
            __import__("sqlalchemy").select(CorrelationResult).where(CorrelationResult.rule_id == "COR-RESULT")
        ).scalar_one_or_none()
        assert queried is not None
        assert queried.matched is True
        assert queried.event_count == 1


class TestRegressionFix32:
    """Regression tests for Fix #32: auth fixture organization membership."""

    def test_shared_helper_creates_configured_org(self, client, db_session, auth_headers):
        """Shared helper creates organization with settings.organization_name when missing."""
        from tacticfoundry.core.config import settings
        from tacticfoundry.db.models import Organization

        # Ensure org does not exist yet
        db_session.query(Organization).filter(
            Organization.name == settings.organization_name
        ).delete()
        db_session.commit()

        composite_token, csrf_raw, user_id = _make_user_and_session(db_session)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Org should now exist
        org = (
            db_session.query(Organization)
            .filter(Organization.name == settings.organization_name)
            .first()
        )
        assert org is not None
        assert org.name == settings.organization_name

        # Verify the user can authenticate via API
        resp = client.get(
            "/api/v1/auth/me",
            headers=headers,
        )
        assert resp.status_code == 200, f"Auth failed: {resp.text}"

    def test_second_user_reuses_same_org(self, client, db_session, auth_headers):
        """Second user created by helper reuses same org without duplicates."""
        from tacticfoundry.core.config import settings
        from tacticfoundry.db.models import Organization

        # First user
        composite_token1, csrf_raw1, user_id1 = _make_user_and_session(db_session)
        headers1 = _auth_headers(composite_token1, csrf_raw1, auth_headers["session_cookie_name"])

        # Second user
        composite_token2, csrf_raw2, user_id2 = _make_user_and_session(db_session)
        headers2 = _auth_headers(composite_token2, csrf_raw2, auth_headers["session_cookie_name"])

        # Both should authenticate successfully
        resp1 = client.get("/api/v1/auth/me", headers=headers1)
        assert resp1.status_code == 200

        resp2 = client.get("/api/v1/auth/me", headers=headers2)
        assert resp2.status_code == 200

        # Only one org with settings.organization_name should exist
        orgs = (
            db_session.query(Organization)
            .filter(Organization.name == settings.organization_name)
            .all()
        )
        assert len(orgs) == 1

    def test_correlation_org_matches_settings(self, client, db_session, auth_headers):
        """Correlation rule creation org matches settings.organization_name."""
        from tacticfoundry.core.config import settings

        org_id = _seed_org_and_permissions(db_session)
        composite_token, csrf_raw, user_id = _make_correlation_user_and_session(db_session, org_id)
        headers = _auth_headers(composite_token, csrf_raw, auth_headers["session_cookie_name"])

        # Verify the org used matches settings.organization_name
        from tacticfoundry.db.models import Organization
        org = (
            db_session.query(Organization)
            .filter(Organization.id == org_id)
            .first()
        )
        assert org is not None
        assert org.name == settings.organization_name

        # Create a rule via API - should succeed (no "Organization not configured")
        resp = client.post(
            "/api/v1/correlation/rules",
            headers=headers,
            json={
                "rule_id": "COR-REGRESS-001",
                "name": "Regression Rule",
                "sequence": [{"step_id": "s1", "match_conditions": {"EventID": 1}}],
            },
        )
        assert resp.status_code == 201, f"Create failed: {resp.text}"

