"""Integration tests for Sigma rule import API.

Runs against a real PostgreSQL database via the test fixtures.
"""

from __future__ import annotations

from uuid import uuid4

from tacticfoundry.auth.service import create_csrf_token, create_session
from tacticfoundry.db.models import Role, User, UserRole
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


SIGMA_RULE_YAML = """
title: PowerShell Base64 Encoded Command
id: sigma-ps-base64-001
description: Detects base64-encoded PowerShell commands which may indicate obfuscated script execution.
author: security-team
references:
  - https://attack.mitre.org/techniques/T1059/003/
tags:
  - attack.t1059.003
  - attack.execution
  - powershell
detection:
  selection:
    CommandLine|contains: 'EncodedCommand'
  condition: selection
level: high
"""


class TestSigmaImportAPI:
    """Integration tests for Sigma rule import."""

    def test_import_sigma_rule(self, client, db_session, auth_headers):
        """POST /api/v1/sigma/import imports a Sigma rule as a DetectionRule."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/sigma/import",
            headers=headers,
            json={"sigma": SIGMA_RULE_YAML},
        )
        assert resp.status_code == 201, f"Import failed: {resp.text}"
        body = resp.json()
        assert body["rule_id"] == "sigma-ps-base64-001"
        assert body["name"] == "PowerShell Base64 Encoded Command"
        assert body["source"] == "sigma"
        assert body["status"] == "draft"
        assert body["severity"] == "high"
        assert body["is_enabled"] is True
        assert body["mitre_tactic"] == "execution"
        assert body["mitre_technique"] == "T1059"
        assert "id" in body
        assert "created_at" in body

    def test_import_sigma_rule_duplicate(self, client, db_session, auth_headers):
        """POST /api/v1/sigma/import rejects duplicate rule_id."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp1 = client.post(
            "/api/v1/sigma/import",
            headers=headers,
            json={"sigma": SIGMA_RULE_YAML},
        )
        assert resp1.status_code == 201

        resp2 = client.post(
            "/api/v1/sigma/import",
            headers=headers,
            json={"sigma": SIGMA_RULE_YAML},
        )
        assert resp2.status_code == 409, f"Expected 409, got {resp2.status_code}"

    def test_import_sigma_rule_missing_sigma_field(self, client, db_session, auth_headers):
        """POST /api/v1/sigma/import returns 400 when 'sigma' field is missing."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/sigma/import",
            headers=headers,
            json={},
        )
        assert resp.status_code == 400

    def test_import_sigma_rule_invalid_yaml(self, client, db_session, auth_headers):
        """POST /api/v1/sigma/import returns 400 for invalid Sigma YAML."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/sigma/import",
            headers=headers,
            json={"sigma": "not: valid: yaml: [unclosed"},
        )
        assert resp.status_code in (400, 422)

    def test_import_sigma_rule_no_detection(self, client, db_session, auth_headers):
        """POST /api/v1/sigma/import returns 400 for Sigma rule without detection."""
        composite_token, csrf_raw, _ = _make_user_and_session(db_session)
        headers = {
            "Cookie": f"{auth_headers['session_cookie_name']}={composite_token}",
            "Origin": "http://localhost:3000",
            "X-CSRF-Token": csrf_raw,
        }
        resp = client.post(
            "/api/v1/sigma/import",
            headers=headers,
            json={
                "sigma": """
title: Bad Rule
id: bad-001
description: Missing detection
"""
            },
        )
        assert resp.status_code == 400
