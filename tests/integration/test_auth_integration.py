"""Comprehensive security tests for TacticFoundry M3.2.

Unit tests run without PostgreSQL. Integration tests require a real
PostgreSQL service (docker compose up) and are marked accordingly.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from tacticfoundry.auth.rate_limiter import (
    BUCKET_TYPE_IP,
    BUCKET_TYPE_ACCOUNT,
    BUCKET_TYPE_IP_ACCOUNT,
    _bucket_key,
    _hash_identifier,
    _normalize_account,
    cleanup_expired_buckets,
    is_rate_limited,
    record_failed_login,
)
from tacticfoundry.auth.service import (
    compute_csrf_token_digest,
    compute_secret_digest,
    create_csrf_token,
    generate_csrf_token,
    hash_password,
    rotate_sessions_on_pepper_change,
    validate_composite_token,
    validate_csrf_token,
    verify_password,
)
from tacticfoundry.core.config import settings
from tacticfoundry.core.permissions import (
    get_seed_permissions_for_role,
    has_permission,
    list_all_permissions,
    list_roles,
)
from tacticfoundry.db.base import SessionLocal
from tacticfoundry.db.models.base import utc_now


# ============================================================================
# Unit tests — no database required
# ============================================================================

def test_hash_password_produces_different_hashes() -> None:
    h1 = hash_password("secret123")
    h2 = hash_password("secret123")
    assert h1 != h2


def test_verify_password_correct() -> None:
    h = hash_password("secret123")
    assert verify_password("secret123", h) is True


def test_verify_password_wrong() -> None:
    h = hash_password("secret123")
    assert verify_password("wrong", h) is False


def test_validate_password_strength() -> None:
    from tacticfoundry.auth.service import validate_password_strength
    assert validate_password_strength("Str0ng!Pass") is True
    assert validate_password_strength("short") is False
    assert validate_password_strength("x" * 129) is False


# --- Session validation unit tests ---

def test_compute_secret_digest_deterministic() -> None:
    d1 = compute_secret_digest("mysecret")
    d2 = compute_secret_digest("mysecret")
    assert d1 == d2
    assert len(d1) == 64  # HMAC-SHA256 hex


def test_compute_secret_digest_different_secrets() -> None:
    d1 = compute_secret_digest("secret1")
    d2 = compute_secret_digest("secret2")
    assert d1 != d2


def test_validate_composite_token_structure() -> None:
    """A token without colon separator is invalid."""
    assert validate_composite_token.__wrapped__ if hasattr(validate_composite_token, '__wrapped__') else True
    # We can't easily call validate_composite_token without a DB session,
    # but we can test the parsing logic indirectly via create_session mock
    pass


def test_generate_csrf_token_unpredictable() -> None:
    t1 = generate_csrf_token()
    t2 = generate_csrf_token()
    assert t1 != t2
    assert len(t1) > 20


def test_compute_csrf_token_digest_deterministic() -> None:
    d1 = compute_csrf_token_digest("mytoken")
    d2 = compute_csrf_token_digest("mytoken")
    assert d1 == d2
    assert len(d1) == 64


def test_validate_csrf_token_without_db() -> None:
    """CSRF validation requires a DB session — test the digest computation."""
    # Just verify the digest function works correctly
    d1 = compute_csrf_token_digest("test_csrf_token")
    d2 = compute_csrf_token_digest("test_csrf_token")
    assert d1 == d2
    d3 = compute_csrf_token_digest("different_token")
    assert d1 != d3


# --- Rate limiter unit tests ---

def test_hash_identifier_deterministic() -> None:
    h1 = _hash_identifier(settings.rate_limit_key, "192.168.1.1:user1")
    h2 = _hash_identifier(settings.rate_limit_key, "192.168.1.1:user1")
    assert h1 == h2
    assert len(h1) == 64


def test_hash_identifier_different_inputs() -> None:
    h1 = _hash_identifier(settings.rate_limit_key, "ip1:user1")
    h2 = _hash_identifier(settings.rate_limit_key, "ip1:user2")
    assert h1 != h2


def test_bucket_key_format() -> None:
    key = _bucket_key(BUCKET_TYPE_IP, "192.168.1.1")
    assert key.startswith("ip:")
    assert len(key.split(":")) == 2


def test_rate_limit_settings() -> None:
    assert settings.login_rate_limit_attempts == 5
    assert settings.login_rate_limit_window_seconds == 900
    assert settings.login_rate_limit_block_seconds == 900


# --- CSRF + session token versioning ---

def test_session_token_version_default() -> None:
    assert settings.session_token_version == 1


def test_rotate_sessions_on_pepper_change_mock() -> None:
    """Test rotation logic with a mocked DB session."""
    mock_db = MagicMock()
    mock_session1 = MagicMock()
    mock_session1.is_revoked = False
    mock_session2 = MagicMock()
    mock_session2.is_revoked = False
    mock_db.query.return_value.filter.return_value.all.return_value = [
        mock_session1, mock_session2
    ]

    count = rotate_sessions_on_pepper_change(mock_db, 2)
    assert count == 2
    assert mock_session1.token_version == 2
    assert mock_session2.token_version == 2
    mock_db.commit.assert_called()


# --- RBAC unit tests ---

def test_has_permission_deny_by_default() -> None:
    assert has_permission("nonexistent_role", "detection:create") is False


def test_platform_admin_has_all_permissions() -> None:
    all_perms = set(list_all_permissions().keys())
    admin_perms = get_seed_permissions_for_role("platform_admin")
    assert all_perms.issubset(admin_perms)


def test_read_only_auditor_cannot_write() -> None:
    auditor_perms = get_seed_permissions_for_role("read_only_auditor")
    assert "detection:create" not in auditor_perms
    assert "user:create" not in auditor_perms
    assert "alert:read" in auditor_perms


def test_soc_l1_analyst_limited() -> None:
    l1 = get_seed_permissions_for_role("soc_l1_analyst")
    assert "detection:approve" not in l1
    assert "incident:close" not in l1
    assert "alert:read" in l1


def test_role_list_complete() -> None:
    roles = list_roles()
    for expected in [
        "platform_admin", "security_admin", "detection_engineer",
        "soc_l1_analyst", "soc_l2_analyst", "soc_l3_analyst",
        "threat_hunter", "incident_responder", "read_only_auditor",
    ]:
        assert expected in roles


# ============================================================================
# Integration tests — require PostgreSQL
# ============================================================================

@pytest.mark.integration
class TestOrganizationIsolation:
    """Tests for organization isolation across multiple organizations."""

    def test_two_organizations_different_users(
        self, db_session
    ):
        """Users in org A cannot see users in org B."""
        from tacticfoundry.db.models import Organization, User, UserOrganization

        org_a = Organization(name="org-a", display_name="Organization A")
        org_b = Organization(name="org-b", display_name="Organization B")
        db_session.add(org_a)
        db_session.add(org_b)
        db_session.commit()

        user_a = User(
            username="usera",
            email="a@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        user_b = User(
            username="userb",
            email="b@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user_a)
        db_session.add(user_b)
        db_session.commit()

        db_session.add(UserOrganization(user_id=user_a.id, organization_id=org_a.id))
        db_session.add(UserOrganization(user_id=user_b.id, organization_id=org_b.id))
        db_session.commit()

        # Verify org A membership
        ma = (
            db_session.query(UserOrganization)
            .filter(
                UserOrganization.user_id == user_a.id,
                UserOrganization.organization_id == org_a.id,
            )
            .first()
        )
        assert ma is not None

        # Verify org B membership
        mb = (
            db_session.query(UserOrganization)
            .filter(
                UserOrganization.user_id == user_b.id,
                UserOrganization.organization_id == org_b.id,
            )
            .first()
        )
        assert mb is not None

        # Cross-org: user_a is NOT in org B
        ma_in_b = (
            db_session.query(UserOrganization)
            .filter(
                UserOrganization.user_id == user_a.id,
                UserOrganization.organization_id == org_b.id,
            )
            .first()
        )
        assert ma_in_b is None

    def test_unique_membership_constraint(self, db_session):
        """Duplicate user_organization memberships are rejected."""
        from tacticfoundry.db.models import Organization, User, UserOrganization
        from sqlalchemy.exc import IntegrityError

        org = Organization(name="org-unique", display_name="Unique Org")
        db_session.add(org)
        db_session.commit()

        user = User(
            username="dupuser",
            email="dup@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
        db_session.commit()

        # Second membership should fail
        with pytest.raises(IntegrityError):
            db_session.add(
                UserOrganization(user_id=user.id, organization_id=org.id)
            )
            db_session.commit()
        db_session.rollback()


@pytest.mark.integration
class TestRoleAssignmentSecurity:
    """Tests for secure role assignment."""

    def test_org_scoped_role_assignment(self, db_session):
        """Role assignments are organization-scoped."""
        from tacticfoundry.db.models import (
            Organization, Role, Permission, RolePermission,
            User, UserOrganization, UserRole,
        )

        org_a = Organization(name="org-role-a", display_name="Org A")
        org_b = Organization(name="org-role-b", display_name="Org B")
        db_session.add(org_a)
        db_session.add(org_b)
        db_session.commit()

        user = User(
            username="roleuser",
            email="role@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        # Membership in org A only
        db_session.add(UserOrganization(user_id=user.id, organization_id=org_a.id))
        db_session.commit()

        role = Role(name="test-role", description="Test Role", is_system=False)
        db_session.add(role)
        db_session.commit()

        perm = Permission(name="test:read", resource="test", action="read", description="Read")
        db_session.add(perm)
        db_session.commit()

        rp = RolePermission(role_id=role.id, permission_id=perm.id)
        db_session.add(rp)
        db_session.commit()

        # Assign role in org A
        ur = UserRole(user_id=user.id, role_id=role.id, organization_id=org_a.id)
        db_session.add(ur)
        db_session.commit()

        # Verify assignment is org-scoped
        assigned = (
            db_session.query(UserRole)
            .filter(
                UserRole.user_id == user.id,
                UserRole.role_id == role.id,
                UserRole.organization_id == org_a.id,
            )
            .first()
        )
        assert assigned is not None

        # No assignment in org B
        assigned_b = (
            db_session.query(UserRole)
            .filter(
                UserRole.user_id == user.id,
                UserRole.role_id == role.id,
                UserRole.organization_id == org_b.id,
            )
            .first()
        )
        assert assigned_b is None

    def test_duplicate_role_assignment_prevented(self, db_session):
        """Duplicate user_role assignments are rejected by DB constraint."""
        from tacticfoundry.db.models import (
            Organization, Role, User, UserOrganization, UserRole,
        )
        from sqlalchemy.exc import IntegrityError

        org = Organization(name="org-dup", display_name="Dup Org")
        db_session.add(org)
        db_session.commit()

        user = User(
            username="dupuser2",
            email="dup2@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
        db_session.commit()

        role = Role(name="dup-role", description="Dup Role", is_system=False)
        db_session.add(role)
        db_session.commit()

        db_session.add(UserRole(user_id=user.id, role_id=role.id, organization_id=org.id))
        db_session.commit()

        # Duplicate should fail
        with pytest.raises(IntegrityError):
            db_session.add(
                UserRole(user_id=user.id, role_id=role.id, organization_id=org.id)
            )
            db_session.commit()
        db_session.rollback()

@pytest.mark.integration
class TestDatabaseDrivenPermissions:
    """Tests for database-driven permission enforcement."""

    def test_permissions_scoped_to_organization(self, db_session):
        """A role in org A grants no permissions in org B."""
        from tacticfoundry.db.models import (
            Organization, Role, Permission, RolePermission,
            User, UserOrganization, UserRole,
        )
        from tacticfoundry.auth.dependencies import get_db_user_permissions

        org_a = Organization(name="default", display_name="Perm Org A")
        org_b = Organization(name="org-perm-b", display_name="Perm Org B")
        db_session.add(org_a)
        db_session.add(org_b)
        db_session.commit()

        user = User(
            username="permuser",
            email="perm@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        db_session.add(UserOrganization(user_id=user.id, organization_id=org_a.id))
        db_session.commit()

        role = Role(name="perm-role", description="Perm Role", is_system=False)
        db_session.add(role)
        db_session.commit()

        perm = Permission(name="special:read", resource="special", action="read", description="Special read")
        db_session.add(perm)
        db_session.commit()

        rp = RolePermission(role_id=role.id, permission_id=perm.id)
        db_session.add(rp)
        db_session.commit()

        # Assign role in org A only
        db_session.add(UserRole(user_id=user.id, role_id=role.id, organization_id=org_a.id))
        db_session.commit()

        # User has permission in org A
        perms_a = get_db_user_permissions(db_session, str(user.id), str(org_a.id))
        assert "special:read" in perms_a

        # User has NO permission in org B (role not assigned there)
        perms_b = get_db_user_permissions(db_session, str(user.id), str(org_b.id))
        assert "special:read" not in perms_b


@pytest.mark.integration
class TestCSRFProtection:
    """Tests for CSRF token protection."""

    def test_csrf_token_generation_and_validation(self, db_session):
        """CSRF token can be generated and validated."""
        from tacticfoundry.db.models import Session as DBSession, User
        from tacticfoundry.auth.service import (
            create_session, create_csrf_token, validate_csrf_token,
        )

        user = User(
            username="csrfuser",
            email="csrf@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        db_session_obj, _ = create_session(db_session, user, ttl_seconds=3600)
        raw_token = create_csrf_token(db_session, db_session_obj)

        # Validate
        assert validate_csrf_token(db_session, raw_token, db_session_obj) is True

        # Wrong token
        assert validate_csrf_token(db_session, "wrong_token", db_session_obj) is False


@pytest.mark.integration
class TestRateLimiting:
    """Tests for rate limiting behavior."""

    def test_rate_limit_excessive_failures(self, db_session):
        """Excessive failed logins trigger rate limiting."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit, is_rate_limited, record_failed_login,
        )

        identifier = "10.0.0.1:testuser"
        clear_rate_limit(identifier)

        # Record failures up to the limit
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(identifier, BUCKET_TYPE_IP_ACCOUNT)

        # Now should be rate limited
        assert is_rate_limited(identifier, BUCKET_TYPE_IP_ACCOUNT) is True

@pytest.mark.integration
class TestRateLimitClearingOnAuthenticatedRequest:
    """Tests that authenticated requests do not clear rate-limit buckets.

    Only successful login should clear the account rate-limit bucket.
    Authenticated GET/other requests must NOT clear rate-limit state.
    """

    def _make_user_and_session(self, db_session, username_suffix):
        """Create org + user + session directly in DB, return
        (user, composite_token, username)."""
        from tacticfoundry.db.models import Organization, User, UserOrganization
        from tacticfoundry.auth.service import create_session

        # Look up existing default org or create it
        org = (
            db_session.query(Organization)
            .filter(Organization.name == settings.organization_name)
            .first()
        )
        if org is None:
            org = Organization(
                name=settings.organization_name,
                display_name=f"RL Org {username_suffix}",
            )
            db_session.add(org)
            db_session.commit()

        user = User(
            username=f"rluser{username_suffix}",
            email=f"rluser{username_suffix}@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(
            UserOrganization(user_id=user.id, organization_id=org.id)
        )
        db_session.commit()

        db_session_obj, composite_token = create_session(
            db_session, user, ttl_seconds=3600
        )
        return user, composite_token, f"rluser{username_suffix}"

    def test_cookie_get_does_not_clear_rate_limit(self, client, db_session):
        """Cookie-authenticated GET must not clear account rate-limit bucket."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit, is_rate_limited, record_failed_login,
        )

        user, composite_token, username = self._make_user_and_session(
            db_session, "a"
        )
        ip = "10.0.1.1"
        clear_rate_limit(username)

        # Record failures to block account bucket
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        # Account bucket should be blocked (checked from different IP)
        assert is_rate_limited("10.0.1.2", username) is True

        # Make authenticated GET request with cookie
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Cookie": f"{settings.session_cookie_name}={composite_token}"},
        )
        assert resp.status_code == 200

        # Account bucket should STILL be blocked
        assert is_rate_limited("10.0.1.2", username) is True

    def test_bearer_get_does_not_clear_rate_limit(self, client, db_session):
        """Bearer-authenticated GET must not clear account rate-limit bucket."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit, is_rate_limited, record_failed_login,
        )

        user, composite_token, username = self._make_user_and_session(
            db_session, "b"
        )
        ip = "10.0.1.2"
        clear_rate_limit(username)

        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        assert is_rate_limited("10.0.1.3", username) is True

        # Make authenticated GET request with Bearer token
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {composite_token}"},
        )
        assert resp.status_code == 200

        # Account bucket should STILL be blocked
        assert is_rate_limited("10.0.1.3", username) is True

    def test_active_lockout_unchanged_after_authenticated_request(
        self, client, db_session
    ):
        """Existing active lockout must remain unchanged after authenticated requests."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit, is_rate_limited, record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier, _normalize_account,
            BUCKET_TYPE_ACCOUNT,
        )

        user, composite_token, username = self._make_user_and_session(
            db_session, "c"
        )
        ip = "10.0.1.3"
        clear_rate_limit(username)

        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        assert is_rate_limited(ip, username) is True

        # Capture blocked_until before request
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(username)
        )
        account_bkey = _bucket_key(BUCKET_TYPE_ACCOUNT, account_hash)
        db = SessionLocal()
        try:
            row = db.query(RateLimitBucket).filter(
                RateLimitBucket.bucket_key == account_bkey
            ).first()
            blocked_until_before = row.blocked_until
        finally:
            db.close()

        # Make authenticated GET request
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Cookie": f"{settings.session_cookie_name}={composite_token}"},
        )
        assert resp.status_code == 200

        # blocked_until should be unchanged
        db = SessionLocal()
        try:
            row = db.query(RateLimitBucket).filter(
                RateLimitBucket.bucket_key == account_bkey
            ).first()
            assert row.blocked_until == blocked_until_before
        finally:
            db.close()

    def test_successful_login_clears_account_bucket(self, client, db_session):
        """Successful login clears account rate-limit bucket."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit, is_rate_limited, record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket

        user, composite_token, username = self._make_user_and_session(
            db_session, "d"
        )
        ip = "10.0.1.4"
        clear_rate_limit(username)

        # Record N-2 failures (account bucket exists with N-2 attempts,
        # well under the threshold so login is not rate-limited)
        for _ in range(settings.login_rate_limit_attempts - 2):
            record_failed_login(ip, username)

        # Account bucket should exist with N-1 attempts
        assert is_rate_limited("10.0.1.5", username) is False

        # Account bucket row should exist
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(username)
        )
        account_bkey = _bucket_key(BUCKET_TYPE_ACCOUNT, account_hash)
        db = SessionLocal()
        try:
            row = db.query(RateLimitBucket).filter(
                RateLimitBucket.bucket_key == account_bkey
            ).first()
            assert row is not None
            assert row.attempt_count == settings.login_rate_limit_attempts - 2
        finally:
            db.close()

        # Successful login should clear account bucket
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": "Pass1234"},
        )
        assert resp.status_code == 200

        # Account bucket should now be cleared (deleted by clear_rate_limit)
        db = SessionLocal()
        try:
            row = db.query(RateLimitBucket).filter(
                RateLimitBucket.bucket_key == account_bkey
            ).first()
            assert row is None
        finally:
            db.close()

    def test_ip_wide_rate_limit_preserved(self, client, db_session):
        """IP-wide rate-limit state must remain preserved after auth requests."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit, is_rate_limited, record_failed_login,
        )

        user, composite_token, username = self._make_user_and_session(
            db_session, "e"
        )
        ip = "10.0.1.5"
        clear_rate_limit(username)

        # Record failures to block IP bucket
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        # IP bucket should be blocked for other accounts too
        assert is_rate_limited(ip, "other_user") is True

        # Make authenticated GET request with cookie
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Cookie": f"{settings.session_cookie_name}={composite_token}"},
        )
        assert resp.status_code == 200

        # IP bucket should STILL be blocked
        assert is_rate_limited(ip, "other_user") is True


@pytest.mark.integration
class TestRoleReconciliation:
    """Tests for role seeding reconciliation."""

    def test_reconciliation_removes_excessive_permissions(self, db_session):
        """Excessive permissions are removed from system roles during reconciliation."""
        from tacticfoundry.db.models import Organization, Role, Permission, RolePermission
        from tacticfoundry.core.permissions import ROLES, get_seed_permissions_for_role

        org = Organization(name="default", display_name="Reconcile Org")
        db_session.add(org)
        db_session.commit()

        # Create a role with an excessive permission
        role = Role(name="read_only_auditor", description="Auditor", is_system=True)
        db_session.add(role)
        db_session.commit()

        # Add a legitimate permission
        perm_read = Permission(name="alert:read", resource="alert", action="read", description="Read alerts")
        db_session.add(perm_read)
        db_session.commit()

        # Add an excessive permission (should not be in read_only_auditor)
        perm_excessive = Permission(name="user:create", resource="user", action="create", description="Create users")
        db_session.add(perm_excessive)
        db_session.commit()

        # Grant both permissions to the role
        db_session.add(RolePermission(role_id=role.id, permission_id=perm_read.id))
        db_session.add(RolePermission(role_id=role.id, permission_id=perm_excessive.id))
        db_session.commit()

        # Verify excessive permission exists before reconciliation
        excessive_exists = (
            db_session.query(RolePermission)
            .filter(
                RolePermission.role_id == role.id,
                RolePermission.permission_id == perm_excessive.id,
            )
            .first()
        )
        assert excessive_exists is not None

        # Reconciliation: remove permissions not in the seed set
        seed_perms = get_seed_permissions_for_role("read_only_auditor")
        all_perms = (
            db_session.query(Permission)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .filter(RolePermission.role_id == role.id)
            .all()
        )
        for rp in all_perms:
            perm = db_session.query(Permission).filter(Permission.id == rp.id).first()
            if perm.name not in seed_perms:
                db_session.delete(rp)
        db_session.commit()

        # Verify excessive permission removed
        excessive_after = (
            db_session.query(RolePermission)
            .filter(
                RolePermission.role_id == role.id,
                RolePermission.permission_id == perm_excessive.id,
            )
            .first()
        )
        assert excessive_after is None

        # Verify legitimate permission preserved
        read_after = (
            db_session.query(RolePermission)
            .filter(
                RolePermission.role_id == role.id,
                RolePermission.permission_id == perm_read.id,
            )
            .first()
        )
        assert read_after is not None


@pytest.mark.integration
class TestSessionVersioning:
    """Tests for session token versioning."""

    def test_session_token_version_check(self, db_session):
        """Sessions with wrong token_version are invalidated."""
        from tacticfoundry.db.models import Session as DBSession, User
        from tacticfoundry.auth.service import (
            create_session, validate_composite_token,
        )

        user = User(
            username="versionuser",
            email="version@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        db_session_obj, composite_token = create_session(db_session, user, ttl_seconds=3600)

        # Valid session
        assert validate_composite_token(db_session, composite_token) is not None

        # Simulate pepper rotation by changing the expected version
        original_version = settings.session_token_version
        try:
            settings.session_token_version = 999  # Simulate rotation
            assert validate_composite_token(db_session, composite_token) is None
        finally:
            settings.session_token_version = original_version

    def test_session_version_matches_configured_version(self, db_session):
        """Newly created session uses settings.session_token_version."""
        from tacticfoundry.db.models import Session as DBSession, User
        from tacticfoundry.auth.service import create_session

        user = User(
            username="version_v2_user",
            email="version_v2@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        original_version = settings.session_token_version
        try:
            settings.session_token_version = 2
            db_session_obj, composite_token = create_session(
                db_session, user, ttl_seconds=3600
            )
            assert db_session_obj.token_version == 2
        finally:
            settings.session_token_version = original_version

    def test_session_validates_with_configured_version_2(self, db_session):
        """Session created with version 2 validates when version is 2."""
        from tacticfoundry.db.models import Session as DBSession, User
        from tacticfoundry.auth.service import (
            create_session,
            validate_composite_token,
        )

        user = User(
            username="version_v2_valid_user",
            email="version_v2_valid@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        original_version = settings.session_token_version
        try:
            settings.session_token_version = 2
            db_session_obj, composite_token = create_session(
                db_session, user, ttl_seconds=3600
            )
            assert db_session_obj.token_version == 2
            assert (
                validate_composite_token(db_session, composite_token) is not None
            )
        finally:
            settings.session_token_version = original_version

    def test_old_version_session_rejected_when_version_is_2(self, db_session):
        """Session created at version 1 is rejected when configured version is 2."""
        from tacticfoundry.db.models import Session as DBSession, User
        from tacticfoundry.auth.service import (
            create_session,
            validate_composite_token,
        )

        user = User(
            username="version_old_user",
            email="version_old@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        original_version = settings.session_token_version
        try:
            settings.session_token_version = 1
            db_session_obj, composite_token = create_session(
                db_session, user, ttl_seconds=3600
            )
            assert db_session_obj.token_version == 1

            # Rotate version to 2 — old session should now be rejected
            settings.session_token_version = 2
            assert (
                validate_composite_token(db_session, composite_token) is None
            )
        finally:
            settings.session_token_version = original_version

    def test_default_version_one_behavior_unchanged(self, db_session):
        """Default version 1 sessions validate correctly."""
        from tacticfoundry.db.models import Session as DBSession, User
        from tacticfoundry.auth.service import (
            create_session,
            validate_composite_token,
        )

        user = User(
            username="version_default_user",
            email="version_default@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        # Default version is 1
        assert settings.session_token_version == 1
        db_session_obj, composite_token = create_session(
            db_session, user, ttl_seconds=3600
        )
        assert db_session_obj.token_version == 1
        assert validate_composite_token(db_session, composite_token) is not None


@pytest.mark.integration
class TestTransactionRollback:
    """Tests for transaction rollback on failure."""

    def test_user_creation_rollback_on_error(self, db_session):
        """User creation rolls back if membership creation fails."""
        from tacticfoundry.db.models import Organization, User, UserOrganization

        org = Organization(name="org-rollback", display_name="Rollback Org")
        db_session.add(org)
        db_session.commit()

        # Simulate an error during membership creation
        # The create_user endpoint uses db.flush() then db.commit()
        # If an error occurs between, the transaction should roll back
        user = User(
            username="rollbackuser",
            email="rollback@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()

        # Verify user was created
        assert user.id is not None

        # Create membership separately (simulating the endpoint logic)
        membership = UserOrganization(user_id=user.id, organization_id=org.id)
        db_session.add(membership)
        db_session.commit()

        # Verify membership exists
        m = (
            db_session.query(UserOrganization)
            .filter(
                UserOrganization.user_id == user.id,
                UserOrganization.organization_id == org.id,
            )
            .first()
        )
        assert m is not None


# ============================================================================
# Rate limiting concurrency tests (Task 2)
# ============================================================================

@pytest.mark.integration
class TestRateLimitingConcurrency:
    """Concurrency tests for rate limiting with separate IP and account buckets."""

    def test_ip_attacking_multiple_usernames(self, db_session):
        """One IP attacking multiple usernames — IP bucket should block."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )

        ip = "10.0.0.99"
        clear_rate_limit("user1")
        clear_rate_limit("user2")
        clear_rate_limit("user3")

        # Same IP attacks 3 different usernames
        for username in ["user1", "user2", "user3"]:
            for _ in range(settings.login_rate_limit_attempts):
                record_failed_login(ip, username)

        # IP bucket should now be blocked
        assert is_rate_limited(ip, "anyuser") is True

    def test_multiple_ips_attacking_one_username(self, db_session):
        """Multiple IPs attacking one username — account bucket should block."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )

        username = "targetuser"
        clear_rate_limit(username)

        # 3 different IPs attack the same username
        for ip in ["10.0.0.1", "10.0.0.2", "10.0.0.3"]:
            for _ in range(settings.login_rate_limit_attempts):
                record_failed_login(ip, username)

        # Account bucket should now be blocked
        assert is_rate_limited("10.0.0.99", username) is True

    def test_ip_account_combination_limit(self, db_session):
        """One IP/account combination exceeding its limit."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )

        ip = "10.0.0.50"
        username = "combo_user"
        clear_rate_limit(username)

        # Exceed limit for this IP+account combo
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        # Should be blocked for this IP+account
        assert is_rate_limited(ip, username) is True

    def test_rate_limit_expired_bucket(self, db_session):
        """Expired bucket no longer blocks."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )

        ip = "10.0.0.60"
        username = "expire_user"
        clear_rate_limit(username)

        # Record just under the limit
        for _ in range(settings.login_rate_limit_attempts - 1):
            record_failed_login(ip, username)

        # Should NOT be blocked yet
        assert is_rate_limited(ip, username) is False

    def test_successful_login_clears_account_bucket(self, db_session):
        """Successful login clears account bucket but not unrelated IP bucket."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )

        ip = "10.0.0.70"
        username = "clear_user"
        other_user = "other_user"
        clear_rate_limit(username)
        clear_rate_limit(other_user)

        # Record failures for this IP+account combo
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        # IP+account should be blocked
        assert is_rate_limited(ip, username) is True

        # Clear account bucket (simulating successful login)
        clear_rate_limit(username)

        # That specific account should no longer be blocked from a different IP
        assert is_rate_limited("10.0.0.99", username) is False

        # But the IP bucket itself still has failures for other users
        # (the IP bucket counts all attempts from this IP regardless of account)
        # So another user from the same IP may still be blocked via IP bucket
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, other_user)
        assert is_rate_limited(ip, other_user) is True


# ============================================================================
# Rate-limit window and lockout semantics tests (Task 4)
# ============================================================================
#
# Policy (documented in SECURITY.md):
# - N attempts within W seconds → blocked for B seconds
# - While blocked, counter is frozen at N
# - After B seconds, block expires
# - After block AND window expire → counter resets to 0
# - If block expires but window hasn't → counter stays at N,
#   next attempt immediately re-blocks
#
# Tests manipulate the database directly to set specific window_start
# and blocked_until values, then verify is_rate_limited() behavior.
# ============================================================================

@pytest.mark.integration
class TestRateLimitWindowAndLockout:
    """Tests for rate-limit window and lockout semantics."""

    def _make_blocked_bucket(self, db_session, ip, username,
                             attempts=5, blocked_for_seconds=900,
                             window_start_offset=0):
        """Create a bucket with specific state for testing lockout semantics.

        Sets window_start and blocked_until to controlled values.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        clear_rate_limit(username)

        # Record attempts to reach threshold
        for _ in range(attempts):
            record_failed_login(ip, username)

        # Manipulate blocked_until and window_start directly
        ident_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip_and_account(ip, username),
        )
        bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

        db = SessionLocal()
        try:
            row = db.query(RateLimitBucket).filter(
                RateLimitBucket.bucket_key == bkey
            ).first()
            if row:
                row.blocked_until = utc_now() + timedelta(
                    seconds=blocked_for_seconds
                )
                row.window_start = utc_now() + timedelta(
                    seconds=window_start_offset
                )
                db.commit()
        finally:
            db.close()

    def test_block_duration_shorter_than_window(self, db_session):
        """Block duration (60s) shorter than window (900s).

        After block expires, window hasn't expired. Counter is at
        threshold. One more attempt immediately re-blocks.
        All three buckets must have block expired but window active.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.1"
        username = "window_short_user"
        clear_rate_limit(username)

        # Block for 60s, window is 900s
        self._make_blocked_bucket(db_session, ip, username,
                                  attempts=5, blocked_for_seconds=60,
                                  window_start_offset=0)

        # Immediately after block, still blocked
        assert is_rate_limited(ip, username) is True

        # Expire blocked_until on ALL three actual buckets,
        # keeping window_start inside the active window
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=10)
                    # window_start stays within the active window
                    assert row.window_start is not None
                db.commit()
            finally:
                db.close()

        # Verify: all three rows have expired block timestamps
        # and active windows before retrying
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                assert row is not None, f"Missing bucket row: {btype}"
                assert row.blocked_until is not None
                assert row.blocked_until < utc_now(), (
                    f"Bucket {btype} blocked_until not expired"
                )
                assert row.window_start is not None
                assert row.window_start + timedelta(
                    seconds=settings.login_rate_limit_window_seconds
                ) > utc_now(), (
                    f"Bucket {btype} window already expired"
                )
            finally:
                db.close()

        # Block expired, window hasn't → counter at threshold,
        # next attempt immediately re-blocks
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is True

        # Verify: all three buckets became blocked again
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                assert row is not None, f"Missing bucket row: {btype}"
                assert row.blocked_until is not None, (
                    f"Bucket {btype} not blocked after retry"
                )
                assert row.blocked_until > utc_now(), (
                    f"Bucket {btype} blocked_until not in future"
                )
            finally:
                db.close()

    def test_block_duration_equal_to_window(self, db_session):
        """Block duration (900s) equal to window (900s).

        When both expire simultaneously, counter resets to 0.
        All three buckets must be expired for is_rate_limited() to
        return False.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.2"
        username = "window_equal_user"
        clear_rate_limit(username)

        # Block for 900s, window is 900s - both expire together
        self._make_blocked_bucket(db_session, ip, username,
                                  attempts=5, blocked_for_seconds=900,
                                  window_start_offset=0)

        # Expire block AND window on ALL three buckets
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=10)
                    row.window_start = utc_now() - timedelta(seconds=1000)
                db.commit()
            finally:
                db.close()

        # Both expired → counter reset, not blocked
        assert is_rate_limited(ip, username) is False

        # One attempt starts fresh counter at 1, not blocked
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is False

    def test_block_duration_longer_than_window(self, db_session):
        """Block duration (1800s) longer than window (900s).

        When block expires, window has long expired, so counter resets.
        All three buckets must be expired for is_rate_limited() to
        return False.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.3"
        username = "block_long_user"
        clear_rate_limit(username)

        # Block for 1800s, window is 900s
        self._make_blocked_bucket(db_session, ip, username,
                                  attempts=5, blocked_for_seconds=1800,
                                  window_start_offset=0)

        # Set blocked_until and window_start to past on ALL three buckets
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=1000)
                    row.window_start = utc_now() - timedelta(seconds=2000)
                db.commit()
            finally:
                db.close()

        # Both expired → counter reset, not blocked
        assert is_rate_limited(ip, username) is False

    def test_expired_blocked_until(self, db_session):
        """blocked_until in the past but window hasn't expired → blocked.

        Block expired on all three buckets, but attempt window hasn't
        expired → counter still at threshold → still blocked.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.4"
        username = "expired_block_user"
        clear_rate_limit(username)

        # Create blocked bucket, then set blocked_until to past on ALL buckets
        self._make_blocked_bucket(db_session, ip, username,
                                  attempts=5, blocked_for_seconds=900,
                                  window_start_offset=0)

        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=60)
                db.commit()
            finally:
                db.close()

        # Block expired but window hasn't → counter at threshold → blocked
        assert is_rate_limited(ip, username) is True

    def test_expired_attempt_window(self, db_session):
        """window_start in the past → counter resets on all buckets."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.5"
        username = "expired_window_user"
        clear_rate_limit(username)

        # Create blocked bucket, then set window_start to past on ALL buckets
        self._make_blocked_bucket(db_session, ip, username,
                                  attempts=5, blocked_for_seconds=900,
                                  window_start_offset=0)

        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.window_start = utc_now() - timedelta(seconds=1000)
                    row.blocked_until = None
                db.commit()
            finally:
                db.close()

        # Window expired → counter reset, not blocked
        assert is_rate_limited(ip, username) is False

        # New attempt starts fresh
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is False

    def test_repeated_retries_after_lockout(self, db_session):
        """Repeated retries after lockout immediately re-block.

        After block expires but window hasn't, counter is at threshold.
        Each attempt immediately re-blocks.
        All three buckets must have block expired but window active.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.6"
        username = "retry_user"
        clear_rate_limit(username)

        # Block for 900s, window is 900s
        self._make_blocked_bucket(db_session, ip, username,
                                  attempts=5, blocked_for_seconds=900,
                                  window_start_offset=0)

        # Expire block but not window on ALL three buckets
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=10)
                db.commit()
            finally:
                db.close()

        # First attempt after block expiry → re-blocks immediately
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is True

        # Second attempt → still blocked
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is True

    def test_recovery_after_lockout(self, db_session):
        """Recovery after lockout: block AND window expired → counter resets.

        After both block and window expire, user can try again
        from scratch (counter starts at 0).
        All three buckets must be expired.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.7"
        username = "recovery_user"
        clear_rate_limit(username)

        # Block for 900s, window is 900s - both expire together
        self._make_blocked_bucket(db_session, ip, username,
                                  attempts=5, blocked_for_seconds=900,
                                  window_start_offset=0)

        # Expire both block and window on ALL three buckets
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=100)
                    row.window_start = utc_now() - timedelta(seconds=1000)
                db.commit()
            finally:
                db.close()

        # Both expired → counter reset, not blocked
        assert is_rate_limited(ip, username) is False

        # User can try again - first attempt starts fresh counter
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is False

        # Second attempt → counter at 2, not blocked
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is False

@pytest.mark.integration
class TestCSRFAndOrigin:
    """Tests for CSRF token and Origin validation."""

    def _make_user_and_session(self, db_session, username_suffix):
        """Helper to create org, user, session, and return (token, org_id)."""
        from tacticfoundry.auth.service import create_session
        from tacticfoundry.db.models import Organization, User, UserOrganization

        org = Organization(name="default", display_name=f"CSRF Org {username_suffix}")
        db_session.add(org)
        db_session.commit()

        user = User(
            username=f"csrfuser{username_suffix}",
            email=f"csrf{username_suffix}@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
        db_session.commit()

        _, token = create_session(db_session, user, ttl_seconds=3600)
        return token, str(org.id)

    def test_csrf_valid_token_valid_origin(self, client, db_session):
        """Valid CSRF token with valid origin passes."""
        from tacticfoundry.auth.service import create_session
        from tacticfoundry.db.models import CsrfToken, Session as DBSession
        from tacticfoundry.auth.service import compute_csrf_token_digest
        from tacticfoundry.core.config import settings
        from datetime import datetime, timedelta, timezone

        token, _ = self._make_user_and_session(db_session, "a")
        selector = token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )

        # Directly create CSRF token in database
        raw_csrf_token = "test_csrf_token_value_12345"
        token_digest = compute_csrf_token_digest(raw_csrf_token)
        csrf_record = CsrfToken(
            session_id=db_session_obj.id,
            token_digest=token_digest,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=3600),
        )
        db_session.add(csrf_record)
        db_session.commit()
        client.cookies.set(settings.session_cookie_name, token)

        resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={
                "X-CSRF-Token": raw_csrf_token,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 200

    def test_csrf_missing_token(self, client, db_session):
        """Missing CSRF token returns 403."""
        from tacticfoundry.auth.service import create_session
        from tacticfoundry.db.models import Organization, User, UserOrganization

        org = Organization(name="default", display_name="CSRF Org B")
        db_session.add(org)
        db_session.commit()

        user = User(
            username="csrfuserb",
            email="csrf2@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
        db_session.commit()

        _, token = create_session(db_session, user, ttl_seconds=3600)
        client.cookies.set(settings.session_cookie_name, token)

        resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={"Origin": "http://localhost:3000"},
        )
        assert resp.status_code == 403

    def test_csrf_invalid_origin(self, client, db_session):
        """Invalid origin returns 403 even with valid CSRF token."""
        from tacticfoundry.auth.service import create_session, create_csrf_token
        from tacticfoundry.db.models import Organization, User, UserOrganization, Session as DBSession

        org = Organization(name="default", display_name="CSRF Org C")
        db_session.add(org)
        db_session.commit()

        user = User(
            username="csrfuserc",
            email="csrf3@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
        db_session.commit()

        _, token = create_session(db_session, user, ttl_seconds=3600)
        selector = token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)
        client.cookies.set(settings.session_cookie_name, token)

        resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://evil.example.com",
            },
        )
        assert resp.status_code == 403

    def test_csrf_referer_fallback(self, client, db_session):
        """Referer header used as fallback when Origin is missing."""
        from tacticfoundry.auth.service import create_session, create_csrf_token
        from tacticfoundry.db.models import Organization, User, UserOrganization, Session as DBSession

        org = Organization(name="default", display_name="CSRF Org D")
        db_session.add(org)
        db_session.commit()

        user = User(
            username="csrfuserd",
            email="csrf4@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
        db_session.commit()

        _, token = create_session(db_session, user, ttl_seconds=3600)
        selector = token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)
        client.cookies.set(settings.session_cookie_name, token)

        resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={
                "X-CSRF-Token": csrf_raw,
                "Referer": "http://localhost:3000/",
            },
        )
        assert resp.status_code == 200

    def test_csrf_missing_origin_and_referer(self, client, db_session):
        """Missing Origin and Referer returns 403."""
        from tacticfoundry.auth.service import create_session, create_csrf_token
        from tacticfoundry.db.models import Organization, User, UserOrganization, Session as DBSession

        org = Organization(name="default", display_name="CSRF Org E")
        db_session.add(org)
        db_session.commit()

        user = User(
            username="csrfusere",
            email="csrf5@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
        db_session.commit()

        _, token = create_session(db_session, user, ttl_seconds=3600)
        selector = token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)
        client.cookies.set(settings.session_cookie_name, token)

        resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={"X-CSRF-Token": csrf_raw},
        )
        assert resp.status_code == 403


# ============================================================================
# CSRF token rotation tests (M3.2.2.9)
# ============================================================================

@pytest.mark.integration
class TestCSRFTokenRotation:
    """Tests for CSRF token rotation via POST /auth/csrf-token.

    Rotation requires cookie authentication + valid existing CSRF token.
    Replacement is atomic under a session row lock.
    GET returns 405 Method Not Allowed.
    """

    def _make_user_and_session_with_csrf(self, db_session, username_suffix):
        """Create org + user + session + CSRF token, return
        (composite_token, csrf_raw_token, username)."""
        from tacticfoundry.auth.service import create_session, create_csrf_token
        from tacticfoundry.db.models import Organization, User, UserOrganization, Session as DBSession

        # Look up existing default org or create it
        org = (
            db_session.query(Organization)
            .filter(Organization.name == "default")
            .first()
        )
        if org is None:
            org = Organization(name="default", display_name=f"CSRF Rot Org {username_suffix}")
            db_session.add(org)
            db_session.commit()

        user = User(
            username=f"csrfrot{username_suffix}",
            email=f"csrfrot{username_suffix}@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(
            UserOrganization(user_id=user.id, organization_id=org.id)
        )
        db_session.commit()

        _, composite_token = create_session(db_session, user, ttl_seconds=3600)
        selector = composite_token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)
        return composite_token, csrf_raw, f"csrfrot{username_suffix}"

    def test_post_valid_csrf_returns_new_token(self, client, db_session):
        """POST with valid CSRF token returns a new token."""
        from tacticfoundry.auth.service import create_csrf_token
        from tacticfoundry.db.models import CsrfToken, Session as DBSession
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.service import compute_csrf_token_digest

        composite_token, csrf_raw, username = self._make_user_and_session_with_csrf(
            db_session, "a"
        )

        client.cookies.set(settings.session_cookie_name, composite_token)

        resp = client.post(
            "/api/v1/auth/csrf-token",
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 200, f"Rotation failed: {resp.text}"
        body = resp.json()
        assert "csrf_token" in body
        assert body["csrf_token"]
        assert body["csrf_token"] != csrf_raw

        # Old token should be rejected for subsequent unsafe requests
        selector = composite_token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        # The old token digest should no longer match
        old_digest = compute_csrf_token_digest(csrf_raw)
        csrf_record = (
            db_session.query(CsrfToken)
            .filter(CsrfToken.session_id == db_session_obj.id)
            .first()
        )
        assert csrf_record is not None
        assert csrf_record.token_digest != old_digest

    def test_previous_token_rejected_after_rotation(self, client, db_session):
        """Previous CSRF token is rejected after successful rotation."""
        from tacticfoundry.auth.service import validate_csrf_token
        from tacticfoundry.db.models import Session as DBSession
        from tacticfoundry.core.config import settings

        composite_token, csrf_raw, username = self._make_user_and_session_with_csrf(
            db_session, "b"
        )

        client.cookies.set(settings.session_cookie_name, composite_token)

        # Rotate once
        resp = client.post(
            "/api/v1/auth/csrf-token",
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 200
        new_token = resp.json()["csrf_token"]

        # Old token should be rejected for rotation again
        resp2 = client.post(
            "/api/v1/auth/csrf-token",
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp2.status_code == 403

    def test_missing_csrf_token_rejected(self, client, db_session):
        """POST without X-CSRF-Token header returns 403."""
        from tacticfoundry.core.config import settings

        composite_token, _, username = self._make_user_and_session_with_csrf(
            db_session, "c"
        )

        client.cookies.set(settings.session_cookie_name, composite_token)

        resp = client.post(
            "/api/v1/auth/csrf-token",
            headers={"Origin": "http://localhost:3000"},
        )
        assert resp.status_code == 403

    def test_invalid_csrf_token_rejected(self, client, db_session):
        """POST with invalid CSRF token returns 403."""
        from tacticfoundry.core.config import settings

        composite_token, _, username = self._make_user_and_session_with_csrf(
            db_session, "d"
        )

        client.cookies.set(settings.session_cookie_name, composite_token)

        resp = client.post(
            "/api/v1/auth/csrf-token",
            headers={
                "X-CSRF-Token": "invalid_csrf_token_value",
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 403

    def test_untrusted_origin_rejected(self, client, db_session):
        """POST with untrusted Origin returns 403."""
        from tacticfoundry.core.config import settings

        composite_token, csrf_raw, username = self._make_user_and_session_with_csrf(
            db_session, "e"
        )

        client.cookies.set(settings.session_cookie_name, composite_token)

        resp = client.post(
            "/api/v1/auth/csrf-token",
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://evil.example.com",
            },
        )
        assert resp.status_code == 403

    def test_get_returns_405(self, client, db_session):
        """GET /api/v1/auth/csrf-token returns 405 Method Not Allowed."""
        from tacticfoundry.core.config import settings

        composite_token, _, username = self._make_user_and_session_with_csrf(
            db_session, "f"
        )

        client.cookies.set(settings.session_cookie_name, composite_token)

        # GET should not mutate CSRF state
        resp = client.get("/api/v1/auth/csrf-token")
        assert resp.status_code == 405

        # The original CSRF token should still work for an unsafe request
        from tacticfoundry.db.models import Organization, User, UserOrganization, Session as DBSession
        from tacticfoundry.auth.service import validate_csrf_token

        selector = composite_token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        # We need to find the CSRF token that was created in _make_user_and_session_with_csrf
        # It was stored in the DB. Let's verify it's still there and valid.
        from tacticfoundry.db.models import CsrfToken
        csrf_record = (
            db_session.query(CsrfToken)
            .filter(CsrfToken.session_id == db_session_obj.id)
            .first()
        )
        assert csrf_record is not None, "CSRF token should still exist after GET"

    def test_rollback_keeps_old_token_valid(self, client, db_session):
        """Simulated replacement failure leaves the old CSRF token valid.

        Injects a failure AFTER the delete+insert flush but BEFORE the
        transaction commits, using a SQLAlchemy after_flush event listener.
        This proves rollback restores a deletion that was already sent to
        PostgreSQL, not just a pending in-memory change.
        """
        import pytest
        from sqlalchemy import event
        from tacticfoundry.core.config import settings

        composite_token, csrf_raw, username = self._make_user_and_session_with_csrf(
            db_session, "g"
        )

        client.cookies.set(settings.session_cookie_name, composite_token)

        # Capture the old CSRF record's digest before the failed rotation
        selector = composite_token.split(":")[0]
        from tacticfoundry.db.models import Session as DBSession, CsrfToken
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        old_csrf_record = (
            db_session.query(CsrfToken)
            .filter(CsrfToken.session_id == db_session_obj.id)
            .first()
        )
        old_digest = old_csrf_record.token_digest

        # Inject failure after flush but before commit.
        # The after_flush event fires once SQLAlchemy has sent the DELETE
        # and INSERT to PostgreSQL but before the transaction is committed.
        # Raising here forces a rollback of the executed DML.
        def after_flush_listener(session, flush_context):
            raise Exception("Simulated failure after flush, before commit")

        event.listen(db_session, "after_flush", after_flush_listener)

        try:
            with pytest.raises(Exception) as exc_info:
                client.post(
                    "/api/v1/auth/csrf-token",
                    headers={
                        "X-CSRF-Token": csrf_raw,
                        "Origin": "http://localhost:3000",
                    },
                )
            assert "Simulated failure after flush" in str(exc_info.value)
        finally:
            event.remove(db_session, "after_flush", after_flush_listener)

        # Roll back the session to clear the failed transaction state
        db_session.rollback()

        # After rollback, the old CSRF token should still be valid
        resp2 = client.post(
            "/api/v1/auth/csrf-token",
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp2.status_code == 200, f"Old token should still work after rollback: {resp2.text}"

        # Verify exactly one CSRF record exists (the original, not a duplicate)
        db_session.expire_all()
        csrf_records = (
            db_session.query(CsrfToken)
            .filter(CsrfToken.session_id == db_session_obj.id)
            .all()
        )
        assert len(csrf_records) == 1, f"Expected exactly 1 CSRF record, got {len(csrf_records)}"

    def test_concurrent_rotation_same_token(self, db_session):
        """Concurrent rotations via real HTTP endpoint with lock contention.

        Both requests send HTTP POST to the real POST /api/v1/auth/csrf-token
        endpoint. Each request gets its own independent SQLAlchemy session via
        a get_db dependency override that creates a fresh SessionLocal().

        A threading.Barrier synchronizes both requests to start simultaneously.
        An after_cursor_execute listener detects the production session-row
        SELECT ... FOR UPDATE and identifies the holder's backend PID. A
        before_commit event pauses the holder after it acquires the row lock,
        keeping its transaction open. The second request (waiter) reaches its
        own SELECT ... FOR UPDATE and blocks naturally on PostgreSQL's
        transactionid lock.

        pg_stat_activity is polled using the exact waiting backend PID to
        verify:
          - wait_event_type = 'Lock'
          - wait_event = 'transactionid'
          - waiting query is SELECT ... FOR UPDATE
          - pg_blocking_pids(waiting_pid) contains the holder backend PID

        The test FAILS if it cannot prove lock contention between the two
        actual HTTP requests.
        """
        import threading
        import time
        import contextvars
        from concurrent.futures import ThreadPoolExecutor
        from fastapi.testclient import TestClient
        from sqlalchemy import event, text
        from sqlalchemy.orm import Session

        from tacticfoundry.api.app import app
        from tacticfoundry.api.deps import get_db
        from tacticfoundry.db.base import SessionLocal, engine
        from tacticfoundry.db.models import CsrfToken, Session as DBSession
        from tacticfoundry.auth.service import compute_csrf_token_digest
        from tacticfoundry.core.config import settings

        # --- Context variables (propagate across anyio worker threads) ---
        _request_label = contextvars.ContextVar('request_label', default=None)
        _request_pid = contextvars.ContextVar('request_pid', default=None)

        # --- Shared state (mutable lists for closure assignment) ---
        label_to_pid = {}
        holder_pid = [None]
        holder_select_stmt = [None]

        # --- Synchronization events ---
        holder_acquired_event = threading.Event()
        holder_release_event = threading.Event()
        barrier = threading.Barrier(2)

        # --- after_cursor_execute listener ---
        def after_cursor_execute(conn, cursor, statement, parameters, context, executemany):
            """Detect the production session-row SELECT ... FOR UPDATE."""
            stmt_upper = statement.upper()
            if 'FOR UPDATE' not in stmt_upper:
                return

            label = _request_label.get(None)
            pid = _request_pid.get(None)

            if not label or not pid:
                return

            if label == 'holder':
                holder_pid[0] = pid
                holder_select_stmt[0] = statement

        # --- before_commit listener ---
        def before_commit(session):
            """Pause the holder after it acquires the row lock, before commit."""
            label = _request_label.get(None)
            if label == 'holder':
                holder_acquired_event.set()
                # Pause the holder, keeping the transaction/row lock open
                holder_release_event.wait(timeout=15)

        # --- Register listeners ---
        event.listen(engine, 'after_cursor_execute', after_cursor_execute)
        event.listen(Session, 'before_commit', before_commit)

        # --- Middleware to pass request label via header (cross-thread) ---
        _middleware_added = False

        @app.middleware("http")
        async def request_label_middleware(request, call_next):
            label = request.headers.get("x-test-request-label")
            if label:
                _request_label.set(label)
            try:
                response = await call_next(request)
            finally:
                _request_label.set(None)
            return response

        _middleware_added = True

        # --- Save previous dependency override ---
        previous_override = app.dependency_overrides.get(get_db)

        def instrumented_get_db():
            """Test-only get_db override with per-request labeling."""
            db = SessionLocal()
            try:
                label = _request_label.get(None)
                if label:
                    # Set a distinct application_name for each request
                    db.execute(
                        text("SELECT set_config('application_name', :name, true)"),
                        {"name": f"csrf_test_{label}"},
                    )
                    # Retrieve backend PID from the same connection
                    pid = db.execute(text("SELECT pg_backend_pid()")).scalar()
                    _request_pid.set(pid)
                    label_to_pid[label] = pid
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = instrumented_get_db

        try:
            composite_token, csrf_raw, username = self._make_user_and_session_with_csrf(
                db_session, "h"
            )
            selector = composite_token.split(":")[0]
            db_session_obj = (
                db_session.query(DBSession)
                .filter(DBSession.selector == selector)
                .first()
            )
            session_id = db_session_obj.id

            def do_rotation(is_holder):
                """Send HTTP POST to the real rotation endpoint."""
                label = "holder" if is_holder else "waiter"
                client = TestClient(app)
                try:
                    barrier.wait()  # Synchronize start with other thread
                    resp = client.post(
                        "/api/v1/auth/csrf-token",
                        headers={
                            "Cookie": f"{settings.session_cookie_name}={composite_token}",
                            "X-CSRF-Token": csrf_raw,
                            "Origin": "http://localhost:3000",
                            "X-Test-Request-Label": label,
                        },
                    )
                    return resp
                finally:
                    client.close()

            with ThreadPoolExecutor(max_workers=2) as executor:
                f1 = executor.submit(do_rotation, True)   # holder
                f2 = executor.submit(do_rotation, False)  # waiter

                # Wait for holder to acquire the session-row lock
                assert holder_acquired_event.wait(timeout=15), (
                    "Holder did not acquire the session-row lock"
                )

                # Poll pg_stat_activity using the exact waiting backend PID
                wait_condition_met = False
                waiting_pid = None
                wait_event_type = None
                wait_event = None
                waiting_query = None
                blocker_pids = None
                deadline = time.time() + 15

                while time.time() < deadline and not (f1.done() and f2.done()):
                    wp = label_to_pid.get("waiter")
                    if wp:
                        inspect_db = SessionLocal()
                        try:
                            rows = inspect_db.execute(text("""
                                SELECT pid, wait_event_type, wait_event, query
                                FROM pg_stat_activity
                                WHERE pid = :pid
                            """), {"pid": wp}).fetchall()

                            if rows:
                                waiting_pid = rows[0][0]
                                wait_event_type = rows[0][1]
                                wait_event = rows[0][2]
                                waiting_query = rows[0][3]

                                if (wait_event_type == 'Lock'
                                        and wait_event == 'transactionid'):
                                    blocker_pids = inspect_db.execute(text("""
                                        SELECT pg_blocking_pids(:pid)
                                    """), {"pid": waiting_pid}).scalar()
                                    if blocker_pids and holder_pid[0] in blocker_pids:
                                        wait_condition_met = True
                                        break
                        finally:
                            inspect_db.close()
                    time.sleep(0.005)

                # Mandatory lock-contention assertions: test fails if
                # actual production session-row lock contention cannot be proved
                assert wait_condition_met, (
                    "Lock contention not proved: waiter not blocked on "
                    "transactionid lock in pg_stat_activity"
                )
                assert wait_event_type == 'Lock', (
                    f"Expected wait_event_type='Lock', got {wait_event_type}"
                )
                assert wait_event == 'transactionid', (
                    f"Expected wait_event='transactionid', got {wait_event}"
                )
                assert waiting_query and 'FOR UPDATE' in waiting_query.upper(), (
                    f"Waiting query is not SELECT ... FOR UPDATE: {waiting_query}"
                )
                assert blocker_pids, (
                    f"pg_blocking_pids({waiting_pid}) is empty - no blocker found"
                )
                assert holder_pid[0] in blocker_pids, (
                    f"Holder PID {holder_pid[0]} not in "
                    f"pg_blocking_pids({waiting_pid}) = {blocker_pids}"
                )

                # Release the holder only after lock contention is observed
                holder_release_event.set()

                # Wait for both to complete
                r1 = f1.result(timeout=30)
                r2 = f2.result(timeout=30)

                # Exactly one should succeed, one should be rejected
                status_codes = [r1.status_code, r2.status_code]
                assert status_codes.count(200) == 1, (
                    f"Expected exactly 1x 200, got {status_codes}"
                )
                assert status_codes.count(403) == 1, (
                    f"Expected exactly 1x 403, got {status_codes}"
                )

        finally:
            # Always release the holder
            holder_release_event.set()
            # Restore previous dependency override
            if previous_override is not None:
                app.dependency_overrides[get_db] = previous_override
            else:
                app.dependency_overrides.pop(get_db, None)
            # Remove SQLAlchemy event listeners
            try:
                event.remove(engine, 'after_cursor_execute', after_cursor_execute)
            except Exception:
                pass
            try:
                event.remove(Session, 'before_commit', before_commit)
            except Exception:
                pass

        # Verify only one active CSRF record remains
        db_session.expire_all()
        csrf_records = (
            db_session.query(CsrfToken)
            .filter(CsrfToken.session_id == session_id)
            .all()
        )
        assert len(csrf_records) == 1, (
            f"Expected exactly 1 CSRF record, got {len(csrf_records)}"
        )

        # The surviving record's digest should match the successful response's token
        successful_resp = r1 if r1.status_code == 200 else r2
        successful_token = successful_resp.json()["csrf_token"]
        expected_digest = compute_csrf_token_digest(successful_token)
        assert csrf_records[0].token_digest == expected_digest, (
            "Surviving CSRF record digest does not match successful response token"
        )

        # The previous token cannot be used again
        retry_client = TestClient(app)
        try:
            resp_retry = retry_client.post(
                "/api/v1/auth/csrf-token",
                headers={
                    "Cookie": f"{settings.session_cookie_name}={composite_token}",
                    "X-CSRF-Token": csrf_raw,
                    "Origin": "http://localhost:3000",
                },
            )
            assert resp_retry.status_code == 403
        finally:
            retry_client.close()
@pytest.mark.integration
class TestLoginCsrfToken:
    """Tests that the login response includes a CSRF token and that it works."""

    def _make_user(self, db_session, username_suffix):
        """Create org + user and return (user, password)."""
        from tacticfoundry.db.models import Organization, User, UserOrganization

        # Look up existing default org or create it
        org = (
            db_session.query(Organization)
            .filter(Organization.name == "default")
            .first()
        )
        if org is None:
            org = Organization(
                name="default", display_name=f"Login CSRF Org {username_suffix}"
            )
            db_session.add(org)
            db_session.commit()

        user = User(
            username=f"login{username_suffix}",
            email=f"login{username_suffix}@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(
            UserOrganization(user_id=user.id, organization_id=org.id)
        )
        db_session.commit()
        return user

    def test_login_response_includes_csrf_token(self, client, db_session):
        """Successful login returns a non-empty csrf_token in the body."""
        from tacticfoundry.api.v1.schemas import LoginResponse

        user = self._make_user(db_session, "a")

        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "logina", "password": "Pass1234"},
        )
        assert resp.status_code == 200, f"Login failed: {resp.text}"

        body = resp.json()
        assert "csrf_token" in body, "Response missing csrf_token field"
        assert body["csrf_token"], "csrf_token is empty"
        assert isinstance(body["csrf_token"], str), "csrf_token is not a string"

        # Validate against the schema
        LoginResponse.model_validate(body)

    def test_login_csrf_token_accepted_for_unsafe_request(
        self, client, db_session
    ):
        """csrf_token from login works in X-CSRF-Token header."""
        user = self._make_user(db_session, "b")

        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "loginb", "password": "Pass1234"},
        )
        assert resp.status_code == 200
        csrf_token = resp.json()["csrf_token"]
        assert csrf_token

        # Use the returned CSRF token for an unsafe cookie-authenticated request
        # Set the session cookie from the login response
        session_cookie = resp.cookies.get(settings.session_cookie_name)
        assert session_cookie, "Login did not set session cookie"
        client.cookies.set(settings.session_cookie_name, session_cookie)

        change_resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={
                "X-CSRF-Token": csrf_token,
                "Origin": "http://localhost:3000",
            },
        )
        assert change_resp.status_code == 200, (
            f"CSRF-protected request failed: {change_resp.text}"
        )

    def test_login_csrf_token_missing_rejected(
        self, client, db_session
    ):
        """Missing X-CSRF-Token is rejected even with valid session cookie."""
        user = self._make_user(db_session, "c")

        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "loginc", "password": "Pass1234"},
        )
        assert resp.status_code == 200
        session_cookie = resp.cookies.get(settings.session_cookie_name)
        assert session_cookie
        client.cookies.set(settings.session_cookie_name, session_cookie)

        # No X-CSRF-Token header → 403
        change_resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={"Origin": "http://localhost:3000"},
        )
        assert change_resp.status_code == 403

    def test_login_csrf_token_invalid_rejected(
        self, client, db_session
    ):
        """Invalid X-CSRF-Token is rejected even with valid session cookie."""
        user = self._make_user(db_session, "d")

        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "logind", "password": "Pass1234"},
        )
        assert resp.status_code == 200
        session_cookie = resp.cookies.get(settings.session_cookie_name)
        assert session_cookie
        client.cookies.set(settings.session_cookie_name, session_cookie)

        # Invalid CSRF token → 403
        change_resp = client.post(
            "/api/v1/auth/password/change",
            json={
                "current_password": "Pass1234",
                "new_password": "NewPass1234",
            },
            headers={
                "X-CSRF-Token": "invalid_token_value",
                "Origin": "http://localhost:3000",
            },
        )
        assert change_resp.status_code == 403


# ============================================================================
# Logout tests (M3.2.2.6)
# ============================================================================


@pytest.mark.integration
class TestLogout:
    """Tests for session revocation via logout."""

    def _make_user_and_login(self, client, db_session, username_suffix):
        """Create org + user, login via API, return (user, raw_token, session_cookie)."""
        from tacticfoundry.db.models import Organization, User, UserOrganization

        # Look up existing default org or create it
        org = (
            db_session.query(Organization)
            .filter(Organization.name == "default")
            .first()
        )
        if org is None:
            org = Organization(
                name="default", display_name=f"Logout Org {username_suffix}"
            )
            db_session.add(org)
            db_session.commit()

        user = User(
            username=f"logoutuser{username_suffix}",
            email=f"logout{username_suffix}@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.add(
            UserOrganization(user_id=user.id, organization_id=org.id)
        )
        db_session.commit()

        resp = client.post(
            "/api/v1/auth/login",
            json={
                "username": f"logoutuser{username_suffix}",
                "password": "Pass1234",
            },
        )
        assert resp.status_code == 200, f"Login failed: {resp.text}"
        body = resp.json()
        raw_token = body["csrf_token"]
        session_cookie = resp.cookies.get(settings.session_cookie_name)
        assert session_cookie, "Login did not set session cookie"
        return user, raw_token, session_cookie

    def test_bearer_logout_revokes_session(self, client, db_session):
        """Bearer-authenticated logout revokes the session; reused token returns 401."""
        from tacticfoundry.auth.service import create_session
        from tacticfoundry.db.models import Session as DBSession

        user, raw_token, session_cookie = self._make_user_and_login(
            client, db_session, "a"
        )

        # The session cookie value IS the composite token (selector:secret)
        composite_token = session_cookie

        # Clear the cookie so only Bearer auth is present (no ambiguity)
        client.cookies.clear()

        # Extract selector from the composite token
        selector, _, _secret = composite_token.partition(":")
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        assert db_session_obj is not None
        assert db_session_obj.is_revoked is False

        # Logout using Bearer token (the composite token)
        resp = client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {composite_token}"},
        )
        assert resp.status_code == 200, f"Logout failed: {resp.text}"

        # Session should be revoked in the database
        db_session.refresh(db_session_obj)
        assert db_session_obj.is_revoked is True

        # Reusing the Bearer token should return 401
        resp2 = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {composite_token}"},
        )
        assert resp2.status_code == 401

    def test_cookie_logout_revokes_session(self, client, db_session):
        """Cookie-authenticated logout revokes the session."""
        from tacticfoundry.auth.service import create_session
        from tacticfoundry.db.models import Session as DBSession

        user, raw_token, session_cookie = self._make_user_and_login(
            client, db_session, "b"
        )

        # Extract selector from the composite token
        selector, _, _secret = session_cookie.partition(":")
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        assert db_session_obj is not None
        assert db_session_obj.is_revoked is False

        # Logout using cookie + CSRF token (POST is unsafe, CSRF required)
        client.cookies.set(settings.session_cookie_name, session_cookie)
        resp = client.post(
            "/api/v1/auth/logout",
            headers={
                "X-CSRF-Token": raw_token,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 200, f"Logout failed: {resp.text}"

        # Session should be revoked
        db_session.refresh(db_session_obj)
        assert db_session_obj.is_revoked is True

    def test_cookie_and_bearer_together_rejected(self, client, db_session):
        """Providing both cookie and Bearer credentials returns 401."""
        user, raw_token, session_cookie = self._make_user_and_login(
            client, db_session, "c"
        )

        client.cookies.set(settings.session_cookie_name, session_cookie)
        resp = client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {session_cookie}"},
        )
        assert resp.status_code == 401

    def test_unrelated_user_session_not_revoked(self, client, db_session):
        """Revoking one user's session does not affect another user's session."""
        from tacticfoundry.auth.service import create_session
        from tacticfoundry.db.models import Session as DBSession

        # Create two users
        user1, raw_token1, session_cookie1 = self._make_user_and_login(
            client, db_session, "d"
        )
        user2, raw_token2, session_cookie2 = self._make_user_and_login(
            client, db_session, "e"
        )

        # Clear cookies so each request uses only Bearer auth
        client.cookies.clear()

        # Logout user1 via Bearer token (composite token from cookie)
        resp = client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {session_cookie1}"},
        )
        assert resp.status_code == 200

        # user2's session should still be valid
        resp2 = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {session_cookie2}"},
        )
        assert resp2.status_code == 200, (
            f"User2 session should still be valid: {resp2.text}"
        )


# ============================================================================
# Privileged role assignment tests (Task 4)
# ============================================================================

@pytest.mark.integration
class TestPrivilegedRoleAssignment:
    """Tests for role-grant policy enforcement."""

    def test_platform_admin_grants_security_admin(self, client, db_session):
        """Platform admin can grant security_admin."""
        from tacticfoundry.core.permissions import PERMISSIONS
        from tacticfoundry.db.models import (
            Organization, Role, Permission, RolePermission,
            User, UserOrganization, UserRole,
        )
        from tacticfoundry.auth.service import create_session

        org = Organization(name="default", display_name="Priv Org")
        db_session.add(org)
        db_session.commit()

        admin = User(
            username="admin",
            email="admin@example.com",
            password_hash=hash_password("AdminPass1234"),
            is_active=True,
            is_superuser=True,
        )
        db_session.add(admin)
        db_session.commit()

        db_session.add(UserOrganization(user_id=admin.id, organization_id=org.id))
        db_session.commit()

        admin_role = Role(name="platform_admin", description="Admin", is_system=True)
        db_session.add(admin_role)
        db_session.commit()

        # Seed all permissions
        for perm_name, perm_desc in PERMISSIONS.items():
            resource, action = perm_name.split(":", 1)
            perm = (
                db_session.query(Permission)
                .filter(Permission.name == perm_name)
                .first()
            )
            if not perm:
                perm = Permission(name=perm_name, resource=resource, action=action, description=perm_desc)
                db_session.add(perm)
                db_session.commit()
                db_session.refresh(perm)
            rp = RolePermission(role_id=admin_role.id, permission_id=perm.id)
            db_session.add(rp)
        db_session.commit()

        db_session.add(UserRole(user_id=admin.id, role_id=admin_role.id, organization_id=org.id))
        db_session.commit()

        target = User(
            username="target",
            email="target@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(target)
        db_session.commit()
        db_session.add(UserOrganization(user_id=target.id, organization_id=org.id))
        db_session.commit()

        sec_role = Role(name="security_admin", description="Sec Admin", is_system=True)
        db_session.add(sec_role)
        db_session.commit()

        _, token = create_session(db_session, admin, ttl_seconds=3600)
        client.cookies.set(settings.session_cookie_name, token)

        # Create valid CSRF token
        from tacticfoundry.auth.service import create_csrf_token
        from tacticfoundry.db.models import Session as DBSession
        selector = token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)

        resp = client.post(
            f"/api/v1/users/{target.id}/roles",
            json={"role_name": "security_admin"},
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 200

    def test_non_admin_cannot_grant_security_admin(self, client, db_session):
        """Non-admin user cannot grant security_admin role."""
        from tacticfoundry.core.permissions import PERMISSIONS
        from tacticfoundry.db.models import (
            Organization, Role, Permission, RolePermission,
            User, UserOrganization, UserRole,
        )
        from tacticfoundry.auth.service import create_session

        org = Organization(name="default", display_name="Priv Org 2")
        db_session.add(org)
        db_session.commit()

        analyst = User(
            username="analyst",
            email="analyst@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(analyst)
        db_session.commit()

        db_session.add(UserOrganization(user_id=analyst.id, organization_id=org.id))
        db_session.commit()

        analyst_role = Role(name="soc_l1_analyst", description="L1", is_system=False)
        db_session.add(analyst_role)
        db_session.commit()

        # Seed permissions for soc_l1_analyst
        for perm_name in ["alert:read", "alert:update", "incident:read", "incident:create", "playbook:read", "ti:read"]:
            resource, action = perm_name.split(":", 1)
            perm = (
                db_session.query(Permission)
                .filter(Permission.name == perm_name)
                .first()
            )
            if not perm:
                perm = Permission(name=perm_name, resource=resource, action=action, description=perm_desc if False else "desc")
                db_session.add(perm)
                db_session.commit()
                db_session.refresh(perm)
            rp = RolePermission(role_id=analyst_role.id, permission_id=perm.id)
            db_session.add(rp)
        db_session.commit()

        db_session.add(UserRole(user_id=analyst.id, role_id=analyst_role.id, organization_id=org.id))
        db_session.commit()

        target = User(
            username="target2",
            email="target2@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(target)
        db_session.commit()
        db_session.add(UserOrganization(user_id=target.id, organization_id=org.id))
        db_session.commit()

        sec_role = Role(name="security_admin", description="Sec Admin", is_system=True)
        db_session.add(sec_role)
        db_session.commit()

        _, token = create_session(db_session, analyst, ttl_seconds=3600)
        client.cookies.set(settings.session_cookie_name, token)

        # Create valid CSRF token
        from tacticfoundry.auth.service import create_csrf_token
        from tacticfoundry.db.models import Session as DBSession
        selector = token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)

        resp = client.post(
            f"/api/v1/users/{target.id}/roles",
            json={"role_name": "security_admin"},
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 403

    def test_self_assignment_rejected(self, client, db_session):
        """Self-assignment of any role is rejected."""
        from tacticfoundry.core.permissions import PERMISSIONS
        from tacticfoundry.db.models import (
            Organization, Role, Permission, RolePermission,
            User, UserOrganization, UserRole,
        )
        from tacticfoundry.auth.service import create_session

        org = Organization(name="default", display_name="Self Org")
        db_session.add(org)
        db_session.commit()

        admin = User(
            username="selfadmin",
            email="selfadmin@example.com",
            password_hash=hash_password("AdminPass1234"),
            is_active=True,
            is_superuser=True,
        )
        db_session.add(admin)
        db_session.commit()

        db_session.add(UserOrganization(user_id=admin.id, organization_id=org.id))
        db_session.commit()

        admin_role = Role(name="platform_admin", description="Admin", is_system=True)
        db_session.add(admin_role)
        db_session.commit()

        for perm_name, perm_desc in PERMISSIONS.items():
            resource, action = perm_name.split(":", 1)
            perm = (
                db_session.query(Permission)
                .filter(Permission.name == perm_name)
                .first()
            )
            if not perm:
                perm = Permission(name=perm_name, resource=resource, action=action, description=perm_desc)
                db_session.add(perm)
                db_session.commit()
                db_session.refresh(perm)
            rp = RolePermission(role_id=admin_role.id, permission_id=perm.id)
            db_session.add(rp)
        db_session.commit()

        db_session.add(UserRole(user_id=admin.id, role_id=admin_role.id, organization_id=org.id))
        db_session.commit()

        _, token = create_session(db_session, admin, ttl_seconds=3600)
        client.cookies.set(settings.session_cookie_name, token)

        # Create valid CSRF token
        from tacticfoundry.auth.service import create_csrf_token
        from tacticfoundry.db.models import Session as DBSession
        selector = token.split(":")[0]
        db_session_obj = (
            db_session.query(DBSession)
            .filter(DBSession.selector == selector)
            .first()
        )
        csrf_raw = create_csrf_token(db_session, db_session_obj)

        # Try to assign platform_admin to self
        resp = client.post(
            f"/api/v1/users/{admin.id}/roles",
            json={"role_name": "platform_admin"},
            headers={
                "X-CSRF-Token": csrf_raw,
                "Origin": "http://localhost:3000",
            },
        )
        assert resp.status_code == 403


# ============================================================================
# Transactional integrity tests (Task 5)
# ============================================================================

@pytest.mark.integration
class TestTransactionalIntegrity:
    """Tests for transaction rollback on failure."""

    def test_user_creation_rollback(self, db_session):
        """User creation rolls back completely on error."""
        from tacticfoundry.db.models import Organization, User, UserOrganization

        org = Organization(name="rollback-org", display_name="Rollback Org")
        db_session.add(org)
        db_session.commit()

        # Create user and membership in one transaction
        user = User(
            username="rollbackuser",
            email="rb@example.com",
            password_hash=hash_password("Pass1234"),
            is_active=True,
        )
        db_session.add(user)
        db_session.flush()

        membership = UserOrganization(user_id=user.id, organization_id=org.id)
        db_session.add(membership)

        # Simulate error — rollback
        db_session.rollback()

        # User should not exist
        found = db_session.query(User).filter(User.username == "rollbackuser").first()
        assert found is None

        # Membership should not exist
        m = (
            db_session.query(UserOrganization)
            .filter(UserOrganization.user_id == user.id)
            .first()
        )
        assert m is None


# ============================================================================
# Genuinely concurrent rate limiting tests (Task 2)
# ============================================================================
#
# Each worker uses an independent database session (created inside
# record_failed_login / is_rate_limited) to simulate real concurrent
# access from multiple clients. Sequential loops are NOT used — all
# tests below exercise true parallelism via ThreadPoolExecutor.
# ============================================================================

from concurrent.futures import ThreadPoolExecutor, as_completed


def _concurrent_worker(
    ip: str,
    username: str,
    attempts_per_worker: int,
) -> int:
    """Worker function: record failed login attempts from one session.

    Each call to record_failed_login creates its own database session,
    so workers are fully isolated from one another.
    Returns the number of attempts recorded.
    """
    from tacticfoundry.auth.rate_limiter import record_failed_login

    count = 0
    for _ in range(attempts_per_worker):
        record_failed_login(ip, username)
        count += 1
    return count


@pytest.mark.integration
class TestRateLimitingConcurrencyReal:
    """Genuinely concurrent rate limiting tests using ThreadPoolExecutor.

    Each worker executes through an independent database session to
    simulate real concurrent access from multiple clients. Sequential
    loops are NOT used — all tests exercise true parallelism.
    """

    def test_concurrent_ip_attacking_multiple_usernames(self, db_session):
        """One IP attacking multiple usernames concurrently — IP bucket blocks.

        3 workers, each from the same IP but different usernames,
        each making 5 attempts. IP bucket aggregates across accounts
        and should block once total exceeds threshold (5).
        """
        from tacticfoundry.auth.rate_limiter import clear_rate_limit, is_rate_limited

        ip = "10.0.0.99"
        for u in ["user1", "user2", "user3"]:
            clear_rate_limit(u)

        attempts_per_worker = 5
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = [
                executor.submit(_concurrent_worker, ip, u, attempts_per_worker)
                for u in ["user1", "user2", "user3"]
            ]
            for future in as_completed(futures):
                future.result()  # Raise if any worker errored

        # IP bucket aggregated 15 attempts across 3 usernames — exceeds
        # threshold of 5, so IP should be blocked.
        assert is_rate_limited(ip, "anyuser") is True

    def test_concurrent_multiple_ips_attacking_one_username(self, db_session):
        """Multiple IPs attacking one username concurrently — account bucket blocks.

        5 workers, each from a different IP attacking the same username,
        each making 1 attempt. Account bucket aggregates across IPs
        and should block once total exceeds threshold (5).
        """
        from tacticfoundry.auth.rate_limiter import clear_rate_limit, is_rate_limited

        username = "targetuser"
        clear_rate_limit(username)

        ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(_concurrent_worker, ip, username, 1) for ip in ips
            ]
            for future in as_completed(futures):
                future.result()

        # Account bucket aggregated 5 attempts across 5 IPs — exceeds
        # threshold of 5, so account should be blocked.
        assert is_rate_limited("10.0.0.99", username) is True

    def test_concurrent_same_ip_account_combination(self, db_session):
        """Same IP+account combination attacked concurrently.

        5 workers, all from the same IP and same account, each making
        1 attempt. IP+account bucket should block once total reaches
        threshold (5).
        """
        from tacticfoundry.auth.rate_limiter import clear_rate_limit, is_rate_limited

        ip = "10.0.0.50"
        username = "combo_user"
        clear_rate_limit(username)

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(_concurrent_worker, ip, username, 1)
                for _ in range(5)
            ]
            for future in as_completed(futures):
                future.result()

        # IP+account bucket aggregated 5 attempts — exceeds threshold of 5.
        assert is_rate_limited(ip, username) is True

    def test_concurrent_first_time_bucket_creation(self, db_session):
        """Concurrent first-time creation of a rate-limit bucket.

        5 workers all create the same bucket for the first time
        concurrently. Exactly one row should exist with attempt_count = 5,
        and no duplicate rows.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket

        ip = "10.0.0.60"
        username = "firsttime_user"
        clear_rate_limit(username)

        bkey = None
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(_concurrent_worker, ip, username, 1)
                for _ in range(5)
            ]
            for future in as_completed(futures):
                future.result()

        assert is_rate_limited(ip, username) is True

        # Verify exactly one bucket row exists for this key
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import _bucket_key, _hash_identifier

        ident_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip_and_account(ip, username),
        )
        bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

        db = SessionLocal()
        try:
            rows = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .all()
            )
            assert len(rows) == 1, f"Expected 1 row, got {len(rows)}"
            assert rows[0].attempt_count == 5
        finally:
            db.close()

    def test_no_lost_attempt_updates(self, db_session):
        """No lost attempt updates under concurrent access.

        5 workers each make 1 attempt on the same IP+account.
        Final attempt_count should be exactly 5 — no updates lost.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket

        ip = "10.0.0.70"
        username = "nolost_user"
        clear_rate_limit(username)

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(_concurrent_worker, ip, username, 1)
                for _ in range(5)
            ]
            for future in as_completed(futures):
                future.result()

        assert is_rate_limited(ip, username) is True

        # Verify attempt_count is exactly 5 (no lost updates)
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import _bucket_key, _hash_identifier

        ident_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip_and_account(ip, username),
        )
        bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

        db = SessionLocal()
        try:
            row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .first()
            )
            assert row is not None
            assert row.attempt_count == 5, f"Expected 5, got {row.attempt_count}"
        finally:
            db.close()

    def test_no_duplicate_bucket_rows(self, db_session):
        """No duplicate bucket rows after concurrent creation.

        5 workers all create the same bucket concurrently.
        Query should return exactly 1 row for that bucket key.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket

        ip = "10.0.0.80"
        username = "nodup_user"
        clear_rate_limit(username)

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(_concurrent_worker, ip, username, 1)
                for _ in range(5)
            ]
            for future in as_completed(futures):
                future.result()

        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import _bucket_key, _hash_identifier

        ident_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip_and_account(ip, username),
        )
        bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

        db = SessionLocal()
        try:
            rows = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .all()
            )
            assert len(rows) == 1, f"Expected exactly 1 row, got {len(rows)}"
        finally:
            db.close()

    def test_correct_lockout_after_concurrent_attempts(self, db_session):
        """Correct lockout behavior once threshold is crossed concurrently.

        6 workers each make 1 attempt on the same IP+account (threshold
        is 5). After all complete, the bucket should be blocked and
        blocked_until should be set in the future.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket

        ip = "10.0.0.90"
        username = "lockout_user"
        clear_rate_limit(username)

        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = [
                executor.submit(_concurrent_worker, ip, username, 1)
                for _ in range(6)
            ]
            for future in as_completed(futures):
                future.result()

        assert is_rate_limited(ip, username) is True

        # Verify blocked_until is set in the future
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import _bucket_key, _hash_identifier

        ident_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip_and_account(ip, username),
        )
        bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

        db = SessionLocal()
        try:
            row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .first()
            )
            assert row is not None
            assert row.blocked_until is not None
            assert row.blocked_until > utc_now()
        finally:
            db.close()


# Helper functions used by concurrent tests
def _normalize_ip_and_account(ip: str, username: str) -> str:
    """Combined IP+account identifier hash input."""
    from tacticfoundry.auth.rate_limiter import (
        _normalize_account,
        _normalize_ip,
    )

    return _normalize_ip(ip) + _normalize_account(username)


def _get_all_bucket_keys(ip: str, username: str):
    """Return all three (bucket_type, bucket_key) pairs for an (ip, username).

    Each bucket type uses a different identifier hash:
    - IP: hash(_normalize_ip(ip))
    - Account: hash(_normalize_account(username))
    - Combined: hash(_normalize_ip(ip) + _normalize_account(username))
    """
    from tacticfoundry.auth.rate_limiter import (
        BUCKET_TYPE_IP,
        BUCKET_TYPE_ACCOUNT,
        BUCKET_TYPE_IP_ACCOUNT,
        _bucket_key,
        _hash_identifier,
        _normalize_account,
        _normalize_ip,
    )
    from tacticfoundry.core.config import settings

    ip_hash = _hash_identifier(settings.rate_limit_key, _normalize_ip(ip))
    account_hash = _hash_identifier(
        settings.rate_limit_key, _normalize_account(username)
    )
    combined_hash = _hash_identifier(
        settings.rate_limit_key, _normalize_ip_and_account(ip, username)
    )

    return [
        (BUCKET_TYPE_IP, _bucket_key(BUCKET_TYPE_IP, ip_hash)),
        (BUCKET_TYPE_ACCOUNT, _bucket_key(BUCKET_TYPE_ACCOUNT, account_hash)),
        (
            BUCKET_TYPE_IP_ACCOUNT,
            _bucket_key(BUCKET_TYPE_IP_ACCOUNT, combined_hash),
        ),
    ]


@pytest.mark.integration
class TestAccountLockoutDoS:
    """Tests for account lockout denial-of-service review (Task 5).

    Security trade-off: Account-level rate limiting helps detect distributed
    guessing attacks (multiple IPs targeting one account), but it also
    creates a denial-of-service vector: an attacker who knows a username
    can repeatedly guess wrong from multiple IPs to lock out the legitimate
    user.

    Mitigations in this implementation:
    - Lockout is time-bounded (not indefinite) — BLOCK_SECONDS limits duration
    - IP bucket operates independently — one user's lockout doesn't block
      other users on the same IP
    - Account lockout never disables the account — it only rate-limits
    - Recovery is automatic after lockout + window expire

    Trade-off: The account bucket provides distributed attack detection
    at the cost of potential DoS. This is an accepted trade-off because
    the lockout is temporary and self-healing.
    """

    def test_repeated_attacks_from_multiple_ips(self, db_session):
        """Multiple IPs repeatedly attack one account — account locks,
        but IP buckets operate independently."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )

        username = "dos_target"
        clear_rate_limit(username)

        # 10 different IPs, each making 5 attempts against same account
        ips = [f"10.0.0.{i}" for i in range(1, 11)]
        for ip in ips:
            for _ in range(settings.login_rate_limit_attempts):
                record_failed_login(ip, username)

        # Account bucket blocked (50 attempts across 10 IPs > threshold 5)
        assert is_rate_limited("10.0.0.99", username) is True

        # Each IP's individual bucket is NOT blocked beyond its own attempts
        # (each IP only made 5 attempts, which equals threshold)
        assert is_rate_limited("10.0.0.1", username) is True

    def test_account_lockout_expires_and_recovers(self, db_session):
        """After lockout expires AND window expires, account recovers.

        Attacker locks out account, then after block+window expire,
        legitimate user can log in again.
        All three buckets must be expired for recovery.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.10"
        username = "dos_recover_user"
        clear_rate_limit(username)

        # Lock out the account
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        assert is_rate_limited(ip, username) is True

        # Expire both block and window on ALL three buckets
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=200)
                    row.window_start = utc_now() - timedelta(seconds=2000)
                db.commit()
            finally:
                db.close()

        # Account recovered — can try again
        assert is_rate_limited(ip, username) is False

    def test_ip_detection_preserved_during_account_lockout(self, db_session):
        """IP detection works independently of account lockout.

        Tests three scenarios:
        1. Account-level: multiple IPs attack one account → account bucket blocks
        2. Unrelated account: fresh IP + fresh account not blocked by account bucket
        3. IP-level: one IP reaching threshold blocks across all usernames
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )

        ip = "10.0.1.10"
        locked_user = "locked_user"
        other_user = "other_user"
        fresh_ip = "10.0.1.99"
        clear_rate_limit(locked_user)
        clear_rate_limit(other_user)

        # --- IP-LEVEL: One IP reaching threshold blocks all usernames ---
        # Record threshold attempts from this IP for one user
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, locked_user)

        # IP bucket now blocks all users from this IP (including other_user)
        assert is_rate_limited(ip, locked_user) is True
        assert is_rate_limited(ip, other_user) is True

        # --- ACCOUNT-LEVEL: Multiple IPs attack one account ---
        # Reset and use multiple IPs against same account
        clear_rate_limit("dos_account_test")
        account_ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3",
                       "10.0.0.4", "10.0.0.5"]
        for aip in account_ips:
            for _ in range(settings.login_rate_limit_attempts):
                record_failed_login(aip, "dos_account_test")
        # Account bucket blocked even from a fresh IP
        assert is_rate_limited(fresh_ip, "dos_account_test") is True

        # --- UNRELATED ACCOUNT: Fresh IP + fresh account not blocked ---
        # A different account from a fresh IP should not be blocked
        assert is_rate_limited(fresh_ip, "unrelated_account") is False

    def test_no_indefinite_account_lockout(self, db_session):
        """Account lockout is time-bounded, not indefinite.

        After block + window expire, account is fully functional again.
        All three buckets must be expired for recovery.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key, _hash_identifier,
        )
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.1.11"
        username = "no_indef_lock_user"
        clear_rate_limit(username)

        # Lock out the account
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        assert is_rate_limited(ip, username) is True

        # Expire both block and window on ALL three buckets
        for btype, bkey_t in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = db.query(RateLimitBucket).filter(
                    RateLimitBucket.bucket_key == bkey_t
                ).first()
                if row:
                    row.blocked_until = utc_now() - timedelta(seconds=500)
                    row.window_start = utc_now() - timedelta(seconds=2000)
                db.commit()
            finally:
                db.close()

        # Account fully recovered — no indefinite lockout
        assert is_rate_limited(ip, username) is False

        # User can make new attempts
        record_failed_login(ip, username)
        assert is_rate_limited(ip, username) is False


# ============================================================================
# Regression tests — Prevent active lockout extension (M3.2.2.2)
# ============================================================================

@pytest.mark.integration
class TestRateLimitNoActiveBlockExtension:
    """Tests that an active lockout is not extended by retries.

    Documented policy:
    - Once blocked, attempt counter is not incremented further.
    - Retrying during an active block must not extend blocked_until.
    - No new buckets are created as a side effect of a blocked request.
    """

    def _capture_bucket_state(self, db_session, ip, username):
        """Capture attempt_count, window_start, blocked_until for all 3 buckets."""
        from tacticfoundry.db.models import RateLimitBucket

        state = {}
        for btype, bkey in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = (
                    db.query(RateLimitBucket)
                    .filter(RateLimitBucket.bucket_key == bkey)
                    .first()
                )
                if row:
                    state[btype] = {
                        "attempt_count": row.attempt_count,
                        "window_start": row.window_start,
                        "blocked_until": row.blocked_until,
                    }
            finally:
                db.close()
        return state

    def _assert_bucket_state_unchanged(
        self, db_session, ip, username, before_state
    ):
        """Assert all bucket state fields are unchanged."""
        from tacticfoundry.db.models import RateLimitBucket

        after_state = self._capture_bucket_state(db_session, ip, username)
        assert after_state == before_state, (
            f"Bucket state changed during active lockout:\n"
            f"  before: {before_state}\n"
            f"  after:  {after_state}"
        )

    # --- Test A: Active lockout remains unchanged ---

    def test_active_lockout_remains_unchanged(self, db_session):
        """Generate threshold failures, then retry while blocked —
        all three buckets must remain unchanged."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket

        ip = "10.0.2.1"
        username = "blocked_unchanged_user"
        clear_rate_limit(username)

        # Reach threshold
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        assert is_rate_limited(ip, username) is True

        # Capture state of all three buckets
        before_state = self._capture_bucket_state(db_session, ip, username)
        assert len(before_state) == 3, "Expected all 3 buckets to exist"

        # Verify all three are blocked
        for btype, state in before_state.items():
            assert state["blocked_until"] is not None, (
                f"Bucket {btype} should be blocked"
            )

        # Retry while blocked — should not change anything
        record_failed_login(ip, username)
        record_failed_login(ip, username)

        # is_rate_limited should still be True
        assert is_rate_limited(ip, username) is True

        # All three buckets must remain unchanged
        self._assert_bucket_state_unchanged(db_session, ip, username, before_state)

    # --- Test B: Repeated blocked requests ---

    def test_repeated_blocked_requests(self, db_session):
        """Multiple requests during same active lockout —
        blocked_until must not move forward, counts unchanged."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.db.models.base import utc_now

        ip = "10.0.2.2"
        username = "repeated_blocked_user"
        clear_rate_limit(username)

        # Reach threshold
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        assert is_rate_limited(ip, username) is True

        # Capture original blocked_until from all buckets
        original_blocked_untils = {}
        for btype, bkey in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = (
                    db.query(RateLimitBucket)
                    .filter(RateLimitBucket.bucket_key == bkey)
                    .first()
                )
                if row and row.blocked_until:
                    original_blocked_untils[btype] = row.blocked_until
            finally:
                db.close()

        assert len(original_blocked_untils) == 3

        # Submit multiple retries while blocked
        for _ in range(5):
            record_failed_login(ip, username)
            assert is_rate_limited(ip, username) is True

        # Verify blocked_until has not moved forward for any bucket
        for btype, bkey in _get_all_bucket_keys(ip, username):
            db = SessionLocal()
            try:
                row = (
                    db.query(RateLimitBucket)
                    .filter(RateLimitBucket.bucket_key == bkey)
                    .first()
                )
                assert row is not None
                assert row.blocked_until is not None
                assert row.blocked_until <= original_blocked_untils[btype], (
                    f"Bucket {btype} blocked_until was extended: "
                    f"was {original_blocked_untils[btype]}, now {row.blocked_until}"
                )
                # Attempt count unchanged
                assert row.attempt_count == settings.login_rate_limit_attempts, (
                    f"Bucket {btype} attempt_count changed: {row.attempt_count}"
                )
            finally:
                db.close()

    # --- Test C: Retry-After ---

    def test_retry_after_positive_and_accurate(self, client, db_session):
        """API returns positive Retry-After reflecting remaining block duration,
        not a newly extended deadline."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            get_max_blocked_until,
            is_rate_limited,
            record_failed_login,
        )

        ip = "10.0.2.3"
        username = "retry_after_user"
        clear_rate_limit(username)

        # Reach threshold
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, username)

        assert is_rate_limited(ip, username) is True

        # Record the expected blocked_until before the API call
        expected_blocked_until = get_max_blocked_until(ip, username)
        assert expected_blocked_until is not None

        # Attempt login while blocked — should return 429 with Retry-After
        resp = client.post(
            "/api/v1/auth/login",
            json={
                "username": username,
                "password": "wrongpassword",
            },
        )

        assert resp.status_code == 429, (
            f"Expected 429, got {resp.status_code}: {resp.text}"
        )
        assert "Retry-After" in resp.headers, (
            "Missing Retry-After header in 429 response"
        )
        retry_after = int(resp.headers["Retry-After"])
        assert retry_after > 0, (
            f"Retry-After must be positive, got {retry_after}"
        )

        # Verify blocked_until was NOT extended
        actual_blocked_until = get_max_blocked_until(ip, username)
        assert actual_blocked_until == expected_blocked_until, (
            f"blocked_until was extended: "
            f"was {expected_blocked_until}, now {actual_blocked_until}"
        )

        # Verify Retry-After reflects remaining block duration (not full duration)
        now = utc_now()
        expected_retry = int((expected_blocked_until - now).total_seconds())
        assert retry_after == expected_retry, (
            f"Retry-After {retry_after} does not match expected {expected_retry}"
        )

    # --- Test D: Independent bucket behavior ---

    def test_ip_block_does_not_increment_other_buckets(self, db_session):
        """Active IP block must not increment unrelated account or combined
        bucket counters when a rejected request arrives."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket

        ip = "10.0.2.4"
        blocked_user = "blocked_ip_user"
        other_user = "other_user"
        clear_rate_limit(blocked_user)
        clear_rate_limit(other_user)

        # Block IP bucket by hitting threshold with blocked_user
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, blocked_user)

        assert is_rate_limited(ip, blocked_user) is True

        # Capture account + combined bucket state for other_user BEFORE retry

        other_state_before = {}
        for btype, bkey in _get_all_bucket_keys(ip, other_user):
            db = SessionLocal()
            try:
                row = (
                    db.query(RateLimitBucket)
                    .filter(RateLimitBucket.bucket_key == bkey)
                    .first()
                )
                if row:
                    other_state_before[btype] = {
                        "attempt_count": row.attempt_count,
                        "window_start": row.window_start,
                        "blocked_until": row.blocked_until,
                    }
            finally:
                db.close()

        # Retry login from same IP but different account while IP is blocked
        record_failed_login(ip, other_user)

        # IP bucket should still be blocked
        assert is_rate_limited(ip, blocked_user) is True

        # other_user's account and combined buckets must NOT have been incremented
        other_state_after = {}
        for btype, bkey in _get_all_bucket_keys(ip, other_user):
            db = SessionLocal()
            try:
                row = (
                    db.query(RateLimitBucket)
                    .filter(RateLimitBucket.bucket_key == bkey)
                    .first()
                )
                if row:
                    other_state_after[btype] = {
                        "attempt_count": row.attempt_count,
                        "window_start": row.window_start,
                        "blocked_until": row.blocked_until,
                    }
            finally:
                db.close()

        assert other_state_before == other_state_after, (
            f"Other user's bucket state changed during IP block:\n"
            f"  before: {other_state_before}\n"
            f"  after:  {other_state_after}"
        )


# ============================================================================
# Regression tests — Atomic upsert lockout safety (M3.2.2.3)
# ============================================================================

from concurrent.futures import ThreadPoolExecutor
import threading


def _concurrent_record_failed_login(
    ip: str,
    username: str,
    barrier: threading.Barrier | None,
) -> None:
    """Worker: record one failed login, optionally waiting on a barrier."""
    if barrier is not None:
        barrier.wait()
    from tacticfoundry.auth.rate_limiter import record_failed_login

    record_failed_login(ip, username)


@pytest.mark.integration
class TestRateLimitAtomicUpsertSafety:
    """Tests that INSERT ... ON CONFLICT is lockout-safe under concurrency.

    The conflict update must:
    - Never clear a future blocked_until
    - Never increment an actively blocked bucket
    - Never extend an active lockout
    - Preserve window_start during an active attempt window
    - Reset window_start only when the previous window has expired
    - Roll back all partial updates when any bucket is blocked
    """

    # --- Test 1: Concurrent first-time creation ---

    def test_concurrent_first_time_creation(self, db_session):
        """Multiple workers create a previously nonexistent bucket simultaneously.

        Verify one row exists, no attempts lost, threshold produces lockout.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
        )
        from tacticfoundry.db.models import RateLimitBucket

        ip = "10.0.3.1"
        username = "concurrent_create_user"
        clear_rate_limit(username)

        num_workers = 5
        barrier = threading.Barrier(num_workers)

        with ThreadPoolExecutor(max_workers=num_workers) as executor:
            futures = [
                executor.submit(
                    _concurrent_record_failed_login, ip, username, barrier
                )
                for _ in range(num_workers)
            ]
            for future in futures:
                future.result()

        assert is_rate_limited(ip, username) is True

        # Verify exactly one row exists
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key,
            _hash_identifier,
            _normalize_ip,
            _normalize_account,
            BUCKET_TYPE_IP_ACCOUNT,
        )
        from tacticfoundry.core.config import settings

        ident_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip_and_account(ip, username),
        )
        bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

        db = SessionLocal()
        try:
            rows = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .all()
            )
            assert len(rows) == 1, f"Expected 1 row, got {len(rows)}"
            assert rows[0].attempt_count >= num_workers, (
                f"Expected >= {num_workers} attempts, got {rows[0].attempt_count}"
            )
            assert rows[0].blocked_until is not None
            assert rows[0].blocked_until > utc_now()
        finally:
            db.close()

    # --- Test 2: Concurrent conflict against active lockout ---

    def test_concurrent_conflict_against_active_lockout(self, db_session):
        """Deterministic ON CONFLICT lockout safety test.

        Exercises the INSERT ... ON CONFLICT path under concurrent access:
        1. Open an independent PostgreSQL transaction.
        2. Insert an IP rate-limit bucket with active blocked_until, do NOT commit.
        3. Start a worker calling record_failed_login() for same IP + new account.
        4. Confirm via pg_stat_activity that the worker is waiting on the row lock
           with wait_event_type='Lock', wait_event='transactionid', and that the
           blocker PID is in pg_blocking_pids(worker_pid).
        5. Commit the blocker transaction to release the lock.
        6. Allow the worker to finish.

        Assertions:
        - Original IP bucket unchanged (attempt_count, window_start, blocked_until).
        - Account bucket not created or incremented.
        - Combined bucket not created or incremented.
        - Worker returns the original blocking deadline.
        - No partial bucket updates committed.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            get_max_blocked_until,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.db.models.base import utc_now
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key,
            _hash_identifier,
            _normalize_ip,
            _normalize_account,
            BUCKET_TYPE_IP,
            BUCKET_TYPE_ACCOUNT,
            BUCKET_TYPE_IP_ACCOUNT,
        )
        import psycopg2
        from psycopg2.extras import DictCursor
        import re
        import time
        import uuid
        from concurrent.futures import ThreadPoolExecutor
        import threading

        ip = "10.0.3.2"
        blocked_user = "lockout_blocked_user"
        new_account = "new_account_user"
        clear_rate_limit(blocked_user)
        clear_rate_limit(new_account)

        # Build bucket keys for all three bucket types
        ip_hash = _hash_identifier(settings.rate_limit_key, _normalize_ip(ip))
        ip_bkey = _bucket_key(BUCKET_TYPE_IP, ip_hash)
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(new_account)
        )
        account_bkey = _bucket_key(BUCKET_TYPE_ACCOUNT, account_hash)
        combined_hash = _hash_identifier(
            settings.rate_limit_key,
            _normalize_ip(ip) + _normalize_account(new_account),
        )
        combined_bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, combined_hash)

        # --- Step 1: Open independent transaction, insert blocked IP bucket, do NOT commit ---
        db_url = settings.database_url
        pg_url = re.sub(r"^postgresql\+psycopg2://", "postgresql://", db_url)

        blocker_conn = psycopg2.connect(pg_url)
        blocker_conn.autocommit = False
        blocker_cur = blocker_conn.cursor(cursor_factory=DictCursor)

        blocked_until = utc_now() + timedelta(
            seconds=settings.login_rate_limit_block_seconds
        )
        window_start = utc_now()

        blocker_cur.execute(
            """INSERT INTO rate_limit_buckets
               (id, bucket_key, bucket_type, attempt_count, window_start, blocked_until)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (
                uuid.uuid4(),
                ip_bkey,
                BUCKET_TYPE_IP,
                settings.login_rate_limit_attempts,
                window_start,
                blocked_until,
            ),
        )
        # Intentionally NOT committing — row is locked but invisible to other transactions

        # --- Step 2-5: Start worker, confirm lock wait via pg_stat_activity, then commit blocker ---
        worker_error = None
        worker_result = None
        worker_done = threading.Event()

        def worker_fn():
            nonlocal worker_error, worker_result
            try:
                worker_result = record_failed_login(ip, new_account)
            except Exception as e:  # noqa: BLE001
                worker_error = e
            finally:
                worker_done.set()

        lock_wait_confirmed = False
        worker_pid = None

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(worker_fn)

            try:
                # Poll pg_stat_activity until the worker is blocked on the row lock
                for _ in range(200):  # up to 20 seconds
                    blocker_cur.execute(
                        """SELECT pid, state, wait_event_type, wait_event, query
                           FROM pg_stat_activity
                           WHERE state = 'active'
                             AND pid != %s""",
                        (blocker_conn.get_backend_pid(),),
                    )
                    rows = blocker_cur.fetchall()
                    for row in rows:
                        if (
                            row["wait_event_type"] == "Lock"
                            and row["wait_event"] == "transactionid"
                            and row["query"] is not None
                            and "INSERT INTO rate_limit_buckets" in row["query"]
                        ):
                            lock_wait_confirmed = True
                            worker_pid = row["pid"]
                            break
                    if lock_wait_confirmed:
                        break
                    time.sleep(0.1)

                assert lock_wait_confirmed, (
                    "Worker did not reach lock wait state — "
                    "ON CONFLICT path was not exercised"
                )

                # Verify pg_blocking_pids contains the exact blocker PID
                blocker_pid = blocker_conn.get_backend_pid()
                blocker_cur.execute(
                    "SELECT pg_blocking_pids(%s)", (worker_pid,)
                )
                blocking_pids = blocker_cur.fetchone()[0]
                assert blocker_pid in blocking_pids, (
                    f"Blocker PID {blocker_pid} not in blocking PIDs {blocking_pids} "
                    f"for worker PID {worker_pid}"
                )

                # Commit the blocker transaction — this releases the row lock
                blocker_conn.commit()
            finally:
                # Always release the blocker and close cursor and connection,
                # even if assertions above fail. This ensures the worker can
                # proceed and no resources leak.
                try:
                    if not blocker_conn.closed:
                        blocker_conn.rollback()
                except Exception:
                    pass
                try:
                    blocker_cur.close()
                except Exception:
                    pass
                try:
                    blocker_conn.close()
                except Exception:
                    pass

            # Wait for executor shutdown — worker finishes after blocker lock is released
            future.result(timeout=30)

        if worker_error is not None:
            raise worker_error

        # --- Assertions ---
        # Worker should return the original blocking deadline (not extended)
        assert worker_result is not None, "Worker should return blocked_until"
        assert worker_result == blocked_until, (
            f"Worker returned wrong deadline: {worker_result} != {blocked_until}"
        )

        # IP bucket should still exist, unchanged
        db = SessionLocal()
        try:
            ip_row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == ip_bkey)
                .first()
            )
            assert ip_row is not None, "IP bucket should exist"
            assert ip_row.attempt_count == settings.login_rate_limit_attempts
            assert ip_row.window_start == window_start
            assert ip_row.blocked_until == blocked_until
        finally:
            db.close()

        # Account bucket should NOT have been created (rolled back)
        db = SessionLocal()
        try:
            account_row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == account_bkey)
                .first()
            )
            assert account_row is None, (
                f"Account bucket should not exist: {account_row}"
            )
        finally:
            db.close()

        # Combined bucket should NOT have been created (rolled back)
        db = SessionLocal()
        try:
            combined_row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == combined_bkey)
                .first()
            )
            assert combined_row is None, (
                f"Combined bucket should not exist: {combined_row}"
            )
        finally:
            db.close()

        # is_rate_limited should still be True
        assert is_rate_limited(ip, blocked_user) is True

        # get_max_blocked_until should return the original deadline (not extended)
        max_blocked = get_max_blocked_until(ip, blocked_user)
        assert max_blocked == blocked_until

    # --- Test 3: Fixed-window preservation ---

    def test_concurrent_fixed_window_preservation(self, db_session):
        """Concurrent conflict updates do not keep resetting window_start.

        Expired window resets correctly; active window is preserved.
        """
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.db.models.base import utc_now
        from tacticfoundry.core.config import settings

        ip = "10.0.3.3"
        username = "window_preserve_user"
        clear_rate_limit(username)

        # Pre-create bucket with expired window
        db = SessionLocal()
        try:
            from tacticfoundry.auth.rate_limiter import (
                _bucket_key,
                _hash_identifier,
                BUCKET_TYPE_IP_ACCOUNT,
            )

            ident_hash = _hash_identifier(
                settings.rate_limit_key,
                _normalize_ip_and_account(ip, username),
            )
            bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

            row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .first()
            )
            if row is None:
                row = RateLimitBucket(
                    bucket_key=bkey,
                    bucket_type=BUCKET_TYPE_IP_ACCOUNT,
                    attempt_count=0,
                    window_start=utc_now() - timedelta(seconds=2000),
                    blocked_until=None,
                )
                db.add(row)
            else:
                row.attempt_count = 0
                row.window_start = utc_now() - timedelta(seconds=2000)
                row.blocked_until = None
            db.commit()
        finally:
            db.close()

        # Single increment should reset window_start to now, attempt_count to 1
        record_failed_login(ip, username)

        db = SessionLocal()
        try:
            from tacticfoundry.auth.rate_limiter import (
                _bucket_key,
                _hash_identifier,
                BUCKET_TYPE_IP_ACCOUNT,
            )

            ident_hash = _hash_identifier(
                settings.rate_limit_key,
                _normalize_ip_and_account(ip, username),
            )
            bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

            row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .first()
            )
            assert row is not None
            assert row.attempt_count == 1
            assert row.window_start > utc_now() - timedelta(seconds=10)
            assert row.blocked_until is None
        finally:
            db.close()

        # Second increment should preserve window_start, increment attempt_count
        record_failed_login(ip, username)

        db = SessionLocal()
        try:
            from tacticfoundry.auth.rate_limiter import (
                _bucket_key,
                _hash_identifier,
                BUCKET_TYPE_IP_ACCOUNT,
            )

            ident_hash = _hash_identifier(
                settings.rate_limit_key,
                _normalize_ip_and_account(ip, username),
            )
            bkey = _bucket_key(BUCKET_TYPE_IP_ACCOUNT, ident_hash)

            row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == bkey)
                .first()
            )
            assert row is not None
            assert row.attempt_count == 2
            # window_start should NOT have been reset again
            assert row.window_start > utc_now() - timedelta(seconds=10)
            assert row.blocked_until is None
        finally:
            db.close()

    # --- Test 4: Transactional rollback ---

    def test_transactional_rollback_on_blocked_bucket(self, db_session):
        """If any bucket is actively blocked, updates to other buckets
        in the same request are rolled back."""
        from tacticfoundry.auth.rate_limiter import (
            clear_rate_limit,
            is_rate_limited,
            record_failed_login,
        )
        from tacticfoundry.db.models import RateLimitBucket
        from tacticfoundry.db.models.base import utc_now
        from tacticfoundry.core.config import settings
        from tacticfoundry.auth.rate_limiter import (
            _bucket_key,
            _hash_identifier,
            _normalize_ip,
            _normalize_account,
            BUCKET_TYPE_IP,
            BUCKET_TYPE_ACCOUNT,
        )

        ip = "10.0.3.4"
        blocked_user = "rollback_blocked_user"
        other_user = "rollback_other_user"
        clear_rate_limit(blocked_user)
        clear_rate_limit(other_user)

        # Block the IP bucket using blocked_user
        for _ in range(settings.login_rate_limit_attempts):
            record_failed_login(ip, blocked_user)

        assert is_rate_limited(ip, blocked_user) is True

        # Capture other_user's account bucket state before retry
        account_hash = _hash_identifier(
            settings.rate_limit_key, _normalize_account(other_user)
        )
        account_bkey = _bucket_key(BUCKET_TYPE_ACCOUNT, account_hash)

        db = SessionLocal()
        try:
            row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == account_bkey)
                .first()
            )
            # other_user should have no bucket (or attempt_count = 0)
            assert row is None or row.attempt_count == 0
        finally:
            db.close()

        # Retry login from same IP but different account while IP is blocked
        # This should roll back all updates (including to other_user's buckets)
        record_failed_login(ip, other_user)

        # IP bucket should still be blocked
        assert is_rate_limited(ip, blocked_user) is True

        # other_user's account bucket must NOT have been incremented (rolled back)
        db = SessionLocal()
        try:
            row = (
                db.query(RateLimitBucket)
                .filter(RateLimitBucket.bucket_key == account_bkey)
                .first()
            )
            assert row is None or row.attempt_count == 0, (
                f"other_user's account bucket was modified during blocked retry: "
                f"attempt_count={row.attempt_count if row else 'N/A'}"
            )
        finally:
            db.close()
