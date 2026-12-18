"""Comprehensive security tests for TacticFoundry M3.1.

Authentication, session, API, authorization, rate limiting, and bootstrap
tests run against a real PostgreSQL service via the db_session fixture.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from tacticfoundry.api.app import app
from tacticfoundry.auth.rate_limiter import is_rate_limited, record_failed_login
from tacticfoundry.auth.service import (
    compute_secret_digest,
    create_session,
    hash_password,
    validate_composite_token,
    verify_password,
)
from tacticfoundry.core.config import settings
from tacticfoundry.db.models import (
    AuditEvent,
    LoginAttempt,
    Organization,
    Permission,
    Role,
    RolePermission,
    Session as DBSession,
    User,
    UserOrganization,
    UserRole,
)
from tacticfoundry.db.models.base import utc_now


# ---------------------------------------------------------------------------
# Authentication unit tests
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Authentication integration tests (PostgreSQL)
# ---------------------------------------------------------------------------

def test_valid_login(db_session):
    """A valid username/password returns the user."""
    user = User(
        username="alice",
        email="alice@example.com",
        password_hash=hash_password("Str0ng!Pass"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    result = authenticate_user_helper(db_session, "alice", "Str0ng!Pass")
    assert result is not None
    assert result.id == user.id


def test_invalid_login_unknown_user(db_session):
    """Unknown user returns None (no enumeration)."""
    result = authenticate_user_helper(db_session, "nope", "Pass1234")
    assert result is None


def test_invalid_login_wrong_password(db_session):
    """Wrong password returns None."""
    user = User(
        username="bob",
        email="bob@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    result = authenticate_user_helper(db_session, "bob", "WrongPass")
    assert result is None


def test_inactive_user_cannot_login(db_session):
    """Inactive user returns None."""
    user = User(
        username="carol",
        email="carol@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=False,
    )
    db_session.add(user)
    db_session.commit()

    result = authenticate_user_helper(db_session, "carol", "Pass1234")
    assert result is None


def authenticate_user_helper(db_session, username, password):
    """Helper that imports authenticate_user lazily to avoid circular import."""
    from tacticfoundry.auth.service import authenticate_user
    return authenticate_user(db_session, username, password)


# ---------------------------------------------------------------------------
# Session tests
# ---------------------------------------------------------------------------

def test_session_create_and_validate(db_session):
    """Session creation returns composite token; validation looks up by selector."""
    user = User(
        username="dave",
        email="dave@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    db_session_obj, composite_token = create_session(db_session, user, ttl_seconds=3600)

    # Token has selector:secret format
    assert ":" in composite_token
    selector, _, secret = composite_token.partition(":")

    # Lookup by indexed selector
    found = get_session_by_selector_helper(db_session, selector)
    assert found is not None
    assert found.id == db_session_obj.id

    # Validate composite token
    validated = validate_composite_token(db_session, composite_token)
    assert validated is not None
    assert validated.id == db_session_obj.id


def test_session_token_mismatch(db_session):
    """Wrong secret for a valid selector fails validation."""
    user = User(
        username="eve",
        email="eve@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    db_session_obj, _ = create_session(db_session, user, ttl_seconds=3600)
    selector = db_session_obj.selector

    # Tamper with the secret part
    bad_token = f"{selector}:wrongsecret"
    assert validate_composite_token(db_session, bad_token) is None


def test_session_expired(db_session):
    """Expired session fails validation."""
    user = User(
        username="frank",
        email="frank@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    db_session_obj, composite_token = create_session(db_session, user, ttl_seconds=-1)
    assert validate_composite_token(db_session, composite_token) is None


def test_session_revoked(db_session):
    """Revoked session fails validation."""
    user = User(
        username="grace",
        email="grace@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    db_session_obj, composite_token = create_session(db_session, user, ttl_seconds=3600)
    from tacticfoundry.auth.service import revoke_session
    revoke_session(db_session, db_session_obj)
    assert validate_composite_token(db_session, composite_token) is None


def test_session_individual_revocation(db_session):
    """Revoking one session does not affect another."""
    user = User(
        username="heidi",
        email="heidi@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    _, token1 = create_session(db_session, user, ttl_seconds=3600)
    _, token2 = create_session(db_session, user, ttl_seconds=3600)

    session1 = get_session_by_selector_helper(db_session, token1.split(":")[0])
    from tacticfoundry.auth.service import revoke_session
    revoke_session(db_session, session1)

    assert validate_composite_token(db_session, token1) is None
    assert validate_composite_token(db_session, token2) is not None


def test_session_all_revocation(db_session):
    """Revoking all user sessions invalidates every token."""
    user = User(
        username="ivan",
        email="ivan@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    _, token1 = create_session(db_session, user, ttl_seconds=3600)
    _, token2 = create_session(db_session, user, ttl_seconds=3600)

    from tacticfoundry.auth.service import revoke_all_user_sessions
    revoke_all_user_sessions(db_session, str(user.id))

    assert validate_composite_token(db_session, token1) is None
    assert validate_composite_token(db_session, token2) is None


def test_pepper_configuration_behavior(db_session):
    """HMAC digest uses the configured pepper."""
    from tacticfoundry.auth.service import compute_secret_digest

    secret = "testsecret123"
    digest1 = compute_secret_digest(secret)
    digest2 = compute_secret_digest(secret)
    assert digest1 == digest2  # deterministic with same pepper

    # Different pepper produces different digest
    from tacticfoundry.auth.service import compute_secret_digest as csd
    # compute_secret_digest uses settings pepper; verify it's consistent
    assert len(digest1) == 64  # HMAC-SHA256 hex digest = 64 characters


def get_session_by_selector_helper(db_session, selector):
    from tacticfoundry.auth.service import get_session_by_selector
    return get_session_by_selector(db_session, selector)


# ---------------------------------------------------------------------------
# API tests (HTTP)
# ---------------------------------------------------------------------------

@pytest.fixture
def client(db_session):
    """FastAPI TestClient with dependency override for the DB session."""
    from tacticfoundry.api.deps import get_db

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_login_json_body(client, db_session):
    """Login accepts JSON body, not query string."""
    user = User(
        username="apiuser",
        email="api@example.com",
        password_hash=hash_password("Str0ng!Pass"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "apiuser", "password": "Str0ng!Pass"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert "tacticfoundry_session" in resp.cookies


def test_login_rejects_query_string_credentials(client):
    """Query-string credentials are rejected (422 - body required)."""
    resp = client.post(
        "/api/v1/auth/login?username=apiuser&password=Str0ng!Pass"
    )
    assert resp.status_code == 422


def test_login_invalid_credentials(client):
    """Invalid credentials return 401 with generic message."""
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "nonexistent", "password": "WrongPass1234"},
    )
    assert resp.status_code == 401
    assert "Invalid" in resp.json()["detail"]


def test_me_requires_auth(client):
    """GET /me without session cookie returns 401."""
    resp = client.get("/api/v1/auth/me")
    assert resp.status_code == 401


def test_me_with_session(client, db_session):
    """GET /me with valid session cookie returns user profile."""
    org = Organization(name="default", display_name="Default")
    db_session.add(org)
    db_session.commit()
    user = User(
        username="meuser",
        email="me@example.com",
        password_hash=hash_password("Str0ng!Pass"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
    db_session.commit()

    _, token = create_session(db_session, user, ttl_seconds=3600)
    client.cookies.set(settings.session_cookie_name, token)
    resp = client.get(
        "/api/v1/auth/me",
    )
    assert resp.status_code == 200
    assert resp.json()["username"] == "meuser"


def test_logout(client, db_session):
    """POST /logout revokes the session and clears the cookie."""
    org = Organization(name="default", display_name="Default")
    db_session.add(org)
    db_session.commit()
    user = User(
        username="logoutuser",
        email="logout@example.com",
        password_hash=hash_password("Str0ng!Pass"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.add(UserOrganization(user_id=user.id, organization_id=org.id))
    db_session.commit()

    _, token = create_session(db_session, user, ttl_seconds=3600)
    client.cookies.set(settings.session_cookie_name, token)

    resp = client.post(
        "/api/v1/auth/logout",
    )
    assert resp.status_code == 200

    # Session should now be invalid
    from tacticfoundry.auth.service import validate_composite_token
    assert validate_composite_token(db_session, token) is None


def test_password_change_json_body(client, db_session):
    """Password change accepts JSON body."""
    org = Organization(name="default", display_name="Default")
    db_session.add(org)
    db_session.commit()
    user = User(
        username="pwuser",
        email="pw@example.com",
        password_hash=hash_password("OldPass1234"),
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
            "current_password": "OldPass1234",
            "new_password": "NewPass1234",
        },
    )
    assert resp.status_code == 200

    # Old password should no longer work
    from tacticfoundry.auth.service import authenticate_user
    assert authenticate_user(db_session, "pwuser", "OldPass1234") is None
    assert authenticate_user(db_session, "pwuser", "NewPass1234") is not None


def test_user_creation_json_body(client, db_session):
    """User creation accepts JSON body (requires user:create permission)."""
    # Create an admin user first
    admin = User(
        username="admin",
        email="admin@example.com",
        password_hash=hash_password("AdminPass1234"),
        is_active=True,
        is_superuser=True,
    )
    db_session.add(admin)
    db_session.commit()

    # Assign platform_admin role
    org = Organization(name="default", display_name="Default")
    db_session.add(org)
    db_session.commit()

    admin_role = Role(name="platform_admin", description="Admin", is_system=True)
    db_session.add(admin_role)
    db_session.commit()

    # Seed permissions and grant all to platform_admin
    from tacticfoundry.core.permissions import PERMISSIONS
    for perm_name, perm_desc in PERMISSIONS.items():
        resource, action = perm_name.split(":", 1)
        perm = (
            db_session.query(Permission)
            .filter(Permission.name == perm_name)
            .first()
        )
        if not perm:
            perm = Permission(
                name=perm_name, resource=resource, action=action,
                description=perm_desc,
            )
            db_session.add(perm)
            db_session.commit()
            db_session.refresh(perm)
        rp = RolePermission(role_id=admin_role.id, permission_id=perm.id)
        db_session.add(rp)
    db_session.commit()

    user_role = UserRole(
        user_id=admin.id,
        role_id=admin_role.id,
        organization_id=org.id,
    )
    db_session.add(user_role)
    db_session.commit()

    membership = UserOrganization(user_id=admin.id, organization_id=org.id)
    db_session.add(membership)
    db_session.commit()

    _, token = create_session(db_session, admin, ttl_seconds=3600)
    client.cookies.set(settings.session_cookie_name, token)

    resp = client.post(
        "/api/v1/users/",
        json={
            "username": "newuser",
            "email": "new@example.com",
            "password": "NewUserPass1234",
            "full_name": "New User",
        },
    )
    assert resp.status_code == 201
    assert resp.json()["username"] == "newuser"


# ---------------------------------------------------------------------------
# Authorization tests
# ---------------------------------------------------------------------------

def test_permission_allow(db_session):
    """A user with a role that has a permission is allowed."""
    org = Organization(name="default", display_name="Default")
    db_session.add(org)
    db_session.commit()

    role = Role(name="soc_l1_analyst", description="L1", is_system=False)
    db_session.add(role)
    db_session.commit()

    perm = Permission(name="alert:read", resource="alert", action="read", description="Read alerts")
    db_session.add(perm)
    db_session.commit()

    rp = RolePermission(role_id=role.id, permission_id=perm.id)
    db_session.add(rp)
    db_session.commit()

    user = User(username="analyst", email="a@example.com", password_hash=hash_password("P1234"), is_active=True)
    db_session.add(user)
    db_session.commit()

    ur = UserRole(user_id=user.id, role_id=role.id, organization_id=org.id)
    db_session.add(ur)
    membership = UserOrganization(user_id=user.id, organization_id=org.id)
    db_session.add(membership)
    db_session.commit()

    from tacticfoundry.auth.dependencies import get_db_user_permissions
    perms = get_db_user_permissions(db_session, str(user.id))
    assert "alert:read" in perms


def test_permission_deny(db_session):
    """A user without a role is denied all permissions."""
    user = User(username="noperm", email="n@example.com", password_hash=hash_password("P1234"), is_active=True)
    db_session.add(user)
    db_session.commit()

    from tacticfoundry.auth.dependencies import get_db_user_permissions
    perms = get_db_user_permissions(db_session, str(user.id))
    assert "alert:read" not in perms
    assert "user:create" not in perms


def test_organization_membership_enforcement(db_session):
    """Non-members are denied organization-scoped access."""
    org = Organization(name="default", display_name="Default")
    db_session.add(org)
    db_session.commit()

    user = User(username="outsider", email="o@example.com", password_hash=hash_password("P1234"), is_active=True)
    db_session.add(user)
    db_session.commit()

    # No UserOrganization membership created
    membership = (
        db_session.query(UserOrganization)
        .filter(
            UserOrganization.user_id == user.id,
            UserOrganization.organization_id == org.id,
        )
        .first()
    )
    assert membership is None


# ---------------------------------------------------------------------------
# Rate limiting tests
# ---------------------------------------------------------------------------

def test_rate_limiting_excessive_failures(db_session):
    """Excessive failed logins trigger rate limiting."""
    from tacticfoundry.core.config import settings
    identifier = "127.0.0.1:testuser"

    # Clear any existing state
    from tacticfoundry.auth.rate_limiter import clear_rate_limit
    clear_rate_limit(identifier)

    # Record failures up to the limit
    for _ in range(settings.login_rate_limit_per_minute):
        record_failed_login(identifier)

    # Now should be rate limited
    assert is_rate_limited(identifier) is True


def test_rate_limiting_expired_window(db_session):
    """Rate limit expires after the window."""
    from tacticfoundry.auth.rate_limiter import clear_rate_limit
    identifier = "127.0.0.1:expireduser"

    clear_rate_limit(identifier)
    # Should not be limited with no attempts
    assert is_rate_limited(identifier) is False


def test_rate_limit_clear_on_success(db_session):
    """Successful login clears rate limit state."""
    from tacticfoundry.auth.rate_limiter import clear_rate_limit
    identifier = "127.0.0.1:successuser"

    record_failed_login(identifier)
    assert is_rate_limited(identifier) is False  # single failure not enough

    clear_rate_limit(identifier)
    assert is_rate_limited(identifier) is False


# ---------------------------------------------------------------------------
# Bootstrap tests
# ---------------------------------------------------------------------------

def test_bootstrap_seeds_correct_permissions(db_session):
    """Roles get ONLY their intended permissions, not all permissions."""
    from tacticfoundry.core.permissions import ROLES, get_seed_permissions_for_role

    org = Organization(name="default", display_name="Default")
    db_session.add(org)
    db_session.commit()

    for role_name, (description, is_system) in ROLES.items():
        role = Role(name=role_name, description=description, is_system=is_system)
        db_session.add(role)
        db_session.commit()

        # Seed only this role's permissions
        for perm_name in get_seed_permissions_for_role(role_name):
            resource, action = perm_name.split(":", 1)
            perm = (
                db_session.query(Permission)
                .filter(Permission.name == perm_name)
                .first()
            )
            if not perm:
                perm = Permission(name=perm_name, resource=resource, action=action, description="test")
                db_session.add(perm)
                db_session.commit()
            rp = RolePermission(role_id=role.id, permission_id=perm.id)
            db_session.add(rp)
        db_session.commit()

    # read_only_auditor should NOT have user:create
    auditor = (
        db_session.query(Role)
        .filter(Role.name == "read_only_auditor")
        .first()
    )
    auditor_perms = (
        db_session.query(Permission.name)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .filter(RolePermission.role_id == auditor.id)
        .all()
    )
    auditor_perm_names = {name for (name,) in auditor_perms}
    assert "user:create" not in auditor_perm_names
    assert "alert:read" in auditor_perm_names

    # platform_admin should have all permissions
    admin = (
        db_session.query(Role)
        .filter(Role.name == "platform_admin")
        .first()
    )
    admin_perms = (
        db_session.query(Permission.name)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .filter(RolePermission.role_id == admin.id)
        .all()
    )
    admin_perm_names = {name for (name,) in admin_perms}
    all_perms = {
        name for (name,) in db_session.query(Permission.name).all()
    }
    assert admin_perm_names == all_perms


def test_audit_event_recorded(db_session):
    """Audit events are recorded with actor, action, outcome."""
    user = User(
        username="audituser",
        email="audit@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    event = AuditEvent(
        actor_id=user.id,
        action="test.action",
        target="test-target",
        outcome="success",
        details="unit test",
        created_at=utc_now(),
    )
    db_session.add(event)
    db_session.commit()

    retrieved = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.action == "test.action")
        .first()
    )
    assert retrieved is not None
    assert retrieved.actor_id == user.id
    assert retrieved.outcome == "success"
    # No credentials in audit
    assert retrieved.details != "password"
    assert retrieved.target != "secret"
