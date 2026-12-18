"""PostgreSQL integration tests for authentication, sessions, and RBAC.

These tests require a running PostgreSQL service (docker-compose up).
They are marked 'integration' and run against a real database.
"""

from __future__ import annotations

from tacticfoundry.auth.service import (
    authenticate_user,
    create_session,
    hash_password,
    revoke_session,
    validate_session_hash,
    verify_password,
)
from tacticfoundry.db.models import AuditEvent, Organization, Role, User, UserRole
from tacticfoundry.db.models.base import utc_now


def test_user_creation_and_password_hashing(db_session):
    """A created user stores an Argon2id hash, never plaintext."""
    org = Organization(name="test-org", display_name="Test Org")
    db_session.add(org)
    db_session.commit()

    user = User(
        username="alice",
        email="alice@example.com",
        password_hash=hash_password("Str0ng!Pass"),
        full_name="Alice",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    assert user.id is not None
    assert user.password_hash != "Str0ng!Pass"
    assert verify_password("Str0ng!Pass", user.password_hash) is True
    assert verify_password("wrong", user.password_hash) is False


def test_authenticate_user_success_and_failure(db_session):
    """authenticate_user returns the user on success, None on failure."""
    user = User(
        username="bob",
        email="bob@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    # Success
    result = authenticate_user(db_session, "bob", "Pass1234")
    assert result is not None
    assert result.id == user.id

    # Wrong password
    result = authenticate_user(db_session, "bob", "WrongPass")
    assert result is None

    # Unknown user
    result = authenticate_user(db_session, "nope", "Pass1234")
    assert result is None


def test_session_create_validate_revoke(db_session):
    """Session lifecycle: create, validate, revoke."""
    user = User(
        username="carol",
        email="carol@example.com",
        password_hash=hash_password("Pass1234"),
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    db_session_obj, raw_token = create_session(db_session, user, ttl_seconds=3600)

    # Validate
    stored_hash = db_session_obj.token_hash
    found = validate_session_hash(db_session, raw_token, stored_hash)
    assert found is not None
    assert found.id == db_session_obj.id

    # Revoke
    revoke_session(db_session, db_session_obj)
    found_after_revoke = validate_session_hash(db_session, raw_token, stored_hash)
    assert found_after_revoke is None


def test_audit_event_recorded(db_session):
    """Audit events are recorded with actor, action, outcome."""
    user = User(
        username="dave",
        email="dave@example.com",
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
