"""Shared test helpers for integration tests."""

from __future__ import annotations

from uuid import uuid4

from tacticfoundry.auth.service import create_csrf_token, create_session
from tacticfoundry.core.config import settings
from tacticfoundry.db.models import Organization, Role, User, UserOrganization, UserRole
from sqlalchemy import select


def make_user_and_session(db_session) -> tuple[str, str, str]:
    """Create a test user and session, returning (composite_token, csrf_raw, session_id).

    The user is created in the organization configured by
    settings.organization_name. The organization is created if it does not
    already exist, so multiple users can share the same org without
    duplicate creation.
    """
    org = (
        db_session.query(Organization)
        .filter(Organization.name == settings.organization_name)
        .first()
    )
    if org is None:
        org = Organization(
            name=settings.organization_name,
            display_name=settings.organization_name.title(),
        )
        db_session.add(org)
        db_session.flush()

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
        organization_id=org.id,
    )
    db_session.add(uo)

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
        organization_id=org.id,
    )
    db_session.add(user_role)
    db_session.flush()

    db_session_obj, composite_token = create_session(
        db_session, user, ip_address="127.0.0.1", user_agent="test-agent"
    )
    csrf_raw = create_csrf_token(db_session, db_session_obj)
    return composite_token, csrf_raw, str(user.id)
