"""PostgreSQL integration test fixtures and conftest."""

from __future__ import annotations

from typing import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from tacticfoundry.api.app import app
from tacticfoundry.api.deps import get_db
from tacticfoundry.core.config import settings
from tacticfoundry.db.base import Base, SessionLocal

engine = create_engine(settings.database_url)
TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


@pytest.fixture(scope="session")
def db_engine():
    """Provide the SQLAlchemy engine (schema already migrated)."""
    yield engine


@pytest.fixture
def db_session(db_engine) -> Generator[Session, None, None]:
    """Provide a transactional session for each test.

    Rolls back after each test to keep tests isolated.
    Uses an independent session (not bound to an external connection)
    so that session.commit() in test code doesn't break fixture teardown.
    """
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.rollback()
        session.close()


@pytest.fixture
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient with the db_session dependency override."""

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def clean_rate_limiters():
    """Clear all rate limiter data before each test for isolation.

    Rate limiter functions use SessionLocal() which commits independently
    of db_session, so rate limiter data persists across tests. This fixture
    ensures each test starts with a clean rate limiter state.
    """
    from tacticfoundry.db.models import RateLimitBucket
    db = SessionLocal()
    try:
        db.query(RateLimitBucket).delete()
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


@pytest.fixture(autouse=True)
def clean_tables(db_session: Session):
    """Delete all rows from all tables after each test for isolation."""
    yield
    from sqlalchemy import delete

    for table in reversed(Base.metadata.sorted_tables):
        if table.name == "alembic_version":
            continue
        db_session.execute(delete(table))
    db_session.commit()


@pytest.fixture
def auth_headers() -> dict[str, str]:
    """Provide authentication header configuration for integration tests.

    Returns a dict with the session cookie name configured in settings.
    Tests create their own users/sessions via _make_user_and_session and use
    this fixture to construct the Cookie header.
    """
    return {"session_cookie_name": settings.session_cookie_name}
