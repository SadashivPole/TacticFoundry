"""PostgreSQL integration test fixtures and conftest."""

from __future__ import annotations

from typing import Generator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from tacticfoundry.core.config import settings
from tacticfoundry.db.base import Base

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
