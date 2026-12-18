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
    """
    connection = engine.connect()
    transaction = connection.begin()
    session = TestingSessionLocal(bind=connection)
    yield session
    session.close()
    transaction.rollback()
    connection.close()
