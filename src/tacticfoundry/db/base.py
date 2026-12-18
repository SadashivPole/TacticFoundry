"""Database configuration and session management."""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from tacticfoundry.core.config import settings


class Base(DeclarativeBase):
    """SQLAlchemy declarative base for all TacticFoundry models."""


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine.

    Connection failure raises immediately so callers can handle it
    explicitly rather than silently degrading.
    """
    url = database_url or settings.database_url
    return create_engine(url, pool_pre_ping=True)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a bound session factory."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


engine = create_db_engine()
SessionLocal = create_session_factory(engine)


def get_db() -> Session:
    """Yield a database session and ensure it is closed.

    Intended for use as a FastAPI dependency.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
