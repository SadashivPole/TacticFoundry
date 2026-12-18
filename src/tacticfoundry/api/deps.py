"""FastAPI dependencies."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends
from sqlalchemy.orm import Session

from tacticfoundry.db.base import get_db

# Re-export for convenience
DBSession = Annotated[Session, Depends(get_db)]
