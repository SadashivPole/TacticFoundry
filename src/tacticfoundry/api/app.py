"""TacticFoundry FastAPI application.

Wires together API routes, database session middleware, and CORS.
Frontend permission checks are never trusted — all authorization is
enforced on the backend via require_permission dependencies.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from tacticfoundry.api.v1 import auth, users
from tacticfoundry.core.config import settings

app = FastAPI(
    title="TacticFoundry",
    description="Detection Engineering, SIEM Integration and Security Response Playbook Platform",
    version=settings.app_version,
)

# CORS — restrict in production. Development allows localhost origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-CSRF-Token"],
)

app.include_router(auth.router, prefix="/api/v1")
app.include_router(users.router, prefix="/api/v1")


@app.get("/health", tags=["system"])
def health():
    """Health check endpoint."""
    return {"status": "ok", "service": "tacticfoundry"}


@app.get("/", tags=["system"])
def root():
    return {
        "service": "TacticFoundry",
        "version": settings.app_version,
        "docs": "/docs",
    }
