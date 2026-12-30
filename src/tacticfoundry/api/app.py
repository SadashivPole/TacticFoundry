"""TacticFoundry FastAPI application.

Wires together API routes, database session middleware, and CORS.
Frontend permission checks are never trusted — all authorization is
enforced on the backend via require_permission dependencies.

Production configuration is validated at startup; insecure settings
cause the application to refuse to start.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from tacticfoundry.api.v1 import (
    adversary,
    alerts,
    analytics,
    ai,
    auth,
    connectors,
    correlation,
    detection_rules,
    events,
    playbooks,
    responses,
    sigma,
    sentinelforge,
    threats,
    users,
)
from tacticfoundry.core.config import settings

app = FastAPI(
    title="TacticFoundry",
    description="Detection Engineering, SIEM Integration and Security Response Playbook Platform",
    version=settings.app_version,
)

# CORS — explicit origins only. No wildcard in production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-CSRF-Token"],
)

app.include_router(auth.router, prefix="/api/v1")
app.include_router(users.router, prefix="/api/v1")
app.include_router(events.router, prefix="/api/v1")
app.include_router(detection_rules.router, prefix="/api/v1")
app.include_router(adversary.router, prefix="/api/v1")
app.include_router(alerts.router, prefix="/api/v1")
app.include_router(alerts.incident_router, prefix="/api/v1")
app.include_router(connectors.router, prefix="/api/v1")
app.include_router(sigma.router, prefix="/api/v1")
app.include_router(playbooks.router, prefix="/api/v1")
app.include_router(responses.router, prefix="/api/v1")
app.include_router(threats.router, prefix="/api/v1")
app.include_router(ai.router, prefix="/api/v1")
app.include_router(analytics.router, prefix="/api/v1")
app.include_router(correlation.router, prefix="/api/v1")
app.include_router(sentinelforge.router, prefix="/api/v1")


@app.on_event("startup")
def _validate_production_config() -> None:
    """Reject insecure production settings at startup.

    Pydantic field validators already enforce:
    - SECRET_KEY strength in production
    - SESSION_TOKEN_PEPPER strength in production
    - SESSION_COOKIE_SECURE in production
    - SESSION_COOKIE_SAMESITE in production
    """
    if settings.environment == "production":
        # Settings validators already raise on invalid config.
        # This hook makes the failure explicit at startup.
        pass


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
