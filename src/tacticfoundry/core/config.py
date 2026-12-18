"""Environment-based application configuration.

All configuration comes from environment variables with sensible defaults.
Actual credentials are never committed — use `.env.example` as a template
and provide real values via environment or a `.env` file (gitignored).
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings."""

    # Application
    app_name: str = "TacticFoundry"
    app_version: str = "0.1.0"
    environment: str = Field(default="development", description="development, staging, or production")

    # Server
    host: str = "0.0.0.0"
    port: int = 8000

    # Database (PostgreSQL)
    database_url: str = Field(
        default="postgresql+psycopg2://tacticfoundry:tacticfoundry@localhost:5432/tacticfoundry",
        description="SQLAlchemy database URL",
    )

    # Security
    secret_key: str = Field(
        default="change-me-in-production",
        description="Secret key for signing session tokens and CSRF",
    )
    session_ttl_seconds: int = Field(
        default=3600,
        description="Session lifetime in seconds",
    )
    session_cookie_name: str = Field(
        default="tacticfoundry_session",
        description="Session cookie name",
    )
    session_cookie_secure: bool = Field(
        default=False,
        description="Set to True in production (HTTPS only)",
    )
    session_cookie_samesite: str = Field(
        default="lax",
        description="lax, strict, or none",
    )

    # Rate limiting
    login_rate_limit_per_minute: int = Field(
        default=10,
        description="Max login attempts per minute per IP",
    )

    # Bootstrap
    bootstrap_admin_email: str = Field(
        default="admin@tacticfoundry.local",
        description="Email for the bootstrapped admin user",
    )
    bootstrap_admin_username: str = Field(
        default="admin",
        description="Username for the bootstrapped admin user",
    )

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "extra": "ignore",
    }


settings = Settings()
