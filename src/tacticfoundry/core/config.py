"""Environment-based application configuration.

All configuration comes from environment variables with sensible defaults.
Actual credentials are never committed — use `.env.example` as a template
and provide real values via environment or a `.env` file (gitignored).

Production settings are validated at startup. Insecure configurations
are rejected before the application serves requests.
"""

from __future__ import annotations

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings."""

    # Application
    app_name: str = "TacticFoundry"
    app_version: str = "0.1.0"
    environment: str = Field(
        default="development",
        description="development, staging, or production",
    )

    # Server
    host: str = "0.0.0.0"
    port: int = 8000

    # Database (PostgreSQL)
    database_url: str = Field(
        default="postgresql+psycopg2://tacticfoundry:tacticfoundry@localhost:5432/tacticfoundry",
        description="SQLAlchemy database URL",
    )

    # Organization (single-organization deployment)
    organization_name: str = Field(
        default="default",
        description="Name of the default organization for single-org deployment",
    )

    # Security
    secret_key: str = Field(
        default="change-me-in-production",
        description="Secret key for signing session tokens and CSRF",
    )
    session_token_pepper: str = Field(
        default="change-me-in-production",
        description="Pepper for HMAC-SHA256 session secret digests",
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
    session_token_version: int = Field(
        default=1,
        description="Current session token version; incremented on pepper rotation to invalidate all sessions",
    )
    allowed_cors_origins: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000",
        description="Comma-separated list of allowed CORS origins",
    )
    csrf_secret_key: str = Field(
        default="change-me-in-production",
        description="Secret key for CSRF token signing",
    )
    rate_limit_key: str = Field(
        default="change-me-in-production",
        description="Dedicated secret key for rate-limit bucket hashing",
    )

    # Rate limiting
    login_rate_limit_attempts: int = Field(
        default=5,
        description="Max login attempts per window before blocking",
    )
    login_rate_limit_window_seconds: int = Field(
        default=900,
        description="Rate-limit window in seconds (15 minutes)",
    )
    login_rate_limit_block_seconds: int = Field(
        default=900,
        description="Block duration in seconds after limit exceeded",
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

    @field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, v: str, info) -> str:
        """Reject default/insecure secret in production."""
        if info.data.get("environment") == "production":
            if v == "change-me-in-production" or len(v) < 32:
                raise ValueError(
                    "SECRET_KEY must be at least 32 characters and "
                    "not the default value in production"
                )
        return v

    @field_validator("session_token_pepper")
    @classmethod
    def _validate_session_token_pepper(cls, v: str, info) -> str:
        """Require a non-default session token pepper in production."""
        if info.data.get("environment") == "production":
            if v == "change-me-in-production" or len(v) < 32:
                raise ValueError(
                    "SESSION_TOKEN_PEPPER must be at least 32 characters and "
                    "not the default value in production"
                )
        return v

    @field_validator("csrf_secret_key")
    @classmethod
    def _validate_csrf_secret_key(cls, v: str, info) -> str:
        """Reject default/insecure CSRF secret in production."""
        if info.data.get("environment") == "production":
            if v == "change-me-in-production" or len(v) < 32:
                raise ValueError(
                    "CSRF_SECRET_KEY must be at least 32 characters and "
                    "not the default value in production"
                )
        return v

    @field_validator("session_cookie_samesite")
    @classmethod
    def _validate_samesite(cls, v: str) -> str:
        allowed = {"lax", "strict", "none"}
        if v.lower() not in allowed:
            raise ValueError(
                f"SESSION_COOKIE_SAMESITE must be one of {allowed}"
            )
        return v.lower()

    @field_validator("session_cookie_secure")
    @classmethod
    def _validate_cookie_secure(cls, v: bool, info) -> bool:
        """Enforce secure cookies in production."""
        if info.data.get("environment") == "production" and not v:
            raise ValueError(
                "SESSION_COOKIE_SECURE must be True in production (HTTPS only)"
            )
        return v

    @model_validator(mode="after")
    def _validate_production(self) -> "Settings":
        """Reject insecure production settings at startup."""
        if self.environment == "production":
            if self.session_cookie_secure is not True:
                raise ValueError(
                    "SESSION_COOKIE_SECURE must be True in production"
                )
            if self.session_cookie_samesite not in ("strict", "lax"):
                raise ValueError(
                    "SESSION_COOKIE_SAMESITE must be 'strict' or 'lax' in production"
                )
            if "change-me" in (self.secret_key or ""):
                raise ValueError("SECRET_KEY must not use default in production")
            if "change-me" in (self.session_token_pepper or ""):
                raise ValueError(
                    "SESSION_TOKEN_PEPPER must not use default in production"
                )
            if "change-me" in (self.csrf_secret_key or ""):
                raise ValueError("CSRF_SECRET_KEY must not use default in production")
            if "change-me" in (self.rate_limit_key or ""):
                raise ValueError("RATE_LIMIT_KEY must not use default in production")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        """Return parsed CORS origins."""
        return [o.strip() for o in self.allowed_cors_origins.split(",") if o.strip()]


settings = Settings()
