"""Unit tests for Docker deployment configuration.

Runs without Docker — validates Dockerfile structure and docker-compose.yml.
"""

from __future__ import annotations

from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestDockerfile:
    """Tests for Dockerfile structure."""

    def test_dockerfile_exists(self):
        """Test that Dockerfile exists at project root."""
        dockerfile = PROJECT_ROOT / "Dockerfile"
        assert dockerfile.exists(), "Dockerfile not found at project root"
        assert dockerfile.is_file()

    def test_dockerfile_has_build_and_runtime_stages(self):
        """Test that Dockerfile uses multi-stage build."""
        content = (PROJECT_ROOT / "Dockerfile").read_text()
        assert "FROM python:3.12-slim AS builder" in content
        assert "FROM python:3.12-slim AS runtime" in content

    def test_dockerfile_uses_non_root_user(self):
        """Test that Dockerfile creates and uses a non-root user."""
        content = (PROJECT_ROOT / "Dockerfile").read_text()
        assert "tacticfoundry" in content
        assert "USER tacticfoundry" in content

    def test_dockerfile_exposes_port_8000(self):
        """Test that Dockerfile exposes port 8000."""
        content = (PROJECT_ROOT / "Dockerfile").read_text()
        assert "EXPOSE 8000" in content

    def test_dockerfile_has_healthcheck(self):
        """Test that Dockerfile has a HEALTHCHECK directive."""
        content = (PROJECT_ROOT / "Dockerfile").read_text()
        assert "HEALTHCHECK" in content
        assert "/health" in content

    def test_dockerfile_copies_app_code(self):
        """Test that Dockerfile copies application code."""
        content = (PROJECT_ROOT / "Dockerfile").read_text()
        assert "COPY --chown=tacticfoundry:tacticfoundry src/" in content
        assert "COPY --chown=tacticfoundry:tacticfoundry alembic/" in content

    def test_dockerfile_runs_uvicorn(self):
        """Test that Dockerfile runs uvicorn."""
        content = (PROJECT_ROOT / "Dockerfile").read_text()
        assert "uvicorn" in content
        assert "tacticfoundry.api.app:app" in content


class TestDockerCompose:
    """Tests for docker-compose.yml structure."""

    def test_docker_compose_exists(self):
        """Test that docker-compose.yml exists at project root."""
        compose = PROJECT_ROOT / "docker-compose.yml"
        assert compose.exists(), "docker-compose.yml not found at project root"
        assert compose.is_file()

    def test_docker_compose_has_postgres(self):
        """Test that docker-compose has postgres service."""
        import yaml

        content = (PROJECT_ROOT / "docker-compose.yml").read_text()
        compose = yaml.safe_load(content)
        assert "services" in compose
        assert "postgres" in compose["services"]
        assert compose["services"]["postgres"]["image"] == "postgres:15-alpine"

    def test_docker_compose_has_app_service(self):
        """Test that docker-compose has tacticfoundry app service."""
        import yaml

        content = (PROJECT_ROOT / "docker-compose.yml").read_text()
        compose = yaml.safe_load(content)
        assert "tacticfoundry" in compose["services"]
        app = compose["services"]["tacticfoundry"]
        assert app["build"] == "."
        assert "8000:8000" in app["ports"]
        assert "depends_on" in app

    def test_docker_compose_app_depends_on_postgres(self):
        """Test that app service depends on postgres being healthy."""
        import yaml

        content = (PROJECT_ROOT / "docker-compose.yml").read_text()
        compose = yaml.safe_load(content)
        app = compose["services"]["tacticfoundry"]
        depends_on = app.get("depends_on", {})
        postgres_condition = depends_on.get("postgres", {})
        if isinstance(postgres_condition, dict):
            assert postgres_condition.get("condition") == "service_healthy"
        elif isinstance(postgres_condition, str):
            assert postgres_condition == "postgres"


class TestDockerIgnore:
    """Tests for .dockerignore file."""

    def test_dockerignore_exists(self):
        """Test that .dockerignore exists."""
        dockerignore = PROJECT_ROOT / ".dockerignore"
        assert dockerignore.exists(), ".dockerignore not found at project root"

    def test_dockerignore_excludes_cache(self):
        """Test that .dockerignore excludes Python cache."""
        content = (PROJECT_ROOT / ".dockerignore").read_text()
        assert "__pycache__" in content
        assert "*.py[cod]" in content

    def test_dockerignore_excludes_env(self):
        """Test that .dockerignore excludes env files."""
        content = (PROJECT_ROOT / ".dockerignore").read_text()
        assert ".env" in content
        assert ".venv" in content or "venv/" in content
