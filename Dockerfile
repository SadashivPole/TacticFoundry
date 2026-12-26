# syntax=docker/dockerfile:1
# TacticFoundry — Production Dockerfile
# Multi-stage build: build stage + runtime stage

# ------------------------------------------------------------
# Build stage
# ------------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

# Install system dependencies for building
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY pyproject.toml ./
RUN pip install --upgrade pip && \
    pip install --user --no-deps -e . && \
    pip install --user --no-deps \
    psycopg2-binary \
    passlib[bcrypt] \
    pydantic-settings

# ------------------------------------------------------------
# Runtime stage
# ------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/root/.local/bin:$PATH

WORKDIR /app

# Install runtime dependencies only
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r tacticfoundry && \
    useradd -r -g tacticfoundry -d /app -s /sbin/nologin tacticfoundry

# Copy installed packages from builder
COPY --from=builder /root/.local /root/.local

# Copy application code
COPY --chown=tacticfoundry:tacticfoundry src/ ./src/
COPY --chown=tacticfoundry:tacticfoundry alembic/ ./alembic/
COPY --chown=tacticfoundry:tacticfoundry pyproject.toml ./

USER tacticfoundry

# Expose API port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Run the API server
ENTRYPOINT ["python", "-m", "uvicorn", "tacticfoundry.api.app:app"]
CMD ["--host", "0.0.0.0", "--port", "8000"]
