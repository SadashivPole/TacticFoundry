# TacticFoundry

**Open-Source Detection Engineering, SIEM Integration & Security Response Playbook Platform**

TacticFoundry helps cybersecurity teams author, validate, deploy, and manage security detections and incident investigation workflows. It integrates with existing SIEM investments rather than replacing them, adding structured detection lifecycle management with strict security boundaries and auditability.

---

## Project Status

| Attribute | Value |
|-----------|-------|
| **License** | Apache License 2.0 |
| **Default Branch** | `main` |
| **Python** | 3.11+ |
| **Database** | PostgreSQL 15+ |
| **CI** | GitHub Actions (Python 3.11–3.14 matrix), 558 tests passing per version |
| **Container** | Multi-stage Docker build, non-root runtime |

---

## Capability Matrix

| Capability | Description | Evidence |
|------------|-------------|----------|
| **Secure Authentication** | Cookie + Bearer session management with CSRF protection, Argon2id password hashing, RBAC | `/api/v1/auth/*` endpoints |
| **CSRF Token Rotation** | Atomic, concurrent-safe token rotation with PostgreSQL row-lock contention proof | `POST /api/v1/auth/csrf-token` |
| **Rate Limiting** | Per-IP and per-account buckets with lockout, exponential backoff, transactional consistency | Configurable via `RATE_LIMIT_KEY` |
| **RBAC** | Granular roles with deny-by-default permissions, org-scoped assignments, self-escalation prevention | `role.py`, `permission.py`, `user_role.py` |
| **Audit Logging** | Immutable security event tracking for authz, detection changes, and response actions | `session.py`, `login_attempt.py` |
| **Event Ingestion** | OCSF-aligned event model, ingestion pipeline, normalization, MITRE ATT&CK enrichment | `POST /api/v1/events` |
| **Durable Outbox** | PostgreSQL-backed retry publisher with dead-lettering for event delivery | `outbox_consumer.py` |
| **Detection Rules** | CRUD API for detection rules with Sigma rule import and evaluation engine | `detection/evaluator.py`, `detection/sigma.py` |
| **Detection Correlation** | Multi-event correlation with ordered sequences, time windows, attribute grouping, Sigma-compatible evaluation | `detection/correlation.py` |
| **Adversary Simulation** | Atomic attack simulation (MITRE ATT&CK techniques) with detection coverage reporting | `detection/adversary.py` |
| **SIEM Connectors** | Splunk HEC connector for event ingestion into TacticFoundry | `POST /api/v1/connectors/splunk/ingest` |
| **Alerts & Incidents** | Full CRUD for alerts and incidents with filtering | `alerts/`, `incidents/` modules |
| **Playbooks** | Declarative investigation playbooks for standardized response | `playbooks/` module |
| **Response Automation** | Controlled response actions with audit trail | `responses/` module |
| **Threat Intelligence** | Threat indicator management | `ti/` module |
| **AI-Assisted Investigation** | LLM-augmented investigation workflows | `ai/` module |
| **SOC Analytics & Reporting** | Analytics and reporting dashboards | `M` module |

---

## Architecture

### Module Roadmap (A–M)

| Module | Name | Status |
|--------|------|--------|
| A | Detection Content Factory | Complete |
| B | Detection Validation Engine | Complete |
| C | Detection-as-Code CI/CD | Complete |
| D | Adversary Simulation | Complete |
| E | Telemetry Ingestion & Normalization | Complete |
| F | Multi-SIEM Connector Framework | Complete (Splunk HEC) |
| G | Detection & Correlation Engine | Complete |
| H | Alert & Incident Management | Complete |
| I | Security Response Playbook Engine | Complete |
| J | Controlled Response Automation | Complete |
| K | Threat Intelligence | Complete |
| L | AI-Assisted Investigation | Complete |
| M | SOC Analytics & Reporting | Complete |

### Technology Stack

| Layer | Technology |
|-------|------------|
| API Framework | FastAPI + Pydantic v2 |
| Database | PostgreSQL 15+ (migrations via Alembic) |
| ORM | SQLAlchemy 2.x |
| Password Hashing | Argon2id (via passlib) |
| Session Tokens | HMAC-SHA256 with pepper |
| Testing | pytest (unit + integration against real PostgreSQL) |
| Containerization | Docker (multi-stage build, non-root runtime) |
| CI/CD | GitHub Actions |

### Directory Structure

```
TacticFoundry/
├── src/tacticfoundry/        # Application source code
│   ├── api/                  # FastAPI routes & dependencies
│   ├── core/                 # Configuration & security settings
│   ├── db/                   # Database models & base
│   ├── detection/            # Detection engine (Sigma, evaluator, correlation, adversary, factory)
│   ├── ingest/               # Event ingestion, normalization, MITRE enrichment, outbox
│   ├── alerts/               # Module H: Alert service
│   ├── incidents/            # Module H: Incident service
│   ├── playbooks/            # Module I: Playbook engine
│   ├── responses/            # Module J: Response automation
│   ├── ti/                   # Module K: Threat intelligence
│   ├── ai/                   # Module L: AI-assisted investigation
│   └── cli.py                # Command-line interface
├── alembic/                  # Database migrations
├── detection-content/        # Sigma YAML and SIEM rule content
├── playbooks/                # Declarative investigation playbooks
├── synthetic-lab-fixtures/   # Redacted telemetry for testing
├── tests/                    # Unit and integration tests
├── docs/                     # Architecture, project status, security policy
├── docker-compose.yml        # Local PostgreSQL + application
├── Dockerfile                # Multi-stage production Dockerfile
├── pyproject.toml            # Project configuration
├── alembic.ini               # Alembic configuration
└── README.md                 # This file
```

---

## Quick Start

### Option 1: Docker Compose (Recommended)

```bash
# Clone the repository
git clone https://github.com/SadashivPole/TacticFoundry.git
cd TacticFoundry

# Copy environment template (Windows: Copy-Item .env.example .env)
cp .env.example .env

# Replace all placeholder secrets in .env with real values before starting:
# - POSTGRES_PASSWORD must match the password in DATABASE_URL
# - DATABASE_URL hostname is 'postgres' when running inside Docker Compose
#   (Docker Compose service name resolves the container)
#   Use 'localhost' when running Python outside Docker.
#   Example: DATABASE_URL=postgresql+psycopg2://tacticfoundry:password@localhost:5432/tacticfoundry

# Start PostgreSQL and the application
docker compose up -d

# Verify containers are healthy
docker compose ps

# Access the API documentation
# Open http://localhost:8000/docs
```

### Option 2: Local Development

```bash
# Clone the repository
git clone https://github.com/SadashivPole/TacticFoundry.git
cd TacticFoundry

# Create and activate a virtual environment
python -m venv .venv

# Linux/macOS:
source .venv/bin/activate

# Windows:
.venv\Scripts\activate

# Install the package with test dependencies
pip install -e ".[test]"

# Run database migrations
alembic upgrade head

# Run the test suite
pytest

# Start the development server
uvicorn tacticfoundry.api.app:app --reload --host 0.0.0.0 --port 8000

# Open http://localhost:8000/docs
```

---

## Configuration

### Environment Variables

| Variable | Description | Default | Required in Production |
|----------|-------------|---------|------------------------|
| `DATABASE_URL` | SQLAlchemy database URL | `postgresql+psycopg2://tacticfoundry:***@localhost:5432/tacticfoundry` | Yes |
| `ENVIRONMENT` | `development`, `staging`, or `production` | `development` | Yes |
| `SECRET_KEY` | Secret key for signing session tokens and CSRF | `change-me-in-production` | Yes (min 32 chars) |
| `SESSION_TOKEN_PEPPER` | Pepper for HMAC-SHA256 session secret digests | `change-me-in-production` | Yes (min 32 chars) |
| `CSRF_SECRET_KEY` | Secret key for CSRF token signing | `change-me-in-production` | Yes (min 32 chars) |
| `RATE_LIMIT_KEY` | Dedicated secret key for rate-limit bucket hashing | `change-me-in-production` | Yes |
| `SESSION_COOKIE_SECURE` | Set to `true` in production (HTTPS only) | `false` | Yes |
| `SESSION_COOKIE_SAMESITE` | `lax`, `strict`, or `none` | `lax` | Yes |
| `BOOTSTRAP_ADMIN_EMAIL` | Email for the bootstrapped admin user | `admin@tacticfoundry.local` | No |
| `BOOTSTRAP_ADMIN_USERNAME` | Username for the bootstrapped admin user | `admin` | No |

### Docker Compose Example

```yaml
services:
  tacticfoundry:
    environment:
      DATABASE_URL: postgresql+psycopg2://tacticfoundry:<password>@postgres:5432/tacticfoundry
      ENVIRONMENT: production
      SECRET_KEY: <32+ char random string>
      SESSION_TOKEN_PEPPER: <32+ char random string>
      CSRF_SECRET_KEY: <32+ char random string>
      RATE_LIMIT_KEY: <32+ char random string>
      SESSION_COOKIE_SECURE: "true"
      SESSION_COOKIE_SAMESITE: lax
```

Generate secure values:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

---

## API Endpoints

Interactive documentation is available at `http://localhost:8000/docs` (Swagger UI) and `http://localhost:8000/redoc` once the server is running.

### Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/auth/login` | Authenticate and create session |
| `POST` | `/api/v1/auth/logout` | Revoke session |
| `GET` | `/api/v1/auth/me` | Get current user info |
| `POST` | `/api/v1/auth/password/change` | Change password |
| `POST` | `/api/v1/auth/csrf-token` | Rotate CSRF token (atomic) |

### Events (Telemetry Ingestion)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/events` | Ingest a single security event |
| `POST` | `/api/v1/events/batch` | Ingest multiple events (transactional) |
| `GET` | `/api/v1/events/{event_id}` | Retrieve a specific event |
| `GET` | `/api/v1/events` | List events with filtering |
| `POST` | `/api/v1/events/mappings` | Create/update event normalization mapping |
| `POST` | `/api/v1/events/normalize` | Normalize pending events with MITRE ATT&CK enrichment |
| `GET` | `/api/v1/events/outbox` | List durable outbox entries |
| `POST` | `/api/v1/events/outbox/publish` | Publish due outbox entries with retry logic |

### Detection Rules

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/detection-rules` | Create a detection rule |
| `GET` | `/api/v1/detection-rules` | List detection rules with filtering |
| `GET` | `/api/v1/detection-rules/{rule_id}` | Get a single detection rule |
| `PUT` | `/api/v1/detection-rules/{rule_id}` | Update a detection rule |
| `DELETE` | `/api/v1/detection-rules/{rule_id}` | Delete a detection rule |
| `POST` | `/api/v1/detection-rules/{rule_id}/evaluate` | Evaluate a rule against event data |

### Sigma Rule Import

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/sigma/import` | Import a Sigma rule YAML as a DetectionRule |

### Adversary Simulation

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/adversary/tests` | List available atomic tests |
| `POST` | `/api/v1/adversary/simulate` | Run an atomic test and evaluate detection rules |

### Correlation Rules

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/correlation/rules` | Create a correlation rule |
| `GET` | `/api/v1/correlation/rules` | List correlation rules with filtering |
| `GET` | `/api/v1/correlation/rules/{rule_id}` | Get a single correlation rule |
| `PUT` | `/api/v1/correlation/rules/{rule_id}` | Update a correlation rule |
| `DELETE` | `/api/v1/correlation/rules/{rule_id}` | Delete a correlation rule |
| `POST` | `/api/v1/correlation/evaluate` | Evaluate correlation rules against events |
| `GET` | `/api/v1/correlation/results` | List stored correlation results |

### SIEM Connectors

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/connectors` | List configured connectors |
| `POST` | `/api/v1/connectors/splunk/ingest` | Ingest Splunk HEC events |

### Alerts & Incidents

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/alerts` | Create an alert |
| `GET` | `/api/v1/alerts` | List alerts with filtering |
| `GET` | `/api/v1/alerts/{alert_id}` | Get a single alert |
| `PUT` | `/api/v1/alerts/{alert_id}` | Update an alert |
| `DELETE` | `/api/v1/alerts/{alert_id}` | Delete an alert |
| `POST` | `/api/v1/incidents` | Create an incident |
| `GET` | `/api/v1/incidents` | List incidents with filtering |
| `GET` | `/api/v1/incidents/{incident_id}` | Get a single incident |
| `PUT` | `/api/v1/incidents/{incident_id}` | Update an incident |
| `DELETE` | `/api/v1/incidents/{incident_id}` | Delete an incident |

### Playbooks

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/playbooks` | Create a playbook |
| `GET` | `/api/v1/playbooks` | List playbooks with filtering |
| `GET` | `/api/v1/playbooks/{playbook_id}` | Get a single playbook |
| `PUT` | `/api/v1/playbooks/{playbook_id}` | Update a playbook |
| `DELETE` | `/api/v1/playbooks/{playbook_id}` | Delete a playbook |

### Response Actions

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/response-actions` | Create a response action |
| `GET` | `/api/v1/response-actions` | List response actions with filtering |
| `GET` | `/api/v1/response-actions/{action_id}` | Get a single response action |
| `PUT` | `/api/v1/response-actions/{action_id}` | Update a response action |
| `DELETE` | `/api/v1/response-actions/{action_id}` | Delete a response action |

### Threat Intelligence

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/threat-indicators` | Create a threat indicator |

---

## Security Features

### Authentication
- Session cookie + Bearer token support with unambiguous credential selection
- Ambiguous credentials (both present) rejected with HTTP 401
- Malformed Bearer headers never bypass cookie CSRF validation

### CSRF Protection
- Synchronizer-token pattern with per-session HMAC-SHA256 digests
- Required for POST/PUT/PATCH/DELETE on cookie-authenticated requests
- Bearer-token authentication is CSRF-exempt
- Origin/Referer validation with trusted-origin enforcement

### Rate Limiting
- Separate buckets per source IP and per account identifier
- Combined IP+account bucket for correlated threat detection
- Atomic PostgreSQL transactions for bucket updates
- Consistent lock ordering prevents deadlocks
- Time-bounded lockout with automatic recovery

### Authorization
- Deny-by-default permission model
- Granular roles with org-scoped assignments
- Self-escalation prevention
- Role-grant validation in the same transaction as assignment

### Production Security Checklist
- [ ] `ENVIRONMENT=production`
- [ ] `SECRET_KEY` is at least 32 characters and not the default
- [ ] `SESSION_TOKEN_PEPPER` is at least 32 characters and not the default
- [ ] `CSRF_SECRET_KEY` is at least 32 characters and not the default
- [ ] `RATE_LIMIT_KEY` is not the default value
- [ ] `SESSION_COOKIE_SECURE=true`
- [ ] `SESSION_COOKIE_SAMESITE` is `strict` or `lax`
- [ ] Secrets managed via environment variables or secrets manager — never committed

---

## Testing

```bash
# Run all tests
pytest

# Run unit tests only
pytest tests/unit

# Run integration tests (requires PostgreSQL)
pytest tests/integration

# Run with coverage
pytest --cov=src/tacticfoundry
```

CI runs 558 total tests per Python version (381 unit +
    177 PostgreSQL integration tests) across Python 3.11–3.14 with integration tests against real PostgreSQL.

---

## Troubleshooting

| Issue | Cause | Solution |
|-------|-------|----------|
| `port is already allocated: 5432` | Another PostgreSQL container is using port 5432 | Stop the conflicting container: `docker stop <name> && docker rm <name>` |
| `No module named 'uvicorn'` | Missing runtime dependency | Ensure `uvicorn>=0.30` is in `pyproject.toml` and rebuilt |
| `No module named 'tacticfoundry'` | Editable install path mismatch | Use `pip install .` instead of `pip install -e .` in Docker |
| `SECRET_KEY must not use default` | Production mode with default secrets | Set `SECRET_KEY`, `SESSION_TOKEN_PEPPER`, `CSRF_SECRET_KEY`, `RATE_LIMIT_KEY` to 32+ char random values |
| `Connection refused` on port 8000 | App container not running | Check `docker compose ps` and `docker compose logs tacticfoundry` |

View logs:

```bash
docker compose logs tacticfoundry
docker compose logs tacticfoundry-postgres
```

---

## Contributing

We welcome contributions. Please see `CONTRIBUTING.md` for details on:

- Setting up your development environment
- Coding standards and style
- Submitting pull requests
- Reporting bugs and security issues

### Development Workflow

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Make your changes with tests
4. Run the test suite (`pytest`)
5. Submit a pull request

---

## License

TacticFoundry is licensed under the [Apache License 2.0](LICENSE).

---

## Security

Please disclose security vulnerabilities responsibly. See `SECURITY.md` for our security policy and supported versions.

**Never commit API keys, tokens, or lab credentials.** All secrets should be managed via environment variables or a secrets manager.

---

## Attribution

Third-party research references (SigmaHQ/sigma, pySigma, Atomic Red Team, Stratus Red Team, Elastic detection-rules, Splunk security_content) are used for research and architectural guidance only. Their licenses and attribution requirements are preserved where components are reused. TacticFoundry is an independently named product and is not affiliated with those projects.

---

**Built with ❤️ for the detection engineering community**

[Star this repo](https://github.com/SadashivPole/TacticFoundry/stargazers) • [Fork it](https://github.com/SadashivPole/TacticFoundry/fork) • [File an issue](https://github.com/SadashivPole/TacticFoundry/issues)