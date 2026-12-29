# 🛡️ TacticFoundry

**Open-Source Detection Engineering, SIEM Integration & Security Response Playbook Platform**

TacticFoundry helps cybersecurity teams author, validate, deploy, and manage security detections and incident investigation workflows. It integrates with existing SIEM investments rather than replacing them, adding structured detection lifecycle management with strict security boundaries and auditability.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15+-4169E1.svg)](https://www.postgresql.org/)
[![SQLAlchemy 2.x](https://img.shields.io/badge/SQLAlchemy-2.x-D71E00.svg)](https://www.sqlalchemy.org/)
[![Alembic](https://img.shields.io/badge/Alembic-Migrations-gray.svg)](https://alembic.sqlalchemy.org/)
[![pytest](https://img.shields.io/badge/pytest-Testing-blue.svg)](https://pytest.org/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://www.docker.com/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![CI: Passing](https://img.shields.io/badge/CI-Passing-brightgreen.svg)](https://github.com/SadashivPole/TacticFoundry/actions)

---

## 📖 Overview

TacticFoundry is a detection engineering platform for modern SOC teams. It provides the infrastructure to author, test, rotate, and manage security detections across your environment while maintaining strict security boundaries.

### Capability matrix

| Capability | Description |
|---|---|
| **Secure Authentication** | Cookie + Bearer session management with CSRF protection, Argon2id password hashing, and RBAC |
| **CSRF Token Rotation** | Atomic, concurrent-safe token rotation with PostgreSQL row-lock contention proof |
| **Rate Limiting** | Per-IP and per-account buckets with lockout, exponential backoff, transactional consistency |
| **RBAC** | Granular roles with deny-by-default permissions, org-scoped assignments |
| **Audit Logging** | Immutable security event tracking for authz, detection changes, and response actions |
| **Event Ingestion** | OCSF-aligned event model, ingestion pipeline, normalization, MITRE ATT&CK enrichment |
| **Durable Outbox** | PostgreSQL-backed retry publisher with dead-lettering for event delivery |
| **Detection Rules** | CRUD API for detection rules with Sigma rule import and evaluation engine |
| **Detection Correlation** | Multi-event correlation with ordered sequences, time windows, attribute grouping, Sigma-compatible evaluation, severity and MITRE context, evidence tracking |
| **Adversary Simulation** | Atomic attack simulation (MITRE ATT&CK techniques) with detection coverage reporting |
| **SIEM Connectors** | Splunk HEC connector for event ingestion into TacticFoundry |
| **Deployment** | Multi-stage Dockerfile, docker-compose, health checks, non-root runtime |

### Current status

| Milestone | Status | Description |
|---|---|---|
| M0–M3 | ✅ Complete | Foundation, authentication, CSRF rotation, rate limiting, RBAC |
| M4 | ✅ Complete | Event ingestion & normalization (OCSF-aligned, MITRE enrichment, durable outbox) |
| M5 | ✅ Complete | Detection rules (model, CRUD, Sigma import, evaluation), adversary simulation, Splunk HEC connector, deployment |
| M6–M21 | ✅ Complete | Modules G–M: correlation, alerts & incidents, playbooks, response automation, threat intel, AI investigation, SOC analytics |

CI: **278 unit tests passing** across Python 3.11–3.14. Integration tests run against real PostgreSQL.

---

## 🚀 Quick Start

### Prerequisites

- Python 3.11 or higher
- PostgreSQL 15+
- pip

### Installation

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
```

### Running with Docker

```bash
# Start PostgreSQL and the application
docker-compose up -d

# Access the API documentation
# Open http://localhost:8000/docs
```

### Running the Application (development)

```bash
# Start the development server
uvicorn tacticfoundry.api.app:app --reload --host 0.0.0.0 --port 8000

# Open http://localhost:8000/docs
```

---

## 🏗️ Architecture

TacticFoundry follows a modular, defense-in-depth architecture.

### Baseline stack

| Layer | Technology |
|---|---|
| **API Framework** | FastAPI + Pydantic v2 |
| **Database** | PostgreSQL 15+ (migrations via Alembic) |
| **ORM** | SQLAlchemy 2.x |
| **Password Hashing** | Argon2id (via passlib) |
| **Session Tokens** | HMAC-SHA256 with pepper |
| **Testing** | pytest (unit + integration against real PostgreSQL) |
| **Containerization** | Docker (multi-stage build, non-root runtime) |
| **CI/CD** | GitHub Actions (Python 3.11–3.14 matrix) |

### Module roadmap (A–M)

| Module | Name | Status |
|---|---|---|
| A | Detection Content Factory | ✅ Complete |
| B | Detection Validation Engine | ✅ Complete |
| C | Detection-as-Code CI/CD | ✅ Complete |
| D | Adversary Simulation | ✅ Complete |
| E | Telemetry Ingestion & Normalization | ✅ Complete |
| F | Multi-SIEM Connector Framework | ✅ Complete (Splunk HEC) |
| G | Detection & Correlation Engine | ✅ Complete |
| H | Alert & Incident Management | ✅ Complete |
| I | Security Response Playbook Engine | ✅ Complete |
| J | Controlled Response Automation | ✅ Complete |
| K | Threat Intelligence | ✅ Complete |
| L | AI-Assisted Investigation | ✅ Complete |
| M | SOC Analytics & Reporting | ✅ Complete |

---

## 🔐 Security Features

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

---

## 📡 API Endpoints

### Authentication

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/auth/login` | Authenticate and create session |
| `POST` | `/api/v1/auth/logout` | Revoke session |
| `GET` | `/api/v1/auth/me` | Get current user info |
| `POST` | `/api/v1/auth/password/change` | Change password |
| `POST` | `/api/v1/auth/csrf-token` | Rotate CSRF token (atomic) |

### Events (M4 — Telemetry Ingestion)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/events` | Ingest a single security event |
| `POST` | `/api/v1/events/batch` | Ingest multiple events (transactional) |
| `GET` | `/api/v1/events/{event_id}` | Retrieve a specific event |
| `GET` | `/api/v1/events` | List events with filtering |
| `POST` | `/api/v1/events/mappings` | Create/update event normalization mapping |
| `POST` | `/api/v1/events/normalize` | Normalize pending events with MITRE ATT&CK enrichment |
| `GET` | `/api/v1/events/outbox` | List durable outbox entries |
| `POST` | `/api/v1/events/outbox/publish` | Publish due outbox entries with retry logic |

### Detection Rules (M5 — Detection-as-Code CI/CD)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/detection-rules` | Create a detection rule |
| `GET` | `/api/v1/detection-rules` | List detection rules with filtering |
| `GET` | `/api/v1/detection-rules/{rule_id}` | Get a single detection rule |
| `PUT` | `/api/v1/detection-rules/{rule_id}` | Update a detection rule |
| `DELETE` | `/api/v1/detection-rules/{rule_id}` | Delete a detection rule |
| `POST` | `/api/v1/detection-rules/{rule_id}/evaluate` | Evaluate a rule against event data |

### Sigma Rule Import

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/sigma/import` | Import a Sigma rule YAML as a DetectionRule |

### Adversary Simulation

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/adversary/tests` | List available atomic tests |
| `POST` | `/api/v1/adversary/simulate` | Run an atomic test and evaluate detection rules |

### Detection Correlation (Module G)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/correlation/rules` | Create a correlation rule |
| `GET` | `/api/v1/correlation/rules` | List correlation rules with filtering |
| `GET` | `/api/v1/correlation/rules/{rule_id}` | Get a single correlation rule |
| `PUT` | `/api/v1/correlation/rules/{rule_id}` | Update a correlation rule |
| `DELETE` | `/api/v1/correlation/rules/{rule_id}` | Delete a correlation rule |
| `POST` | `/api/v1/correlation/evaluate` | Evaluate correlation rules against events |
| `GET` | `/api/v1/correlation/results` | List stored correlation results |
| `GET` | `/api/v1/correlation/results/{result_id}` | Get a single correlation result |

### SIEM Connectors

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/connectors` | List configured connectors |
| `POST` | `/api/v1/connectors/splunk/ingest` | Ingest Splunk HEC events |

### Alerts & Incidents (Module H)

| Method | Endpoint | Description |
|---|---|---|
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

### Playbooks (Module I)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/playbooks` | Create a playbook |
| `GET` | `/api/v1/playbooks` | List playbooks with filtering |
| `GET` | `/api/v1/playbooks/{playbook_id}` | Get a single playbook |
| `PUT` | `/api/v1/playbooks/{playbook_id}` | Update a playbook |
| `DELETE` | `/api/v1/playbooks/{playbook_id}` | Delete a playbook |

### Response Actions (Module J)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/response-actions` | Create a response action |
| `GET` | `/api/v1/response-actions` | List response actions with filtering |
| `GET` | `/api/v1/response-actions/{action_id}` | Get a single response action |
| `PUT` | `/api/v1/response-actions/{action_id}` | Update a response action |
| `DELETE` | `/api/v1/response-actions/{action_id}` | Delete a response action |

### Threat Intelligence (Module K)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/threat-indicators` | Create a threat indicator |
| `GET` | `/api/v1/threat-indicators` | List threat indicators with filtering |
| `GET` | `/api/v1/threat-indicators/{indicator_id}` | Get a single threat indicator |
| `PUT` | `/api/v1/threat-indicators/{indicator_id}` | Update a threat indicator |
| `DELETE` | `/api/v1/threat-indicators/{indicator_id}` | Delete a threat indicator |

### AI-Assisted Investigation (Module L)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/ai-suggestions` | Create an AI suggestion |
| `GET` | `/api/v1/ai-suggestions` | List AI suggestions with filtering |
| `GET` | `/api/v1/ai-suggestions/{suggestion_id}` | Get a single AI suggestion |
| `PUT` | `/api/v1/ai-suggestions/{suggestion_id}` | Update an AI suggestion |
| `DELETE` | `/api/v1/ai-suggestions/{suggestion_id}` | Delete an AI suggestion |

### SOC Analytics & Reporting (Module M)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/analytics/metrics` | SOC metrics (counts by severity, status, type) |
| `GET` | `/api/v1/analytics/alerts/summary` | Recent alerts summary |

### Health

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Service health check |
| `GET` | `/` | Service info |

---

## 🧪 Testing

TacticFoundry uses pytest with a PostgreSQL integration test database. All integration tests run against a real PostgreSQL service.

```bash
# Run all tests
pytest

# Run unit tests only
pytest tests/unit/

# Run integration tests only
pytest tests/integration/

# Run with coverage
pytest --cov=tacticfoundry --cov-report=html
```

CI runs on Python 3.11, 3.12, 3.13, and 3.14.

---

## 📁 Repository Structure

```
TacticFoundry/
├── src/tacticfoundry/         # Python package
│   ├── api/                   # FastAPI routes & dependencies
│   │   ├── app.py             # FastAPI application
│   │   ├── deps.py            # DB session & auth dependencies
│   │   └── v1/
│   │       ├── auth.py                # Authentication endpoints
│   │       ├── users.py               # User management endpoints
│   │       ├── events.py              # Event ingestion endpoints
│   │       ├── event_schemas.py       # Event request/response schemas
│   │       ├── detection_rules.py     # Detection rule CRUD + evaluate
│   │       ├── detection_rule_schemas.py
│   │       ├── sigma.py               # Sigma rule import API
│   │       ├── correlation.py         # Module G: correlation CRUD + evaluate
│   │       ├── correlation_schemas.py # Module G: Pydantic schemas
│   │       ├── adversary.py           # Adversary simulation API
│   │       ├── connectors.py          # SIEM connector API
│   │       ├── alerts.py              # Module H: alert endpoints
│   │       ├── alert_schemas.py
│   │       ├── incidents.py           # Module H: incident endpoints
│   │       ├── playbooks.py           # Module I: playbook endpoints
│   │       ├── playbook_schemas.py
│   │       ├── responses.py           # Module J: response action endpoints
│   │       ├── response_schemas.py
│   │       ├── threats.py             # Module K: threat intel endpoints
│   │       ├── threat_schemas.py
│   │       ├── ai.py                  # Module L: AI suggestion endpoints
│   │       ├── ai_schemas.py
│   │       ├── analytics.py           # Module M: SOC analytics endpoints
│   │       └── schemas.py
│   ├── auth/                  # Authentication, rate limiting, sessions
│   ├── connectors/            # SIEM adapter implementations
│   │   └── splunk.py          # Splunk HEC connector
│   ├── core/                  # Configuration, permissions
│   ├── db/                    # SQLAlchemy models, session management
│   │   ├── base.py
│   │   └── models/
│   │       ├── alert.py            # Module H: Alert, Incident
│   │       ├── ai_suggestion.py    # Module L: AISuggestion
│   │       ├── audit_event.py
│   │       ├── correlation.py      # Module G: CorrelationRule, CorrelationResult
│   │       ├── csrf_token.py
│   │       ├── detection_rule.py
│   │       ├── event.py            # Event, EventMapping, Outbox
│   │       ├── login_attempt.py
│   │       ├── organization.py
│   │       ├── permission.py
│   │       ├── playbook.py         # Module I: Playbook
│   │       ├── rate_limit_bucket.py
│   │       ├── response_action.py  # Module J: ResponseAction
│   │       ├── role.py
│   │       ├── role_permission.py
│   │       ├── session.py
│   │       ├── threat_indicator.py # Module K: ThreatIndicator
│   │       ├── user.py
│   │       ├── user_organization.py
│   │       └── user_role.py
│   ├── detection/             # Detection engine
│   │   ├── sigma.py            # Sigma rule converter
│   │   ├── evaluator.py        # Detection rule evaluation engine
│   │   ├── correlation.py        # Module G: CorrelationRule engine
│   │   ├── adversary.py        # Adversary simulation engine
│   │   └── factory.py          # Detection content factory
│   ├── ingest/                # Event ingestion & normalization (M4)
│   │   ├── normalizer.py       # NormalizationService
│   │   ├── mitre.py            # MITRE ATT&CK enrichment
│   │   └── outbox_consumer.py  # OutboxPublisher
│   ├── alerts/                # Module H: alert & incident service
│   ├── incidents/             # Module H: incident service
│   ├── playbooks/             # Module I: playbook engine
│   ├── responses/             # Module J: response automation
│   ├── ti/                    # Module K: threat intelligence
│   ├── ai/                    # Module L: AI-assisted investigation
│   └── cli.py                 # Command-line interface
├── tests/
│   ├── unit/                  # Unit tests (no database required)
│   └── integration/           # Integration tests (real PostgreSQL)
├── docs/
│   ├── ARCHITECTURE.md        # System architecture
│   ├── PROJECT_STATUS.md      # Milestone tracking
│   └── SECURITY.md            # Security policy & disclosure
├── alembic/                   # Database migrations
├── detection-content/         # Sigma YAML and SIEM rule content
├── playbooks/                 # Declarative investigation playbooks
├── synthetic-lab-fixtures/    # Redacted telemetry for testing
├── docker-compose.yml         # Local PostgreSQL + application
├── Dockerfile                 # Multi-stage production Dockerfile
├── .dockerignore              # Docker exclusions
├── pyproject.toml             # Project configuration
└── README.md                  # This file
```

---

## 🤝 Contributing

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

## 📄 License

TacticFoundry is licensed under the Apache-2.0 License. See `LICENSE` for details.

---

## 🔒 Security

Please disclose security vulnerabilities responsibly. See `SECURITY.md` for our security policy and supported versions.

**Never commit API keys, tokens, or lab credentials.** All secrets should be managed via environment variables or a secrets manager.

---

## 🙏 Attribution

Third-party research references (SigmaHQ/sigma, pySigma, Atomic Red Team, Stratus Red Team, Elastic detection-rules, Splunk security_content) are used for research and architectural guidance only. Their licenses and attribution requirements are preserved where components are reused. TacticFoundry is an independently named product and is not affiliated with those projects.

---

<div align="center">

**Built with ❤️ for the detection engineering community**

[Star this repo](https://github.com/SadashivPole/TacticFoundry/stargazers) • [Fork it](https://github.com/SadashivPole/TacticFoundry/fork) • [File an issue](https://github.com/SadashivPole/TacticFoundry/issues)

</div>
