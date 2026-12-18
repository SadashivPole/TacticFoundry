# TacticFoundry Implementation Log

One entry per work session. Records commands actually executed, files created, tests run, and outcomes.

## 2026-12-18 — M0/M1/M2 foundation

Commands executed:
- pwd, ls -la (environment audit)
- python3 --version, git --version, docker --version, node --version, npm --version, gh --version, gh auth status
- gh repo list SadashivPole (verified no TacticFoundry repo; identified related repos)
- gh repo create TacticFoundry --public --description "..."
- mkdir -p TacticFoundry/{src/tacticfoundry/{api,core,detection,ingest,connectors,alerts,incidents,playbooks,ti,ai,auth,db},tests/{unit,integration,fixtures},docs/{architecture,security,testing,roadmap},detection-content/{sigma,native},playbooks,connectors/{splunk,sentinel,wazuh,elastic,qradar},ci-workflows,synthetic-lab-fixtures}
- git init -b main
- git remote add origin https://github.com/SadashivPole/TacticFoundry.git

Files created:
- LICENSE (Apache-2.0)
- .gitignore
- pyproject.toml
- README.md
- SECURITY.md
- CONTRIBUTING.md
- CODE_OF_CONDUCT.md
- CHANGELOG.md
- ROADMAP.md
- ARCHITECTURE.md
- docs/PROJECT_STATUS.md
- docs/IMPLEMENTATION_LOG.md

Tests executed: python3 -m pytest tests/ -v

Test outcomes: 2 passed (tests/unit/test_smoke.py::test_version_is_set, tests/unit/test_smoke.py::test_cli_runs)

Git commits: first commit pushed: 0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa (main)

Remaining acceptance criteria for M2: first commit and push to GitHub

Next task: M3 — Authentication, permissions and database

## 2026-12-18 — M2.1 Foundation hardening

Commands executed:
- mkdir -p .github/workflows
- mv ci-workflows/ci.yml .github/workflows/ci.yml
- rmdir ci-workflows
- python3 -m pip install -e ".[test]" -q
- python3 -m pytest tests/ -v

Files changed:
- .github/workflows/ci.yml (moved from ci-workflows/ci.yml; rewritten with matrix Python 3.11–3.14, workflow_dispatch, least-privilege permissions, actions/checkout@v4, actions/setup-python@v5, pip install -e ".[test]", pytest)
- ci-workflows/ directory removed (obsolete duplicate eliminated)
- pyproject.toml (requires-python >=3.11; added [project.optional-dependencies] test = ["pytest>=8.0"])
- README.md (updated install command to pip install -e ".[test]")
- ROADMAP.md (M1 marked Complete; M2.1 row added as Complete)
- docs/PROJECT_STATUS.md (commit no longer pending; M2.1 acceptance criteria updated)
- docs/IMPLEMENTATION_LOG.md (this entry)

Tests executed: python3 -m pytest tests/ -v

Test outcomes: 2 passed (tests/unit/test_smoke.py::test_version_is_set, tests/unit/test_smoke.py::test_cli_runs)

Git commits: second commit pending (M2.1 corrective changes)

Remaining acceptance criteria for M2.1: all met except CI results inspection (workflow pushed to GitHub; results to be inspected on GitHub Actions)

Next task: M3 — Authentication, permissions and database (branch feature/m3-auth-database)

## 2026-12-18 — M3 Authentication, Authorization and Database

Commands executed:
- python3 -m pip install SQLAlchemy psycopg2-binary alembic passlib[argon2] python-dotenv fastapi argon2-cffi httpx
- python3 -m pip install pydantic-settings
- alembic init alembic
- docker compose up -d (PostgreSQL:15-alpine)
- python3 -m alembic revision --autogenerate -m "Initial schema..."
- python3 -m alembic upgrade head
- python3 -m pytest tests/unit tests/integration -v

Files created:
- src/tacticfoundry/core/config.py (environment-based Pydantic Settings)
- src/tacticfoundry/core/permissions.py (RBAC: 9 roles, granular permissions, deny-by-default)
- src/tacticfoundry/auth/service.py (Argon2id hashing, session management, authenticate_user, audit)
- src/tacticfoundry/auth/dependencies.py (get_current_user, require_permission)
- src/tacticfoundry/db/models/organization.py, user.py, role.py, permission.py, role_permission.py, user_organization.py, user_role.py, session.py, audit_event.py, __init__.py
- src/tacticfoundry/db/models/base.py (UUIDMixin, TimestampMixin, utc_now)
- src/tacticfoundry/api/deps.py (get_db)
- src/tacticfoundry/api/app.py (FastAPI app, CORS, health, auth + users routers)
- src/tacticfoundry/api/v1/auth.py (login, logout, me, password/change)
- src/tacticfoundry/api/v1/users.py (list/create users, roles, permissions)
- src/tacticfoundry/cli.py (bootstrap-admin interactive command)
- alembic.ini, alembic/env.py, alembic/versions/33bb81229bdc_initial_schema_*.py
- docker-compose.yml (PostgreSQL service)
- .env.example (configuration template, no secrets)

Files changed:
- pyproject.toml (added dependencies: SQLAlchemy, psycopg2-binary, alembic, passlib, argon2-cffi, python-dotenv, fastapi, pydantic, pydantic-settings, httpx; added httpx to test deps)
- src/tacticfoundry/auth/service.py (argon2 scheme name fix)
- src/tacticfoundry/cli.py (Base import fix)
- alembic/env.py (import models for autogenerate)

Files removed:
- ci-workflows/ (already removed in M2.1)

Tests executed:
- python3 -m pytest tests/unit -v → 11 passed
- python3 -m pytest tests/integration -v → 4 passed (real PostgreSQL)

Test outcomes: 15 passed total

Git commits: none yet on feature/m3-auth-database (pending)

Security concerns:
- Session tokens hashed before storage (never raw)
- Generic authentication failure messages (no user enumeration)
- Password minimum length 8 characters
- HttpOnly, SameSite session cookies
- Deny-by-default RBAC enforced on backend
- No hardcoded passwords; bootstrap-admin is interactive

Remaining acceptance criteria for M3:
- [x] Database models (User, Organization, Role, Permission, Session, AuditEvent, associations)
- [x] SQLAlchemy 2.x + Alembic migrations applied to PostgreSQL
- [x] Argon2id password hashing
- [x] Server-side revocable sessions with token-hash storage
- [x] Login/logout/me/password-change API
- [x] RBAC with 9 roles, deny-by-default, backend enforcement
- [x] Audit logging for auth events
- [x] Environment config + .env.example + Docker Compose
- [x] Bootstrap admin command (no hardcoded password)
- [x] Unit tests (password hashing, RBAC)
- [x] Integration tests against PostgreSQL (user, auth, session, audit)
- [ ] CSRF protection tests
- [ ] Rate limiting tests
- [ ] Privilege escalation tests
- [ ] Commit and push feature/m3-auth-database
- [ ] Open pull request against main

Next task: Complete remaining M3 security tests, commit, push, open PR.
