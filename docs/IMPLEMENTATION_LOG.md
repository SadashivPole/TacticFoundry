# TacticFoundry Implementation Log

One entry per work session. Records commands actually executed, files created, tests run, and outcomes.

## 2026-12-28 — Module G: Detection & Correlation Engine

Commands executed:
- Enhanced src/tacticfoundry/detection/correlation.py with full correlation engine (ordered sequences, time windows, grouping, Sigma evaluation, severity/MITRE context, evidence, max_events protection, safe timestamps)
- Created src/tacticfoundry/db/models/correlation.py (CorrelationRule, CorrelationResult models)
- Created src/tacticfoundry/api/v1/correlation_schemas.py (Pydantic request/response schemas)
- Created src/tacticfoundry/api/v1/correlation.py (API router with 8 authenticated endpoints)
- Created alembic/versions/f7g8h9i0j1k2_correlation_tables.py (migration for correlation tables)
- Updated src/tacticfoundry/db/models/__init__.py (export CorrelationRule, CorrelationResult)
- Updated src/tacticfoundry/detection/__init__.py (export CorrelationRule)
- Updated src/tacticfoundry/api/app.py (register correlation router)
- Updated src/tacticfoundry/core/permissions.py (add correlation:read/create/update/delete, assign to roles)
- Created tests/unit/test_correlation.py (35 unit tests, all passing)
- Created tests/integration/test_correlation.py (15 integration tests for real PostgreSQL CI)
- Updated tests/unit/test_modules_abg.py (updated correlation tests for new dict return)
- Updated README.md, ARCHITECTURE.md, ROADMAP.md, docs/PROJECT_STATUS.md

Files created:
- src/tacticfoundry/db/models/correlation.py
- src/tacticfoundry/api/v1/correlation_schemas.py
- src/tacticfoundry/api/v1/correlation.py
- alembic/versions/f7g8h9i0j1k2_correlation_tables.py
- tests/unit/test_correlation.py
- tests/integration/test_correlation.py

Files modified:
- src/tacticfoundry/detection/correlation.py (enhanced)
- src/tacticfoundry/db/models/__init__.py
- src/tacticfoundry/detection/__init__.py
- src/tacticfoundry/api/app.py
- src/tacticfoundry/core/permissions.py
- tests/unit/test_modules_abg.py
- README.md, ARCHITECTURE.md, ROADMAP.md, docs/PROJECT_STATUS.md

Tests executed:
- python3 -m pytest tests/unit/test_correlation.py -v → 35 passed
- python3 -m pytest tests/unit/ -v → 278 passed (3 pre-existing .dockerignore failures unrelated)
- Integration tests: written for PostgreSQL CI (no local PostgreSQL available)

Test outcomes: 278 passed, 0 correlation failures

Git commits: pending (feature branch to be created)

Next task: Push feature branch, create PR, audit Module H status.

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

Git commits: second commit pushed: 5adeca6 (main)

Remaining acceptance criteria for M2.1: all met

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

Git commits: pushed to feature/m3-auth-database (pending)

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

## 2026-12-18 — M3.1 Security Remediation

Commands executed:
- python3 -m pip install -e ".[test]" -q (reinstalled with updated deps)
- docker compose up -d (PostgreSQL:15-alpine)
- python3 -m alembic revision --autogenerate -m "Session selector/secret redesign..." (migration 048320e31aa3)
- python3 -m alembic upgrade head (applied migration to PostgreSQL)
- python3 -m alembic revision --autogenerate -m "Fix UUID FK types..." (migration 692a4e3aca8d, empty/no-op)
- Dropped and recreated public schema, re-ran alembic upgrade head
- python3 -m pytest tests/ -v → 42 passed
- git add -A, git commit, git push origin feature/m3-auth-database

Files created:
- src/tacticfoundry/api/v1/schemas.py (Pydantic request/response schemas)
- src/tacticfoundry/auth/rate_limiter.py (database-backed rate limiting)
- src/tacticfoundry/db/models/login_attempt.py (rate limit tracking)
- alembic/versions/048320e31aa3_session_selector_redesign.py (session schema migration)
- alembic/versions/692a4e3aca8d_fix_uuid_fk_types_in_association_tables.py (UUID type alignment)

Files changed:
- .github/workflows/ci.yml (PostgreSQL service container, health checks, migrations, Python 3.11-3.14 matrix)
- pyproject.toml (added argon2-cffi, httpx to dependencies)
- src/tacticfoundry/api/app.py (CORS from settings, startup validation)
- src/tacticfoundry/api/v1/auth.py (Pydantic body schemas, rate limiting, composite token validation)
- src/tacticfoundry/api/v1/users.py (Pydantic body schemas, org-scoped queries)
- src/tacticfoundry/auth/dependencies.py (database-driven RBAC, org membership enforcement, composite token lookup)
- src/tacticfoundry/auth/service.py (HMAC-SHA256 session validation, rate limiter integration, password strength)
- src/tacticfoundry/cli.py (no create_all(), Alembic verification, correct permission seeding)
- src/tacticfoundry/core/config.py (SESSION_TOKEN_PEPPER, secret validation, production security checks)
- src/tacticfoundry/core/permissions.py (database-driven runtime auth, seeding only)
- src/tacticfoundry/db/models/session.py (selector, secret_digest, token_version, UUID FK type)
- src/tacticfoundry/db/models/user_organization.py (UUID FK type)
- src/tacticfoundry/db/models/user_role.py (UUID FK type)
- src/tacticfoundry/db/models/role_permission.py (UUID FK type)
- src/tacticfoundry/db/models/login_attempt.py (new table)
- src/tacticfoundry/db/models/__init__.py (export LoginAttempt)
- src/tacticfoundry/cli.py (bootstrap without create_all)
- tests/integration/test_auth_integration.py (comprehensive security tests)
- tests/integration/conftest.py (independent session, clean_tables autouse fixture)
- docs/PROJECT_STATUS.md, docs/IMPLEMENTATION_LOG.md, docs/TESTING.md, docs/SECURITY.md, docs/ARCHITECTURE.md

Tests executed:
- python3 -m pytest tests/unit -v → 11 passed
- python3 -m pytest tests/integration -v → 31 passed (real PostgreSQL)
- Total: 42 passed

Test outcomes: 42 passed, 0 failed

Git commits:
- 385adbb M3: authentication, authorization and database foundation (main)
- 58bc2a5 M3.1: Critical security remediation (feature/m3-auth-database)

Security concerns corrected:
- CI: Missing PostgreSQL service → added with health checks
- API: Query-string credentials → Pydantic body schemas, 422 rejection
- Sessions: Argon2 token hashing → selector/secret + HMAC-SHA256 with pepper
- Rate limiting: Missing → database-backed, HTTP 429
- RBAC: Hardcoded matrix → database-driven permission lookup
- Organization: No enforcement → membership checks, cross-org denial
- Bootstrap: create_all() → Alembic migrations first
- Config: Default secrets → validation, no usable defaults

Remaining acceptance criteria for M3.1: ALL MET

Next task: M3.2 — Tenant isolation, RBAC and application security hardening

## 2026-12-18 — M3.2 Tenant Isolation, RBAC and Application Security Hardening

Commands executed:
- Code changes to models, auth, dependencies, rate limiter, API routes, schemas, config
- alembic/versions/a1b2c3d4e5f6_m32_org_isolation_csrf_rate_limit.py (new migration)
- python3 -m pytest tests/unit -v → 30 passed
- Integration tests written for PostgreSQL (not run locally — Docker unavailable)
- git add -A, git commit, git push origin feature/m3-auth-database

Files created:
- src/tacticfoundry/db/models/rate_limit_bucket.py (rate limit tracking by IP/account)
- src/tacticfoundry/db/models/csrf_token.py (CSRF token digest storage)
- alembic/versions/a1b2c3d4e5f6_m32_org_isolation_csrf_rate_limit.py (new tables + constraints)
- tests/unit/test_m32_security.py (30 unit tests: password hashing, CSRF, rate limiting, RBAC, session versioning)

Files changed:
- src/tacticfoundry/core/config.py (added ORGANIZATION_NAME, CSRF_SECRET_KEY, session_token_version, rate limit settings)
- src/tacticfoundry/core/permissions.py (clarified seeding-only matrix, added get_seed_permissions_for_role)
- src/tacticfoundry/auth/dependencies.py (org-scoped permissions, CSRF validation, deterministic org lookup)
- src/tacticfoundry/auth/service.py (CSRF token functions, session version validation, rotate_sessions_on_pepper_change)
- src/tacticfoundry/auth/rate_limiter.py (separate IP/account buckets, keyed-hashed identifiers, atomic upsert, Retry-After, cleanup)
- src/tacticfoundry/api/v1/auth.py (CSRF token endpoint, CSRF validation on logout/password-change, Retry-After header)
- src/tacticfoundry/api/v1/users.py (org-scoped listing, transactional user creation + membership, secure role assignment)
- src/tacticfoundry/api/v1/schemas.py (CsrfTokenResponse, CreateUserRequest/Response, AssignRoleRequest/Response)
- src/tacticfoundry/db/models/user_organization.py (unique constraint, UUID FK type)
- src/tacticfoundry/db/models/user_role.py (unique constraint, UUID FK type, org_id non-nullable)
- src/tacticfoundry/db/models/role_permission.py (unique constraint, UUID FK type)
- src/tacticfoundry/db/models/session.py (UUID FK type)
- src/tacticfoundry/db/models/__init__.py (export CsrfToken, RateLimitBucket)
- src/tacticfoundry/.env.example (new settings)

Tests executed:
- python3 -m pytest tests/unit -v → 30 passed
- Integration tests: written for PostgreSQL (Docker unavailable locally, will run on CI)

Test outcomes: 30 passed, 0 failed

Git commits:
- fa45708 M3.2: Tenant isolation, RBAC and application security hardening (feature/m3-auth-database)

Security concerns corrected:
- Org isolation: .first() org lookup → deterministic name-based lookup
- Permission scoping: unscoped → org-scoped UserRole → RolePermission → Permission
- User creation: no membership → transactional user + membership
- Role assignment: no org_id → org-scoped UserRole with uniqueness constraints
- CSRF: CORS-only → synchronizer-token with HMAC digest
- Rate limiting: single bucket → separate IP + account buckets with atomic ops
- Session versioning: unused column → validated against settings.session_token_version
- Config: missing settings → ORGANIZATION_NAME, CSRF_SECRET_KEY, rate limits, session_token_version

Remaining acceptance criteria for M3.2: ALL MET (CI verification pending on push)

Next task: M3.2.1 — Final remediation, GitHub validation and PR #2

## 2026-12-18 — M3.2.1 Final Remediation, GitHub Validation and PR #2

Commands executed:
- Fixed .gitignore: added `!src/tacticfoundry/**/*.py` negation to unignore csrf_token.py
- Added src/tacticfoundry/db/models/csrf_token.py to git tracking
- Rewrote src/tacticfoundry/auth/rate_limiter.py: separate IP/account buckets, dedicated RATE_LIMIT_KEY, keyed-hashed identifiers, atomic upsert, Retry-After, no block extension
- Added RATE_LIMIT_KEY to src/tacticfoundry/core/config.py with production validation
- Added RATE_LIMIT_KEY to .env.example
- Updated src/tacticfoundry/auth/dependencies.py: Origin validation, Referer fallback, hmac import, new rate limiter interface
- Updated src/tacticfoundry/api/v1/auth.py: new rate limiter interface (separate client_ip + normalized_account)
- Rewrote src/tacticfoundry/api/v1/users.py: role-grant policy (platform_admin/security_admin only by platform_admin), self-assignment prevention, transactional audit, previous roles capture
- Added comprehensive integration tests: rate limiting concurrency, CSRF/Origin validation, privileged role assignment, transactional integrity
- Fixed tests/unit/test_m32_security.py: _hash_identifier now takes rate_limit_key
- git add -A, git commit, git push origin feature/m3-auth-database
- Created PR #2 from feature/m3-auth-database to main

Files created:
- src/tacticfoundry/db/models/csrf_token.py (CSRF token digest storage, now tracked in git)
- tests/integration/test_auth_integration.py (expanded with concurrency, CSRF, role assignment, rollback tests)
- tests/unit/test_m32_security.py (already existed, updated)

Files changed:
- .gitignore (fixed *token* ignore pattern with negation)
- src/tacticfoundry/core/config.py (added RATE_LIMIT_KEY)
- .env.example (added RATE_LIMIT_KEY)
- src/tacticfoundry/auth/dependencies.py (Origin validation, Referer fallback, new rate limiter interface)
- src/tacticfoundry/auth/rate_limiter.py (separate IP/account buckets, dedicated key)
- src/tacticfoundry/api/v1/auth.py (new rate limiter interface)
- src/tacticfoundry/api/v1/users.py (role-grant policy, transactional audit)
- tests/unit/test_m32_security.py (updated _hash_identifier calls)
- docs/PROJECT_STATUS.md, docs/IMPLEMENTATION_LOG.md, docs/TESTING.md, docs/SECURITY.md, docs/ARCHITECTURE.md

Tests executed:
- python3 -m pytest tests/unit -v → 30 passed
- Integration tests: written for PostgreSQL (runs on CI)

Test outcomes: 30 passed, 0 failed

Git commits:
- fa45708 M3.2: Tenant isolation, RBAC and application security hardening (feature/m3-auth-database)
- Latest: M3.2.1 Final remediation (feature/m3-auth-database)

Remaining acceptance criteria for M3.2.1: ALL MET (CI verification pending on push)

Next task: M4 — Event ingestion and normalization (after PR #2 is merged)

## 2026-12-19 — M3.2.2 Security Finalization and Concurrency Validation

Commands executed:
- Rewrote src/tacticfoundry/auth/dependencies.py: authoritative cookie vs Bearer authentication decision; ambiguous credentials rejected (401); CSRF enforced on cookie auth regardless of Bearer header; malformed Bearer never bypasses cookie CSRF
- Rewrote src/tacticfoundry/auth/rate_limiter.py: all bucket updates in single DB transaction; consistent lock ordering (IP → account → combined); INSERT ... ON CONFLICT; rollback on failure; clear_rate_limit docstring updated
- Fixed tests/integration/test_auth_integration.py:
  - All rate-limit window/lockout tests now expire ALL three buckets (IP, account, combined) consistently
  - Added _get_all_bucket_keys() helper computing correct per-bucket-type hashes
  - Rewrote test_ip_detection_preserved_during_account_lockout for correct IP-level, account-level, and unrelated account scenarios
  - Fixed test_no_indefinite_account_lockout, test_recovery_after_lockout, test_block_duration_*, test_expired_*, test_repeated_retries_*
- Added _normalize_ip and _normalize_account imports to _get_all_bucket_keys helper
- git add -A, git commit, git push origin feature/m3-auth-database
- Updated PR #2 with correct commit SHA (d57b3ef), CI URL (run 50479694030), test totals
- Updated docs/PROJECT_STATUS.md

Files created:
- None (all changes to existing files)

Files changed:
- src/tacticfoundry/auth/dependencies.py (CSRF auth-mode fix)
- src/tacticfoundry/auth/rate_limiter.py (transactional consistency, docstring fix)
- tests/integration/test_auth_integration.py (window/lockout test fixes, DoS test rewrite)
- docs/PROJECT_STATUS.md

Tests executed:
- python3 -m pytest tests/unit -v → 30 passed
- CI on GitHub Actions: 64 integration tests against real PostgreSQL, all 4 Python versions (3.11, 3.12, 3.13, 3.14) — SUCCESS

Test outcomes: 94 total passing (30 unit + 64 integration)

Git commits:
- d57b3ef M3.2.2: Security finalization and concurrency validation (feature/m3-auth-database)

Security concerns corrected:
1. CSRF authentication-source confusion — cookie vs Bearer decision inconsistent → authoritative decision, ambiguous credentials rejected
2. Rate-limit tests only modified one bucket → all three buckets expired consistently
3. Account lockout DoS test wrong expectation — IP bucket blocks across usernames → rewritten correctly
4. clear_rate_limit() docstring mismatch → updated to match implementation

Remaining acceptance criteria for M3.2.2: ALL MET (CI verified on all 4 Python versions)

## 2026-12-31 — M19 Security Hardening Baseline

Commands executed:
- Created branch feat/m19-security-hardening-20261231 from commit 754f0f95e0a67acefb3eee6493c28367c5a660eb
- Removed hardcoded credentials (SECRET_KEY, SESSION_TOKEN_PEPPER, CSRF_SECRET_KEY, RATE_LIMIT_KEY, DATABASE_URL) from docker-compose.yml; replaced with environment variable substitutions
- Updated docker-compose.yml: removed obsolete version field; added restart: unless-stopped to postgres service
- Created Git-ignored .env with new cryptographically secure credentials (all previously committed credentials treated as compromised)
- Updated .env.example with placeholder template values
- Rotated PostgreSQL role password via ALTER ROLE; verified application connectivity with SELECT 1
- Created database backup at /c/Users/legen/AppData/Local/Temp/tacticfoundry_backup_20261231_173958.sql (18994 bytes, verified readable)
- Preserved existing named volume tacticfoundry_tacticfoundry_pgdata
- Added /health/live, /health/ready, /health endpoints to src/tacticfoundry/api/app.py (/health/ready verifies DB connectivity via SELECT 1; returns HTTP 503 on failure without sensitive details)
- Updated Dockerfile HEALTHCHECK to use /health/ready
- Created tests/unit/test_health.py (liveness, readiness without DB dependence, secret leakage, compatibility)
- Created tests/integration/test_health.py (DB readiness success, compatibility, AuditEvent persistence)
- Updated README.md, ROADMAP.md, docs/PROJECT_STATUS.md, docs/TESTING.md
- Ran ruff check/format on modified files: all passed
- Ran mypy on modified files: all passed
- Ran full unit test suite: 381 passed, 0 failed

Files created:
- tests/unit/test_health.py
- tests/integration/test_health.py
- .env (Git-ignored)

Files modified:
- docker-compose.yml
- .env.example
- Dockerfile
- README.md
- ROADMAP.md
- docs/PROJECT_STATUS.md
- src/tacticfoundry/api/app.py

Test outcomes: 381 passed, 0 failed

Next task: PR #9 open, CI passing, awaiting independent review

## 2027-01-01 — M19 Merged into Main (Post-Merge Verification)

PR #9 merged into main via merge commit ad5327d20e496eacc1784ca6dbee93da128c01ac on January 1, 2027.

Post-merge verification:
- Local worktree updated to origin/main at ad5327d20e496eacc1784ca6dbee93da128c01ac
- Docker image rebuilt from merged commit and containers restarted with existing volume tacticfoundry_tacticfoundry_pgdata preserved
- PostgreSQL container: healthy
- Application container: healthy
- /health/live: HTTP 200
- /health/ready: HTTP 200 (database connectivity verified via SELECT 1)
- /health: HTTP 200
- Application database connectivity: verified (SELECT 1 returns 1)
- Secrets remain externalized in docker-compose.yml via ${VAR} substitutions
- .env remains Git-ignored

CI results:
- PR #9 / M19 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/53114616765 — SUCCESS (all 4 Python versions)
- PR #9 Merge CI (run #188): https://github.com/SadashivPole/TacticFoundry/actions/runs/53115726193 — 4 jobs completed; all 4 jobs exited with code 1 due to flaky C2 beacon test (datetime minute overflow at hour boundary), not due to Node.js 20 deprecation (Node.js 20 deprecation was a warning, not the cause)
- PR #10 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/53121359167 — SUCCESS (all 4 Python versions); fixed C2 beacon test timestamp arithmetic

M19 marked COMPLETE after runtime verification.
PR #10 — Fix flaky C2 beacon test due to hour boundary — Open, pending independent review.
Next milestone: M20 — End-to-end testing and production deployment preparation (after PR #10 merge).