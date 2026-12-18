# TacticFoundry Project Status

Updated after each milestone. Never fabricate progress.

## Current milestone

M3 — Authentication, permissions and database — In progress

## Completed

- M0: Environment and GitHub audit
- M1: Product specification and architecture — complete
- M2: Repository initialization and development foundation — complete
- M2.1: Foundation hardening — complete
- M3: Authentication, permissions and database — in progress
  - Database models: Organization, User, Role, Permission, RolePermission, UserOrganization, UserRole, Session, AuditEvent (9 tables)
  - SQLAlchemy 2.x, Alembic migrations (revision 33bb81229bdc applied to PostgreSQL)
  - Pydantic-settings environment configuration
  - Password hashing: Argon2id via passlib (scheme "argon2")
  - Session management: cryptographically random tokens, token-hash storage, server-side revocation, TTL
  - Authentication: authenticate_user (generic failure messages, no user enumeration), login/logout/me/password-change
  - RBAC: 9 roles, granular permission matrix, deny-by-default, backend enforcement
  - Audit logging: login success/failure, logout, session events, password changes
  - FastAPI routes: POST /auth/login, POST /auth/logout, GET /auth/me, POST /auth/password/change, GET/POST /users, GET /users/{id}/roles
  - CLI: `tacticfoundry bootstrap-admin` (interactive, no hardcoded password)
  - Docker Compose PostgreSQL service for local development
  - .env.example configuration template

## In progress

- M3: completing security tests (CSRF, rate limiting, privilege escalation), integration test coverage

## Next task

Complete M3 acceptance criteria, then open PR against main.

## Git commits

- First commit (M2): `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa` (main)
- M2.1 corrective: `5adeca6` (main)
- M3 work in progress on branch `feature/m3-auth-database`

## Test results

- Unit: 11 passed (tests/unit/)
- Integration: 4 passed against real PostgreSQL (tests/integration/)
- Total: 15 passed

