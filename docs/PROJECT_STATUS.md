# TacticFoundry Project Status

Updated after each milestone. Never fabricate progress.

## Current milestone

M3.1 — Security remediation — Complete

## Completed

- M0: Environment and GitHub audit
- M1: Product specification and architecture — complete
- M2: Repository initialization and development foundation — complete
- M2.1: Foundation hardening — complete
- M3: Authentication, permissions and database — complete
- M3.1: Security remediation — complete
  - CI: PostgreSQL service container with pg_isready health checks, DATABASE_URL, Alembic migrations before tests, Python 3.11–3.14 matrix — ALL 4 JOBS SUCCESS
  - API: Pydantic request schemas (LoginRequest, CreateUserRequest, ChangePasswordRequest, AssignRoleRequest); credentials in JSON body only; query-string credentials rejected with 422
  - Sessions: selector/secret composite token, HMAC-SHA256 with pepper, indexed selector lookup, constant-time digest comparison, no Argon2 for sessions
  - Rate limiting: database-backed, IP+account identifier, HTTP 429, no X-Forwarded-For trust, expired window handling
  - RBAC: database-driven permission lookup (UserRole→Role→RolePermission→Permission), deny-by-default, seeding uses ROLE_PERMISSIONS[role_name]
  - Organization: membership enforcement, org-scoped role assignments, cross-organization access denial
  - Bootstrap: no create_all(), Alembic migrations first, transactional idempotent seeding, audit bootstrap, safe failure on pending migrations
  - Config: no default production secret, secret/pepper strength validation, secure cookies, SameSite validation, explicit CORS origins
  - Tests: 42 passing against real PostgreSQL

## In progress

- None

## Next task

M4 — Event ingestion and normalization (NOT STARTED — M3.1 must be merged first)

## Git commits

- M2: `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa` (main)
- M2.1: `5adeca6` (main)
- M3: `385adbb` (main)
- M3.1: `58bc2a5` (feature/m3-auth-database)

## Pull request

- PR #1: https://github.com/SadashivPole/TacticFoundry/pull/1 (feature/m3-auth-database → main)

## CI results

- Latest run: https://github.com/SadashivPole/TacticFoundry/actions/runs/50228758320 — SUCCESS
- All 4 matrix jobs: Python 3.11, 3.12, 3.13, 3.14 — SUCCESS
- Local tests: 42 passed (tests/unit + tests/integration against real PostgreSQL)

## Test results

- Unit: 11 passed
- Integration: 31 passed (real PostgreSQL)
- Total: 42 passed

## Security issues corrected

1. CI: Missing PostgreSQL service container → added with health checks
2. API: Credentials in query strings → Pydantic body schemas, 422 on query-string submission
3. Sessions: Argon2 hashing of tokens (performance issue) → selector/secret + HMAC-SHA256 with pepper
4. Rate limiting: Not implemented → database-backed, HTTP 429, IP+account
5. RBAC: Hardcoded Python matrix as source of truth → database-driven permission lookup
6. Organization: No membership enforcement → org-scoped queries, cross-organization denial
7. Bootstrap: create_all() used → Alembic migrations first, then bootstrap
8. Config: Default production secret → validation, no usable defaults
9. Tests: Insufficient → 42 comprehensive security tests
10. UUID types: Mapped[str] for UUID FKs → UUID(as_uuid=True) for type consistency
