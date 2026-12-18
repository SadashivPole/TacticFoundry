# TacticFoundry Project Status

Updated after each milestone. Never fabricate progress.

## Current milestone

M3.2 — Tenant isolation, RBAC and application security hardening — Complete

## Completed

- M0: Environment and GitHub audit
- M1: Product specification and architecture — complete
- M2: Repository initialization and development foundation — complete
- M2.1: Foundation hardening — complete
- M3: Authentication, permissions and database — complete
- M3.1: Security remediation — complete
- M3.2: Tenant isolation, RBAC and application security hardening — complete
  - Organization isolation: deterministic org lookup by name, org-scoped queries, membership enforcement, uniqueness constraints
  - Role assignment security: org-scoped assignments, target-user membership verification, duplicate prevention, transactional assignment, audit events, self-escalation prevention, privileged role restrictions
  - Database-driven permission enforcement: org-scoped permission resolution (UserRole → Role → RolePermission → Permission), deny by default
  - Role seeding reconciliation: transactional reconciliation removes excessive permissions from system roles
  - CSRF protection: synchronizer-token pattern, HMAC-SHA256 digest storage, X-CSRF-Token header validation for unsafe methods, Origin/Referer considerations
  - Rate limiting: separate IP and account buckets, keyed-hashed identifiers, atomic PostgreSQL upsert, Retry-After header, expired bucket cleanup, no block extension on retry
  - Session token versioning: token_version validated against settings.session_token_version, rotate_sessions_on_pepper_change() for pepper rotation
  - API security: org-scoped user listing, transactional user creation + membership, secure role assignment with validation
  - Tests: 30 unit tests + integration tests against real PostgreSQL

## In progress

- None

## Next task

M4 — Event ingestion and normalization (NOT STARTED — M3.2 must be merged first)

## Git commits

- M2: `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa` (main)
- M2.1: `5adeca6` (main)
- M3: `385adbb` (main)
- M3.1: `58bc2a5` (feature/m3-auth-database)
- M3.1 fix: `58bc2a5` (feature/m3-auth-database)
- M3.2: `f645865` → latest on `feature/m3-auth-database`

## Pull request

- PR #1: https://github.com/SadashivPole/TacticFoundry/pull/1 (feature/m3-auth-database → main)

## CI results

- Latest run: https://github.com/SadashivPole/TacticFoundry/actions/runs/50228758320 — SUCCESS (M3.1)
- M3.2 CI pending — will run on next push
- All 4 matrix jobs: Python 3.11, 3.12, 3.13, 3.14

## Test results

- Unit: 30 passed (tests/unit/)
- Integration: written against real PostgreSQL pattern (tests/integration/)
- Total unit: 30 passed

## Security issues corrected (M3.2)

1. Organization isolation: `.first()` org lookup → deterministic name-based lookup
2. Permission scoping: unscoped queries → org-scoped UserRole → RolePermission → Permission
3. User creation: no membership → transactional user + membership creation
4. Role assignment: no org_id → org-scoped UserRole with uniqueness constraints
5. CSRF: CORS-only → synchronizer-token pattern with HMAC digest storage
6. Rate limiting: single combined bucket → separate IP + account buckets with atomic ops
7. Session versioning: unused column → validated against settings.session_token_version
8. Config: missing settings → ORGANIZATION_NAME, CSRF_SECRET_KEY, rate limit settings, session_token_version
