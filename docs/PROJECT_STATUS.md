# TacticFoundry Project Status

Updated after each milestone. Never fabricate progress.

## Current milestone

M3.2.1 — Final remediation, GitHub validation and PR #2 — Complete

## Completed

- M0: Environment and GitHub audit
- M1: Product specification and architecture — complete
- M2: Repository initialization and development foundation — complete
- M2.1: Foundation hardening — complete
- M3: Authentication, permissions and database — complete
- M3.1: Security remediation — complete
- M3.2: Tenant isolation, RBAC and application security hardening — complete
- M3.2.1: Final remediation — complete
  - Task 1: CSRF model exists in git (was gitignored by `*token*` pattern; fixed `.gitignore` with `!src/tacticfoundry/**/*.py`)
  - Task 2: Rate limiting redesigned — separate IP/account buckets, dedicated RATE_LIMIT_KEY (not CSRF_SECRET_KEY), keyed-hashed identifiers, atomic PostgreSQL upsert, Retry-After header, no block extension on retry
  - Task 3: CSRF security — Origin validation with trusted origins, Referer fallback, missing Origin/Referer rejection, constant-time digest comparison
  - Task 4: Privileged role assignment — platform_admin/security_admin grantable only by platform_admin; other roles by platform_admin or security_admin; self-assignment prevented; cross-organization denied; duplicate prevented
  - Task 5: Transactional integrity — user creation (user + membership + audit in one transaction), role assignment (role + audit in one transaction), rollback tests
  - Task 6: Migration validation — migration `a1b2c3d4e5f6` matches models, unique constraints correct, FK cascade on csrf_tokens.session_id
  - Task 7: Tests — 30 unit tests + comprehensive integration tests (rate limiting concurrency, CSRF/Origin, privileged role assignment, transactional integrity)
  - Task 8: PR #2 created from feature/m3-auth-database to main
  - Task 9: All documentation updated

## In progress

- None

## Next task

M4 — Event ingestion and normalization (NOT STARTED — M3.2.1 must be merged first)

## Git commits

- M2: `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa` (main)
- M2.1: `5adeca6` (main)
- M3: `385adbb` (main)
- M3.1: `58bc2a5` (main)
- M3.2: `fa45708` (feature/m3-auth-database)
- M3.2.1: latest (feature/m3-auth-database)

## Pull requests

- PR #1: https://github.com/SadashivPole/TacticFoundry/pull/1 (already merged into main at c955252)
- PR #2: https://github.com/SadashivPole/TacticFoundry/pull/2 (feature/m3-auth-database → main, contains M3.2 + M3.2.1)

## CI results

- M3.2.1 CI: pending on GitHub Actions (all 4 Python versions: 3.11, 3.12, 3.13, 3.14)
- M3.1 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/50229661424 — SUCCESS

## Test results

- Unit: 30 passed (tests/unit/)
- Integration: written against real PostgreSQL pattern (tests/integration/) — runs on CI
- Total unit: 30 passed

## Security issues corrected (M3.2.1)

1. CSRF model was gitignored (`*token*` pattern) → fixed `.gitignore`, added `csrf_token.py` to tracking
2. Rate limiting used combined IP+username identifier → separate IP and account buckets with dedicated RATE_LIMIT_KEY
3. CSRF used CORS-only → synchronizer-token with Origin validation and Referer fallback
4. Role assignment lacked grant policy → explicit policy: platform_admin/security_admin only grantable by platform_admin
5. User creation committed user and audit separately → single transaction with rollback
6. Rate limiter reused CSRF_SECRET_KEY → dedicated RATE_LIMIT_KEY configuration
