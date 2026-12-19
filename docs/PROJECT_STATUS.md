# TacticFoundry Project Status

Updated after each milestone. Never fabricate progress.

## Current milestone

M3.2.2 — Security finalization and concurrency validation — Complete

## Completed

- M0: Environment and GitHub audit
- M1: Product specification and architecture — complete
- M2: Repository initialization and development foundation — complete
- M2.1: Foundation hardening — complete
- M3: Authentication, permissions and database — complete
- M3.1: Security remediation — complete
- M3.2: Tenant isolation, RBAC and application security hardening — complete
- M3.2.1: Final remediation — complete
- M3.2.2: Security finalization — complete
  - Task 1: CSRF authentication-mode confusion fixed — authoritative cookie vs Bearer decision, ambiguous credentials rejected (401)
  - Task 2: Real PostgreSQL concurrency tests — ThreadPoolExecutor with independent DB sessions per worker
  - Task 3: Rate limiter transactional consistency — all bucket updates in single DB transaction, consistent lock ordering
  - Task 4: Rate-limit window and lockout semantics — shorter/equal/longer than window, expired blocked_until, expired window, repeated retries, recovery
  - Task 5: Account lockout DoS review — IP detection preserved, time-bounded lockout, recovery after repeated attacks
  - Task 6: Rate-limit cleanup — clear_rate_limit() docstring matches implementation (account bucket only)
  - Task 7: Database migrations verified — csrf_token.py tracked, model/schema match, unique constraints present
  - Task 8: Complete test suite — 30 unit + 64 integration = 94 tests, all CI-verified
  - Task 9: PR #2 updated with correct commit SHA, CI URL, test totals
  - Task 10: All documentation updated

## In progress

- None

## Next task

M4 — Event ingestion and normalization (NOT STARTED — M3.2.2 must be merged first)

## Git commits

- M2: `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa` (main)
- M2.1: `5adeca6` (main)
- M3: `385adbb` (main)
- M3.1: `58bc2a5` (main)
- M3.2: `fa45708` (feature/m3-auth-database)
- M3.2.1: `8a22320` (feature/m3-auth-database)
- M3.2.2: `d57b3ef` (feature/m3-auth-database)

## Pull requests

- PR #1: https://github.com/SadashivPole/TacticFoundry/pull/1 (already merged into main at c955252)
- PR #2: https://github.com/SadashivPole/TacticFoundry/pull/2 (feature/m3-auth-database → main, contains M3.2 + M3.2.1 + M3.2.2)

## CI results

- M3.2.2 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/50479694030 — SUCCESS (all 4 Python versions: 3.11, 3.12, 3.13, 3.14)
- M3.1 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/50229661424 — SUCCESS

## Test results

- Unit: 30 passed (tests/unit/)
- Integration: 64 passed against real PostgreSQL on CI (tests/integration/)
- Total: 94 tests passing

## Security issues corrected (M3.2.2)

1. CSRF authentication-source confusion — cookie vs Bearer decision was inconsistent → authoritative decision, ambiguous credentials rejected
2. Rate-limit window tests only modified one bucket → all three buckets now expired consistently in tests
3. Account lockout DoS test had wrong expectation — IP bucket blocks across usernames → rewritten to test IP-level, account-level, and unrelated account scenarios
4. clear_rate_limit() docstring claimed combined bucket clearing → updated to match implementation (account bucket only)
