# TacticFoundry Project Status

Updated after each milestone. Never fabricate progress.

## Current milestone
M19 — Security hardening and reliability — In progress

- Externalized all hardcoded credentials from docker-compose.yml (SECRET_KEY, SESSION_TOKEN_PEPPER, CSRF_SECRET_KEY, RATE_LIMIT_KEY, DATABASE_URL) → environment variable substitutions
- Rotated PostgreSQL role password via ALTER ROLE; created verified database backup outside repository
- Added restart: unless-stopped to PostgreSQL service for restart resilience
- Added /health/live (process availability), /health/ready (database connectivity via SELECT 1), /health (compatibility)
- Dockerfile HEALTHCHECK updated to use /health/ready; removed obsolete Compose version attribute
- Added health endpoint unit and integration tests (liveness, readiness, secret leakage, compatibility, AuditEvent persistence)
- All commits use Sadashiv Pole <sadashivpole1@gmail.com>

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
- M4 — Event ingestion and normalization — COMPLETE — Merged into main (PR #3)
  - Task 1: Event model (Event, EventMapping, Outbox) — OCSF-aligned
  - Task 2: Event ingestion API — 8 endpoints (ingest, batch, get, list, mappings, normalize, outbox)
  - Task 3: Normalization layer — field mapping, transforms, OCSF conversion
  - Task 4: MITRE ATT&CK enrichment
  - Task 5: Durable outbox consumer — retry publisher with dead-lettering
  - Task 6: Alembic migration b7d3f1a9c2e4 — events, event_mappings, outbox tables
  - Task 7: 88 tests (unit + integration), CI passing on Python 3.11-3.14

## Completed
- M5 Stage 1 — Detection rule model + CRUD API — COMPLETE
- M5 Stage 2 — Sigma rule conversion engine — COMPLETE
- M5 Stage 3 — Detection rule test engine — COMPLETE
- M5 Stage 4 — Adversary simulation — COMPLETE
- M5 Stage 5 — First SIEM connector (Splunk HEC) — COMPLETE
- M5 Stage 6 — Deployment (Docker, docker-compose, health checks) — COMPLETE
- Modules A, B (Content Factory, Validation Engine) — COMPLETE
- Module G (Detection & Correlation Engine) — COMPLETE
  - Task 1: CorrelationRule engine — multi-event ordered sequence matching with time windows
  - Task 2: Timestamp-aware correlation with safe handling of missing/malformed timestamps
  - Task 3: Event grouping by user, host, IP, process attributes
  - Task 4: Multiple matching conditions per step (field operators + Sigma-compatible detection)
  - Task 5: Correlation evidence and matched-event references
  - Task 6: Detection severity and MITRE ATT&CK context
  - Task 7: Protection against unbounded event processing (max_events limit)
  - Task 8: Clear evaluation results with match status and evidence
  - Task 9: Authenticated API endpoints (CRUD + evaluate + results)
  - Task 10: RBAC permissions (correlation:read/create/update/delete), deny-by-default
  - Task 11: Database models (correlation_rules, correlation_results) + Alembic migration
  - Task 12: Unit tests (35 tests) — all passing
  - Task 13: Integration tests (15 tests) — written for real PostgreSQL CI
- Module H (Alert & Incident Management) — COMPLETE
- Modules I–M (Playbook Engine, Controlled Response, Threat Intel, AI Investigation, SOC Analytics) — COMPLETE

## Next task
M19 — Security hardening and reliability — COMPLETE — Merged into main via PR #9 on January 1, 2027.
M20 — End-to-end testing and production deployment preparation — Current milestone.
PR #10 — Fix flaky C2 beacon test due to hour boundary — Open, pending review.

## Git commits
- M2: `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa` (main)
- M2.1: `5adeca6` (main)
- M3: `385adbb` (main)
- M3.1: `58bc2a5` (main)
- M3.2: `fa45708` (main, via PR #2 merge)
- M3.2.1: `8a22320` (main, via PR #2 merge)
- M3.2.2: `719aa12` (main, via PR #2 merge)

## Pull requests
- PR #1: https://github.com/SadashivPole/TacticFoundry/pull/1 (already merged into main)
- PR #2: https://github.com/SadashivPole/TacticFoundry/pull/2 (MERGED into main — contains M3.2 + M3.2.1 + M3.2.2)
- PR #3: https://github.com/SadashivPole/TacticFoundry/pull/3 (MERGED into main — contains M4 event ingestion)

## CI results
- M3.2.2 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/51509392997 — SUCCESS (all 4 Python versions: 3.11, 3.12, 3.13, 3.14)
- M4 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/51921847102 — SUCCESS (all 4 Python versions: 3.11, 3.12, 3.13, 3.14)
- PR #9 / M19 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/53114616765 — SUCCESS (all 4 Python versions: 3.11, 3.12, 3.13, 3.14)
- PR #9 Merge CI (run #188): https://github.com/SadashivPole/TacticFoundry/actions/runs/53115726193 — 4 jobs completed; all 4 jobs exited with code 1 due to flaky C2 beacon test (datetime minute overflow at hour boundary), not due to Node.js 20 deprecation (Node.js 20 deprecation was a warning, not the cause)
- PR #10 CI: https://github.com/SadashivPole/TacticFoundry/actions/runs/53121359167 — SUCCESS (all 4 Python versions: 3.11, 3.12, 3.13, 3.14); fixed C2 beacon test timestamp arithmetic

## Test results
- Unit: 382 passed (tests/unit/)
- Integration: 177 passed against real PostgreSQL on CI (tests/integration/)
- Total: 559 tests passing per Python version

## Security issues corrected (M3.2.2)
1. CSRF authentication-source confusion — cookie vs Bearer decision was inconsistent → authoritative decision, ambiguous credentials rejected
2. Rate-limit window tests only modified one bucket → all three buckets now expired consistently in tests
3. Account lockout DoS test had wrong expectation — IP bucket blocks across usernames → rewritten to test IP-level, account-level, and unrelated account scenarios
4. clear_rate_limit() docstring claimed combined bucket clearing → updated to match implementation (account bucket only)

## M19 — Security hardening and reliability (2026-12-31)
- Secret management: All hardcoded credentials (SECRET_KEY, SESSION_TOKEN_PEPPER, CSRF_SECRET_KEY, RATE_LIMIT_KEY, DATABASE_URL) removed from docker-compose.yml and replaced with environment variable substitutions. Credentials provided via Git-ignored .env file.
- PostgreSQL restart resilience: Added restart: unless-stopped to postgres service.
- Database-aware health checks: Added /health/ready endpoint that verifies database connectivity via SELECT 1; /health now reflects readiness; /health/live confirms process availability. Dockerfile HEALTHCHECK updated to use /health/ready.
- Removed obsolete Compose version attribute.
- Test coverage: Health endpoint unit tests (liveness, readiness, secret leakage, compatibility) and integration tests (DB readiness, AuditEvent persistence).
