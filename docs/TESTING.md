# TacticFoundry Testing

## Test categories

| Category | Purpose | Location |
|----------|---------|----------|
| Unit | Fast, isolated tests for individual functions/modules | `tests/unit/` |
| Integration | Tests crossing module boundaries (DB, API, services) | `tests/integration/` |
| Contract | Verify API and data contracts between components | `tests/integration/` |
| Security | Authentication, authorization, RBAC, rate limiting, CSRF | `tests/unit/`, `tests/integration/` |
| Performance | Latency, throughput, resource usage | Not yet implemented |

## Running tests locally

```bash
# Install with test dependencies
python3 -m pip install -e ".[test]"

# Run unit tests (no database required)
python3 -m pytest tests/unit -v

# Start PostgreSQL (required for integration tests)
docker compose up -d

# Run database migrations
python3 -m alembic upgrade head

# Run integration tests (requires PostgreSQL)
python3 -m pytest tests/integration -v

# Run all tests
python3 -m pytest
```

## Local test results (M3.2.2)

### Unit tests (no database required) — 33 passed

| File | Tests | Status |
|------|-------|--------|
| tests/unit/test_smoke.py | 2 | passed |
| tests/unit/test_auth_hashing.py | 4 | passed |
| tests/unit/test_rbac.py | 5 | passed |
| tests/unit/test_m32_security.py | 19 | passed |
| tests/unit/test_health.py | 4 | passed |
| **Total** | **34** | **passed** |

### M19 Coverage — Health endpoint tests

| File | Tests | Status |
|------|-------|--------|
| tests/unit/test_health.py | 4 | passed |
| tests/integration/test_health.py | 3 | passed |

### Historical M3.2.2 Integration tests (require real PostgreSQL) — 64 passed on CI

Historical integration tests cover:
- Organization isolation (two orgs, cross-org access denial)
- Role assignment security (org-scoped, duplicate prevention, self-escalation)
- Database-driven permission enforcement (org-scoped permissions)
- CSRF protection (token generation, validation, Origin/Referer, cookie vs Bearer)
- Rate limiting (excessive failures, expiry, lockout, concurrency, window/lockout semantics)
- Role reconciliation (excessive permission removal)
- Session token versioning (rotation invalidation)
- Transaction rollback
- Genuine concurrency (ThreadPoolExecutor, independent DB sessions per worker)
- Account lockout DoS (repeated attacks, recovery, no indefinite lockout)

### CI test matrix

GitHub Actions runs `pytest` against Python 3.11, 3.12, 3.13, and 3.14 on every push and pull request to `main`, and on manual dispatch (`workflow_dispatch`). A PostgreSQL service container is started, migrations are run, then tests execute.

M3.2.2 CI run: https://github.com/SadashivPole/TacticFoundry/actions/runs/50479694030 — **All 4 matrix jobs: success**
M3.1 CI run: https://github.com/SadashivPole/TacticFoundry/actions/runs/50229661424 — **All 4 matrix jobs: success**

## Test statuses

TacticFoundry distinguishes honestly between:
- Implemented — code exists
- Unit tested — covered by unit tests
- Integration tested — covered by integration tests
- Lab validated — proven in an isolated lab
- SIEM verified — proven against a real SIEM
- Production deployed — running in production

These statuses are never interchangeable.

## Test counts by category (M3.2.2)

| Category | Count |
|----------|-------|
| Unit tests | 30 |
| PostgreSQL integration tests | 64 (CI-verified against real PostgreSQL) |
| API security tests | Included in integration (CSRF, RBAC, rate limiting) |
| Migration tests | Runs on CI (alembic upgrade head before tests) |
| Concurrency tests | 13 (ThreadPoolExecutor, independent DB sessions per worker) |
| **Total** | **94** |
