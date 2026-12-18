# TacticFoundry Testing

## Test categories

| Category | Purpose | Location |
|----------|---------|----------|
| Unit | Fast, isolated tests for individual functions/modules | `tests/unit/` |
| Integration | Tests crossing module boundaries (DB, API, services) | `tests/integration/` |
| Contract | Verify API and data contracts between components | `tests/integration/` |
| Security | Authentication, authorization, RBAC, rate limiting | `tests/unit/`, `tests/integration/` |
| Performance | Latency, throughput, resource usage | Not yet implemented |

## Running tests locally

```bash
# Install with test dependencies
python3 -m pip install -e ".[test]"

# Start PostgreSQL (required for integration tests)
docker compose up -d

# Run database migrations
python3 -m alembic upgrade head

# Run all tests
python3 -m pytest

# Run unit tests only
python3 -m pytest tests/unit -v

# Run integration tests only (requires PostgreSQL)
python3 -m pytest tests/integration -v
```

## Local test results (M3.1)

All 42 tests pass against real PostgreSQL:

| File | Tests | Status |
|------|-------|--------|
| tests/unit/test_smoke.py | 2 | passed |
| tests/unit/test_auth_hashing.py | 4 | passed |
| tests/unit/test_rbac.py | 5 | passed |
| tests/integration/test_auth_integration.py | 31 | passed |
| **Total** | **42** | **passed** |

These results are **local only**. GitHub Actions CI results are reported separately on the GitHub repository's Actions tab.

## CI test matrix

GitHub Actions runs `pytest` against Python 3.11, 3.12, 3.13, and 3.14 on every push and pull request to `main`, and on manual dispatch (`workflow_dispatch`). A PostgreSQL service container is started, migrations are run, then tests execute.

Latest CI run: https://github.com/SadashivPole/TacticFoundry/actions/runs/50228758320 — **All 4 matrix jobs: success**

## Test statuses

TacticFoundry distinguishes honestly between:
- Implemented — code exists
- Unit tested — covered by unit tests
- Integration tested — covered by integration tests
- Lab validated — proven in an isolated lab
- SIEM verified — proven against a real SIEM
- Production deployed — running in production

These statuses are never interchangeable.
