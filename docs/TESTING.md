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

# Run all tests
python3 -m pytest

# Run unit tests only
python3 -m pytest tests/unit -v

# Run integration tests only (requires PostgreSQL test service)
python3 -m pytest tests/integration -v
```

## Local test results (M2.1)

- `tests/unit/test_smoke.py::test_version_is_set` — passed
- `tests/unit/test_smoke.py::test_cli_runs` — passed
- Total: 2 passed

These results are **local only**. GitHub Actions CI results are reported separately on the GitHub repository's Actions tab.

## CI test matrix

GitHub Actions runs `pytest` against Python 3.11, 3.12, 3.13, and 3.14 on every push and pull request to `main`, and on manual dispatch (`workflow_dispatch`).

## Test statuses

TacticFoundry distinguishes honestly between:
- Implemented — code exists
- Unit tested — covered by unit tests
- Integration tested — covered by integration tests
- Lab validated — proven in an isolated lab
- SIEM verified — proven against a real SIEM
- Production deployed — running in production

These statuses are never interchangeable.
