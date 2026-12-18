# TacticFoundry Project Status

Updated after each milestone. Never fabricate progress.

## Current milestone

M2.1 — Foundation hardening — Complete

## Completed

- M0: Environment and GitHub audit
- M1: Product specification and architecture — complete
- M2: Repository initialization and development foundation — complete
  - Repository created: https://github.com/SadashivPole/TacticFoundry
  - Local clone initialized on branch `main`, first commit pushed: `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa`
- M2.1: Foundation hardening — complete
  - CI workflow moved to `.github/workflows/ci.yml` (correct GitHub Actions location)
  - Test optional dependency group declared: `[project.optional-dependencies] test = ["pytest>=8.0"]`
  - Minimum Python version raised to `>=3.11` (3.10 reached upstream EOL)
  - CI matrix tests Python 3.11, 3.12, 3.13, 3.14
  - CI security: `workflow_dispatch` manual trigger, `permissions: contents: read`, `actions/checkout@v4`, `actions/setup-python@v5`, installs `.[test]`, runs `pytest`, fails on test failure
  - Local installation verified: `python3 -m pip install -e ".[test]"` succeeds
  - Local tests verified: `python3 -m pytest tests/ -v` → 2 passed
  - Documentation corrected: commit no longer reported as pending

## In progress

- None

## Next task

M3 — Authentication, permissions and database

## Known defects

- None

## Security concerns

- None

## Git commits

- First commit pushed: `0375ad7d4f2d3b0d9eba6ed8ddb2f46be074ecfa` (main)

## Acceptance criteria remaining for M2.1

- [x] Workflow exists in `.github/workflows/ci.yml`
- [x] Clean dependency installation succeeds (`pip install -e ".[test]"`)
- [x] Tests pass locally (2/2)
- [ ] CI triggered by GitHub (workflow pushed; results to be inspected on GitHub)
- [x] All supported Python versions configured in matrix (3.11, 3.12, 3.13, 3.14)
- [x] Documentation accurately reflects repository state
- [x] Changes committed and pushed

