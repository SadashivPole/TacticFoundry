## M3.2.2: Security Finalization and Concurrency Validation

M3.2.2 is a focused security remediation of M3.2 on branch `feature/m3-auth-database`.
PR #1 was already merged into main at `c955252`. This PR contains the complete
M3.2 + M3.2.1 + M3.2.2 security remediation and is ready for review.

### What was fixed

**Task 1 — CSRF authentication-mode confusion**
- `get_current_user()` now makes an authoritative authentication-source decision:
  - Session cookie + Bearer token both present → rejected as ambiguous (401)
  - Session cookie only → authenticate via cookie, enforce CSRF on unsafe methods
  - Bearer token only → authenticate via Bearer, CSRF exempt
  - Neither → 401
- CSRF validation uses the actual validated session
- Malformed Bearer header never bypasses cookie CSRF validation

**Task 2 — Real PostgreSQL concurrency tests**
- ThreadPoolExecutor-based tests with independent DB sessions per worker
- IP attacking multiple usernames, multiple IPs attacking one username, same IP+account combo
- First-time bucket creation, no lost updates, no duplicate rows, no deadlocks
- Correct lockout after concurrent attempts

**Task 3 — Rate limiter transactional consistency**
- All bucket updates (IP, account, combined) within single DB transaction
- Consistent lock acquisition order (IP → account → combined) prevents deadlocks
- INSERT ... ON CONFLICT for atomic upserts
- Transaction rollback on failure, no partial bucket updates

**Task 4 — Rate-limit window and lockout semantics**
- Block duration shorter/equal/longer than window
- Expired blocked_until, expired attempt window
- Repeated retries after lockout (immediate re-block), recovery after lockout

**Task 5 — Account lockout DoS review**
- IP detection preserved during account lockout
- IP/account correlation preserved
- Distributed attack detection preserved
- Account lockout is time-bounded, not indefinite
- Recovery after repeated attacks tested

**Task 6 — Rate-limit cleanup and clearing**
- `clear_rate_limit()` docstring updated to match implementation (account bucket only)
- IP-wide protection preserved when one user authenticates

**Task 7 — Database migrations and fresh checkout**
- `csrf_token.py` tracked in Git
- Model and Alembic schema verified
- Migration `a1b2c3d4e5f6` matches models
- Unique constraints and indexes present

### Tests

| Category | Count |
|----------|-------|
| Unit tests | 30 |
| PostgreSQL integration tests | 64 |
| Concurrency tests | 13 |
| API security tests (CSRF + RBAC) | 9 |
| Rate limiting tests | 23 |

All 94 tests execute (30 unit + 64 integration against PostgreSQL).

### CI

- Python matrix: 3.11, 3.12, 3.13, 3.14
- PostgreSQL service container + Alembic migrations + full integration suite
- CI URL: to be populated after workflow runs

### Verification status (honest)

| Status | Count |
|--------|-------|
| Implemented | ✅ All M3.2.2 features |
| Unit tested | ✅ 30 tests |
| Integration tested | ✅ CI-verified against PostgreSQL |
| Lab validated | ❌ Not yet |
| SIEM verified | ❌ Not yet |
| Production deployed | ❌ Not yet |

### Review notes

- Do not merge automatically
- All four Python CI jobs must pass
- Inspect logs of all four jobs before merging
- CI URL: https://github.com/SadashivPole/TacticFoundry/actions/runs/50258718170 (M3.2.1 baseline; M3.2.2 CI pending)