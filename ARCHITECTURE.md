# TacticFoundry Architecture

## Design principles

- Integrate with existing SIEMs; do not replace them.
- Modular, independently versioned components (Modules A–M).
- Stdlib-first Python backend; minimal dependencies.
- Alerts only — never auto-block. Consequential response actions require human approval.
- Honest verification statuses: Implemented / Unit tested / Integration tested / Lab validated / SIEM verified / Production deployed.

## Baseline stack

- Backend: Python, FastAPI, Pydantic
- Database: PostgreSQL (migrations via Alembic)
- Detection: Sigma, pySigma, OCSF-aligned event model, MITRE ATT&CK
- Background jobs: durable work queue/outbox (PostgreSQL-backed); Redis/message broker added only when justified
- Infrastructure: Docker, Docker Compose, GitHub Actions
- Testing: pytest (unit, integration, contract, security, performance)

## Module boundaries (current state)

A Detection Content Factory — planned  
B Detection Validation Engine — planned  
C Detection-as-Code CI/CD — planned  
D Adversary Simulation — planned  
E Telemetry Ingestion & Normalization — planned  
F Multi-SIEM Connector Framework — planned  
G Detection & Correlation Engine — implemented, unit tested  
H Alert & Incident Management — planned  
I Security Response Playbook Engine — planned  
J Controlled Response Automation — planned  
K Threat Intelligence — planned  
L AI-Assisted Investigation — planned  
M SOC Analytics & Reporting — planned  

## Implemented foundation (M3 + M3.1 + M3.2 + M3.2.1)

### Database (PostgreSQL + SQLAlchemy 2.x + Alembic)

Tables created by migrations:
- `33bb81229bdc` — Initial schema (9 tables)
- `048320e31aa3` — Session selector/secret redesign + login_attempts table
- `692a4e3aca8d` — UUID FK type alignment
- `a1b2c3d4e5f6` — rate_limit_buckets, csrf_tokens tables + unique constraints

Tables:
- `organizations` — single-organization by default, membership-designed for future multi-org
- `users` — email, username, Argon2id password hash, active/superuser flags
- `roles` — named roles with system flag
- `permissions` — granular `<resource>:<action>` permissions
- `role_permissions` — many-to-many role↔permission grants (UUID FKs, unique constraint)
- `user_organizations` — user↔organization membership (UUID FKs, unique constraint)
- `user_roles` — user↔role assignments, org-scoped (UUID FKs, unique constraint)
- `sessions` — user_id (UUID), selector (unique indexed), secret_digest (HMAC-SHA256), expires_at, is_revoked, token_version
- `audit_events` — actor, action, target, outcome, details, IP, user agent, timestamp
- `login_attempts` — identifier, attempt_count, window_start, blocked_until (rate limiting)
- `rate_limit_buckets` — bucket_key (unique), bucket_type, attempt_count, window_start, blocked_until
- `csrf_tokens` — session_id (FK), token_digest (HMAC-SHA256), expires_at

### Authentication

- Argon2id password hashing via passlib (scheme "argon2")
- Cryptographically random session selector + secret
- Token hashes stored (HMAC-SHA256); raw tokens never persisted
- Server-side revocable sessions with TTL
- Token versioning: `token_version` validated against `settings.session_token_version`
- `rotate_sessions_on_pepper_change()` invalidates all sessions on pepper rotation
- Generic failure messages (no user enumeration)
- Login/logout/me/password-change API endpoints
- Database-backed rate limiting (IP + account, HTTP 429 with Retry-After)

### Authentication-source decision (cookie vs Bearer)

- Session cookie + Bearer token both present → HTTP 401 (ambiguous authentication)
- Session cookie only → authenticate via cookie, enforce CSRF on unsafe methods
- Bearer token only → authenticate via Bearer, CSRF exempt
- Neither → HTTP 401
- Malformed Bearer header never bypasses cookie CSRF validation

### Authorization (RBAC)

- 9 roles: platform_admin, security_admin, detection_engineer, soc_l1_analyst, soc_l2_analyst, soc_l3_analyst, threat_hunter, incident_responder, read_only_auditor
- Deny-by-default; permissions enforced on the backend via database associations
- Permission resolution: User → UserRole (org-scoped) → Role → RolePermission → Permission
- Roles and permissions seeded idempotently using ROLE_PERMISSIONS[role_name]
- Reconciliation process removes excessive permissions from system roles
- Organization membership enforced on all authenticated requests
- Self-escalation to platform_admin prevented
- Only platform administrators may grant platform_admin or security_admin
- Role-grant policy enforced in the same transaction as the assignment

### CSRF protection

- Synchronizer-token pattern
- Per-session CSRF token stored as HMAC-SHA256 digest
- Required in X-CSRF-Token header for POST/PUT/PATCH/DELETE cookie-authenticated requests
- Bearer-token authentication exempt
- Origin validated against configured trusted frontend origins
- Referer used as fallback when Origin is missing
- Missing Origin and Referer → 403 Forbidden
- Constant-time digest comparison
- CSRF validation uses the actual validated session object

### Rate limiting

- Settings: LOGIN_RATE_LIMIT_ATTEMPTS, LOGIN_RATE_LIMIT_WINDOW_SECONDS, LOGIN_RATE_LIMIT_BLOCK_SECONDS
- Dedicated RATE_LIMIT_KEY for bucket identifier hashing (not reused from CSRF_SECRET_KEY)
- Separate buckets per source IP and per account identifier
- Combined IP+account bucket also tracked
- Bucket identifiers keyed-hashed before storage (no raw IPs/usernames)
- Atomic PostgreSQL upsert for concurrency safety across workers
- All three bucket updates for one failed authentication within a single database transaction
- Consistent lock acquisition order (IP → account → combined) prevents deadlocks
- Returns HTTP 429 with Retry-After header when blocked
- Block not extended by retries during lockout
- Expired buckets cleaned up periodically
- Does not trust X-Forwarded-For; uses direct client IP
- On successful login, account bucket cleared (IP-wide protection for other accounts preserved)
- Lockout is time-bounded (not indefinite); after block AND window expire, counter resets to 0

### Security boundaries

- No secrets in source control
- RBAC and least-privilege permissions
- TLS for external communication; encrypted credentials at rest
- Audit logging for authz, detection changes, response actions
- Rate limiting, input validation, output sanitization
- No automatic production containment
- Pydantic settings validation rejects insecure production config

### Module G: Detection & Correlation Engine

Correlation rules are stored in `correlation_rules` and match results in `correlation_results`. The engine:

- Matches ordered event sequences within configurable time windows
- Groups events by common attributes (user, host, IP, process)
- Supports Sigma-compatible detection logic per step (reuses Module C evaluator)
- Handles missing/malformed/out-of-order timestamps safely
- Caps event processing at `max_events` to prevent unbounded work
- Returns match status, matched-event references, and evidence
- Does NOT create alerts, incidents, or execute response actions (Modules H, I, J)

Permissions: `correlation:read/create/update/delete`, deny-by-default.

See `SECURITY.md` for the full policy.
