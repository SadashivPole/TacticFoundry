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
G Detection & Correlation Engine — planned  
H Alert & Incident Management — planned  
I Security Response Playbook Engine — planned  
J Controlled Response Automation — planned  
K Threat Intelligence — planned  
L AI-Assisted Investigation — planned  
M SOC Analytics & Reporting — planned  

## Implemented foundation (M3 + M3.1)

### Database (PostgreSQL + SQLAlchemy 2.x + Alembic)

Tables created by migrations:
- `33bb81229bdc` — Initial schema
- `048320e31aa3` — Session selector/secret redesign + login_attempts table
- `692a4e3aca8d` — UUID FK type alignment

Tables:
- `organizations` — single-organization by default, membership-designed for future multi-org
- `users` — email, username, Argon2id password hash, active/superuser flags
- `roles` — named roles with system flag
- `permissions` — granular `<resource>:<action>` permissions
- `role_permissions` — many-to-many role↔permission grants (UUID FKs)
- `user_organizations` — user↔organization membership (UUID FKs)
- `user_roles` — user↔role assignments, org-scoped (UUID FKs)
- `sessions` — user_id (UUID), selector (unique indexed), secret_digest (HMAC-SHA256), expires_at, is_revoked, token_version
- `audit_events` — actor, action, target, outcome, details, IP, user agent, timestamp
- `login_attempts` — identifier, attempt_count, window_start, blocked_until (rate limiting)

### Authentication

- Argon2id password hashing via passlib (scheme "argon2")
- Cryptographically random session selector + secret
- Token hashes stored (HMAC-SHA256); raw tokens never persisted
- Server-side revocable sessions with TTL
- Generic failure messages (no user enumeration)
- Login/logout/me/password-change API endpoints
- Database-backed rate limiting (IP + username, HTTP 429)

### Authorization (RBAC)

- 9 roles: platform_admin, security_admin, detection_engineer, soc_l1_analyst, soc_l2_analyst, soc_l3_analyst, threat_hunter, incident_responder, read_only_auditor
- Deny-by-default; permissions enforced on the backend via database associations
- Roles and permissions seeded idempotently using ROLE_PERMISSIONS[role_name]
- Runtime authorization reads UserRole → Role → RolePermission → Permission (not hardcoded matrix)
- Organization membership enforced on all authenticated requests
- Self-escalation to platform_admin prevented

### Security boundaries

- No secrets in source control
- RBAC and least-privilege permissions
- TLS for external communication; encrypted credentials at rest
- Audit logging for authz, detection changes, response actions
- Rate limiting, input validation, output sanitization
- No automatic production containment
- Pydantic settings validation rejects insecure production config

See `SECURITY.md` for the full policy.
