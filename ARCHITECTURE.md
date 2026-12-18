# TacticFoundry Architecture

## Design principles

- Integrate with existing SIEMs; do not replace them.
- Modular, independently versioned components (Modules A–M).
- Stdlib-first Python backend; minimal dependencies.
- Alerts only — never auto-block. Consequential response actions require human approval.
- Honest verification statuses: Implemented / Unit tested / Integration tested / Lab validated / SIEM verified / Production deployed.

## Baseline stack

- Backend: Python, FastAPI, Pydantic
- Database: PostgreSQL (migrations via Alembic or SQLAlchemy)
- Frontend (later): Next.js, React, TypeScript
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

## Implemented foundation (M3)

### Database (PostgreSQL + SQLAlchemy 2.x + Alembic)

Tables created by migration `33bb81229bdc`:
- `organizations` — single-organization by default, membership-designed for future multi-org
- `users` — email, username, Argon2id password hash, active/superuser flags
- `roles` — named roles with system flag
- `permissions` — granular `<resource>:<action>` permissions
- `role_permissions` — many-to-many role↔permission grants
- `user_organizations` — user↔organization membership
- `user_roles` — user↔role assignments (optionally scoped to organization)
- `sessions` — user_id, token_hash (never raw token), expires_at, is_revoked
- `audit_events` — actor, action, target, outcome, details, IP, user agent, timestamp

### Authentication

- Argon2id password hashing via passlib (scheme "argon2")
- Cryptographically random session tokens (`secrets.token_urlsafe`)
- Token hashes stored; raw tokens never persisted
- Server-side revocable sessions with TTL
- Generic failure messages (no user enumeration)
- Login/logout/me/password-change API endpoints

### Authorization (RBAC)

- 9 roles: platform_admin, security_admin, detection_engineer, soc_l1_analyst, soc_l2_analyst, soc_l3_analyst, threat_hunter, incident_responder, read_only_auditor
- Deny-by-default; permissions enforced on the backend
- Roles and permissions seeded idempotently

## Security boundaries

- No secrets in source control
- RBAC and least-privilege permissions
- TLS for external communication; encrypted credentials at rest
- Audit logging for authz, detection changes, response actions
- Rate limiting, input validation, output sanitization
- No automatic production containment

See `SECURITY.md` for the full policy.
