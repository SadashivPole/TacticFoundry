# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.0 (main) | Yes |

## Reporting a vulnerability

Please disclose security vulnerabilities responsibly. Do not open a public issue for a security vulnerability.

Email: sadashivpole1@gmail.com

Include:
- Description of the vulnerability
- Steps to reproduce
- Affected component(s) and version(s)
- Potential impact
- Suggested remediation (optional)

We will acknowledge receipt within 5 business days and provide an initial assessment within 10 business days.

## Security requirements (by design)

- No API keys, tokens, or passwords committed to the repository
- No hardcoded credentials
- Passwords hashed with Argon2id via passlib; never stored plaintext
- Session tokens use selector/secret + HMAC-SHA256 with a server-side pepper
  - Raw session secrets are never stored
  - Token hashes use HMAC-SHA256 (not Argon2) for performance
  - Constant-time digest comparison via `hmac.compare_digest`
- Sessions are server-side revocable with TTL expiration and `token_version` for pepper rotation
- No automatic firewall modification or account disablement in the initial release
- All consequential response actions require explicit human approval
- AI is optional analyst assistance only; never a trusted command source
- Audit logging for authentication, authorization, detection changes, and response actions
- TLS for external communication; encrypted credentials at rest
- Generic authentication failure messages (no user enumeration)
- Login rate limiting (database-backed, works across multiple workers)
- CSRF protection for cookie-authenticated state-changing requests
- HttpOnly, SameSite session cookies
- RBAC deny-by-default enforced on the backend (database-driven, organization-scoped)
- Bootstrap admin command is interactive (no hardcoded default password)

## Organization isolation (single-organization release)

- All users must belong to the configured default organization (`ORGANIZATION_NAME`)
- Organization resolved deterministically by name — never `.first()` on unordered query
- User-role assignments are organization-scoped with database uniqueness constraints
- User management queries are organization-scoped
- Cross-organization access returns HTTP 403
- Newly created users receive membership in the active organization
- No automatic role assignment to newly created users

## Authentication specifics

- Password hashing: Argon2id (passlib, scheme "argon2")
- Password strength: minimum 8 characters, maximum 128
- Session token: `selector:secret` composite token returned to client
- Session lookup: one indexed query by unique `selector` column
- Session verification: HMAC-SHA256(secret, pepper) compared with constant-time comparison
- Session cookie: HttpOnly, SameSite=lax (strict in production), secure in production
- Session TTL: configurable (default 3600 seconds)
- Revocation: server-side `is_revoked` flag + `expires_at` + `token_version`
- Token versioning: `session_token_version` setting; incrementing invalidates all sessions
- `rotate_sessions_on_pepper_change()` invalidates all sessions when pepper rotates
- All auth events (login success/failure, logout, password change, session create) written to `audit_events` table
- No credentials or secrets logged in audit events

## CSRF protection specifics

- Synchronizer-token pattern for cookie-authenticated state-changing requests
- CSRF token generated per session, stored as HMAC-SHA256 digest (never raw)
- Returned to client via login response or `/api/v1/auth/csrf-token` endpoint
- Required in `X-CSRF-Token` header for POST, PUT, PATCH, DELETE cookie-authenticated requests
- Bearer-token authentication exempt (stateless clients)
- Origin validated against configured trusted frontend origins (`ALLOWED_CORS_ORIGINS`)
- Referer used as fallback when Origin is missing
- Missing Origin and Referer → 403 Forbidden
- Constant-time digest comparison
- Token expires with session

## Rate limiting specifics

- Settings: `LOGIN_RATE_LIMIT_ATTEMPTS`, `LOGIN_RATE_LIMIT_WINDOW_SECONDS`, `LOGIN_RATE_LIMIT_BLOCK_SECONDS`
- Dedicated `RATE_LIMIT_KEY` for bucket identifier hashing (not reused from CSRF_SECRET_KEY)
- Separate buckets per source IP and per account identifier
- Combined IP+account bucket also tracked
- Bucket identifiers keyed-hashed before storage (no raw IPs/usernames)
- Atomic PostgreSQL upsert for concurrency safety across workers
- Returns HTTP 429 with `Retry-After` header when blocked
- Block not extended by retries during lockout
- Expired buckets cleaned up periodically
- Does not trust X-Forwarded-For; uses direct client IP
- On successful login, account bucket cleared (IP-wide protection for other accounts preserved)
- All three bucket updates for one failed authentication occur within a single database transaction
- Lock acquisition order: IP → account → combined (prevents deadlocks)
- Lockout is time-bounded (not indefinite); after block AND window expire, counter resets to 0

## CSRF authentication-source decision

- Session cookie + Bearer token both present → HTTP 401 (ambiguous authentication)
- Session cookie only → authenticate via cookie, enforce CSRF on unsafe methods regardless of any Authorization header
- Bearer token only → authenticate via Bearer, CSRF exempt (stateless clients)
- Neither → HTTP 401
- Malformed Bearer header never bypasses cookie CSRF validation
- CSRF validation uses the actual validated session object

## Account lockout denial-of-service review

Account-level rate limiting helps detect distributed guessing attacks (multiple IPs targeting one account), but it also creates a denial-of-service vector: an attacker who knows a username can repeatedly guess wrong from multiple IPs to lock out the legitimate user.

Mitigations:
- Lockout is time-bounded — `LOGIN_RATE_LIMIT_BLOCK_SECONDS` limits duration
- IP bucket operates independently — one user's lockout doesn't block other users on the same IP
- Account lockout never disables the account — it only rate-limits authentication
- Recovery is automatic after lockout + window expire
- IP detection preserved during account lockout — IP bucket still tracks per-IP activity independently
- Distributed attack detection preserved — account bucket aggregates attempts across IPs

Trade-off: The account bucket provides distributed attack detection at the cost of potential DoS. This is an accepted trade-off because the lockout is temporary and self-healing.

## Configuration hardening

- `SECRET_KEY`: minimum 32 characters, not the default value in production
- `SESSION_TOKEN_PEPPER`: minimum 32 characters, not the default value in production
- `CSRF_SECRET_KEY`: minimum 32 characters, not the default value in production
- `RATE_LIMIT_KEY`: minimum 32 characters, not the default value in production
- `SESSION_COOKIE_SECURE`: must be True in production
- `SESSION_COOKIE_SAMESITE`: lax or strict in production
- `ALLOWED_CORS_ORIGINS`: explicit list, no wildcards
- Insecure production settings are rejected at startup

## Role-grant policy

- `platform_admin`: grantable only by an existing platform administrator
- `security_admin`: grantable only by an existing platform administrator
- All other roles (`detection_engineer`, `soc_l1_analyst`, `soc_l2_analyst`, `soc_l3_analyst`, `threat_hunter`, `incident_responder`, `read_only_auditor`): grantable by platform_admin or security_admin
- Self-assignment of any role is prohibited
- Cross-organization role assignment is prohibited
- Duplicate role assignment is prohibited
- All role assignments are audited with actor, target, organization, previous roles, and new role

## What is out of scope

- Production SIEM access credentials
- Actual containment actions outside an authorized isolated lab
- Risky security simulations outside an authorized isolated lab
