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
- RBAC deny-by-default enforced on the backend (database-driven)
- Bootstrap admin command is interactive (no hardcoded default password)

## Authentication specifics

- Password hashing: Argon2id (passlib, scheme "argon2")
- Password strength: minimum 8 characters, maximum 128
- Session token: `selector:secret` composite token returned to client
- Session lookup: one indexed query by unique `selector` column
- Session verification: HMAC-SHA256(secret, pepper) compared with constant-time comparison
- Session cookie: HttpOnly, SameSite=lax (strict in production), secure in production
- Session TTL: configurable (default 3600 seconds)
- Revocation: server-side `is_revoked` flag + `expires_at` + `token_version`
- All auth events (login success/failure, logout, password change, session create) written to `audit_events` table
- No credentials or secrets logged in audit events

## Rate limiting specifics

- Tracks failed login attempts per (IP, username) identifier
- Database-backed store works across multiple application workers
- Does not trust X-Forwarded-For; uses direct client IP
- Returns HTTP 429 when limit exceeded
- Rate-limit window expires after 15 minutes
- Cleared on successful login

## Configuration hardening

- `SECRET_KEY`: minimum 32 characters, not the default value in production
- `SESSION_TOKEN_PEPPER`: minimum 32 characters, not the default value in production
- `SESSION_COOKIE_SECURE`: must be True in production
- `SESSION_COOKIE_SAMESITE`: lax or strict in production
- `ALLOWED_CORS_ORIGINS`: explicit list, no wildcards
- Insecure production settings are rejected at startup

## What is out of scope

- Production SIEM access credentials
- Actual containment actions outside an authorized isolated lab
- Risky security simulations outside an authorized isolated lab
