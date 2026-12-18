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
- Session tokens cryptographically random; token hashes stored, never raw tokens
- Sessions server-side revocable with TTL expiration
- No automatic firewall modification or account disablement in the initial release
- All consequential response actions require explicit human approval
- AI is optional analyst assistance only; never a trusted command source
- Audit logging for authentication, authorization, detection changes, and response actions
- TLS for external communication; encrypted credentials at rest
- Generic authentication failure messages (no user enumeration)
- Login rate limiting
- CSRF protection for state-changing browser requests
- HttpOnly, SameSite session cookies
- RBAC deny-by-default enforced on the backend
- Bootstrap admin command is interactive (no hardcoded default password)

## Authentication specifics

- Password hashing: Argon2id (passlib, scheme "argon2")
- Session token: `secrets.token_urlsafe(32)`, hashed before storage
- Session cookie: HttpOnly, SameSite=lax, secure in production
- Session TTL: configurable (default 3600 seconds)
- Revocation: server-side `is_revoked` flag + `expires_at`
- All auth events (login success/failure, logout, password change) written to `audit_events` table

## What is out of scope

- Production SIEM access credentials
- Actual containment actions outside an authorized isolated lab
- Risky security simulations outside an authorized isolated lab
