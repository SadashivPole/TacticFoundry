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
- No automatic firewall modification or account disablement in the initial release
- All consequential response actions require explicit human approval
- AI is optional analyst assistance only; never a trusted command source
- Audit logging for authentication, authorization, detection changes, and response actions
- TLS for external communication; encrypted credentials at rest

## What is out of scope

- Production SIEM access credentials
- Actual containment actions outside an authorized isolated lab
- Risky security simulations outside an authorized isolated lab
