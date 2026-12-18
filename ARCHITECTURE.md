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

## Module boundaries

A Detection Content Factory — rule library, versions, MITRE mapping  
B Detection Validation Engine — schema, fixtures, regression  
C Detection-as-Code CI/CD — GitHub Actions validation/deployment  
D Adversary Simulation — Atomic Red Team, Stratus Red Team (lab only)  
E Telemetry Ingestion & Normalization — OCSF-aligned, raw preservation  
F Multi-SIEM Connector Framework — capability registry per adapter  
G Detection & Correlation Engine — auth, Windows, network, cloud, endpoint  
H Alert & Incident Management — JSON alerts, incident lifecycle  
I Security Response Playbook Engine — declarative playbooks  
J Controlled Response Automation — approval-gated actions  
K Threat Intelligence — IOC enrichment (optional external sources)  
L AI-Assisted Investigation — optional, human-reviewed  
M SOC Analytics & Reporting — coverage, trends, health

## Security boundaries

- No secrets in source control
- RBAC and least-privilege permissions
- TLS for external communication; encrypted credentials at rest
- Audit logging for authz, detection changes, response actions
- Rate limiting, input validation, output sanitization
- No automatic production containment

See `SECURITY.md` for the full policy.
