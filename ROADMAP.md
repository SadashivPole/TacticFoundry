# TacticFoundry Roadmap

Milestones (M0–M21) with measurable acceptance criteria. Status is updated in `docs/PROJECT_STATUS.md`.

| Milestone | Focus | Target |
|-----------|-------|--------|
| M0 | Environment and GitHub audit | Complete |
| M1 | Product specification and architecture | Complete |
| M2 | Repository initialization and development foundation | Complete |
| M2.1 | Foundation hardening (CI location, test deps, Python 3.11+, CI security, docs) | Complete |
| M3 | Authentication, permissions and database | Complete |
| M4 | Event ingestion and normalization | Complete |
| M5 | Detection rule management | Complete |
| M6 | Sigma validation and conversion | Complete |
| M7 | Detection test engine | Complete |
| M8 | Adversary simulation integrations | Complete |
| M9 | First complete SIEM connector | Complete |
| M10 | Detection deployment lifecycle | Complete |
| M11 | Alert management and correlation | Complete |
| M12 | Playbook engine | Complete |

## Module G: Detection & Correlation Engine

Status: **Implemented** (unit tested)

Capabilities:
- Multi-event ordered sequence correlation
- Configurable time windows (timeframe_seconds)
- Attribute-based grouping (user, host, IP, process)
- Multiple matching conditions per step
- Sigma-compatible detection evaluation (Module C reuse)
- Correlation evidence and matched-event references
- Severity and MITRE ATT&CK context
- Safe timestamp handling (missing, malformed, out-of-order)
- Protection against unbounded event processing (max_events)
- Authenticated API: CRUD rules, evaluate, results
- RBAC: correlation:read/create/update/delete
- DB models: correlation_rules, correlation_results
- Alembic migration: f7g8h9i0j1k2

API endpoints:
- POST /api/v1/correlation/rules
- GET /api/v1/correlation/rules
- GET /api/v1/correlation/rules/{rule_id}
- PUT /api/v1/correlation/rules/{rule_id}
- DELETE /api/v1/correlation/rules/{rule_id}
- POST /api/v1/correlation/evaluate
- GET /api/v1/correlation/results
- GET /api/v1/correlation/results/{result_id}
| M13 | Incident management and evidence | Planned |
| M14 | Controlled response integrations | Planned |
| M15 | Threat intelligence | Planned |
| M16 | AI investigation assistance | Planned |
| M17 | Additional SIEM adapters | Planned |
| M18 | SOC dashboards and reporting | Planned |
| M19 | Security hardening and reliability | In Progress |
| M20 | End-to-end testing and production deployment preparation | Planned |
| M21 | Public documentation and release preparation | Planned |

See `docs/ARCHITECTURE.md` for technical design decisions.
