# TacticFoundry

Open-source Detection Engineering, SIEM Integration and Security Response Playbook Platform.

TacticFoundry helps cybersecurity teams develop, validate, deploy and manage security detections and incident investigation workflows. It integrates with existing SIEM systems rather than replacing them.

## Status

Early development. First implementation milestone (M2 repository foundation) complete. See `docs/ROADMAP.md` and `docs/PROJECT_STATUS.md` for current status.

## Core principles

- **Detection-as-Code:** rules live in Git, validated before deployment.
- **Alerts only, never auto-block:** response actions require explicit human approval.
- **No fabricated results:** every capability shows its real verification status (implemented / unit-tested / integration-tested / lab-validated / SIEM-verified / production-deployed).
- **Stdlib-first, minimal dependencies:** avoid unnecessary abstractions.

## Supported audiences

- SOC analysts L1, L2, L3
- Detection engineers
- Threat hunters
- Security researchers
- Incident responders
- Security administrators
- SOC managers

## Planned modules

| Module | Purpose |
|--------|---------|
| A | Detection Content Factory — rule library, Sigma support, MITRE ATT&CK mapping |
| B | Detection Validation Engine — YAML/Sigma schema, positive/negative fixtures |
| C | Detection-as-Code CI/CD — GitHub Actions validation and staged deployment |
| D | Adversary Simulation — Atomic Red Team, Stratus Red Team (isolated lab only) |
| E | Telemetry Ingestion & Normalization — OCSF-aligned event model |
| F | Multi-SIEM Connector Framework — Splunk, Sentinel, Wazuh, Elastic, QRadar |
| G | Detection & Correlation Engine — auth, Windows, network, cloud, endpoint |
| H | Alert & Incident Management — JSON alerts, incident lifecycle |
| I | Security Response Playbook Engine — declarative, version-controlled playbooks |
| J | Controlled Response Automation — approval-gated actions |
| K | Threat Intelligence — IOC enrichment, VirusTotal/AbuseIPDB optional |
| L | AI-Assisted Investigation — optional, human-reviewed |
| M | SOC Analytics & Reporting — detection coverage, alert trends |

## Getting started

```bash
# Clone
git clone https://github.com/SadashivPole/TacticFoundry.git
cd TacticFoundry

# Create virtual environment
python -m venv .venv
source .venv/bin/activate   # Linux/macOS
# .venv\Scripts\activate    # Windows

# Install in editable mode with test dependencies
pip install -e ".[test]"

# Run tests
pytest
```

## Repository structure

```
src/tacticfoundry/      # Python package (api, core, detection, ingest, connectors, ...)
tests/                  # Unit, integration tests and fixtures
docs/                   # Architecture, security, testing, roadmap, status
detection-content/      # Sigma YAML and native SIEM rule content
playbooks/              # Declarative investigation playbooks
connectors/             # SIEM adapter implementations
ci-workflows/           # GitHub Actions pipelines
synthetic-lab-fixtures/ # Redacted/synthetic telemetry for testing
```

## Security

See `SECURITY.md` for responsible disclosure and supported versions. Never commit API keys, tokens, or lab credentials.

## License

Apache-2.0. See `LICENSE`.

## Attribution

Third-party research references (SigmaHQ/sigma, pySigma, Atomic Red Team, Stratus Red Team, Elastic detection-rules, Splunk security_content) are used for research and architectural guidance only. Their licenses and attribution requirements are preserved where components are reused. TacticFoundry is an independently named product and is not affiliated with those projects.
