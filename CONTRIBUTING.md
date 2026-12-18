# Contributing to TacticFoundry

Thank you for contributing. TacticFoundry is a security engineering platform, so contributions must respect trust boundaries and verification standards.

## How to contribute

1. Fork the repository and create a feature branch from `main`.
2. Implement a focused change with tests.
3. Run the test suite (`pytest`) and any affected checks.
4. Update documentation (`docs/`, `README.md`) to match the change.
5. Open a pull request describing what, why, and how you tested.

## Pull request guidelines

- One logical change per PR.
- Include tests for new behavior.
- Update `docs/PROJECT_STATUS.md` and `docs/IMPLEMENTATION_LOG.md` for milestone work.
- Do not commit secrets, private lab logs, or unredacted personal data.
- Do not claim a feature is "production-ready" without evidence.

## Verification statuses

Use these statuses honestly and never interchangeably:
- Implemented — code exists
- Unit tested — covered by unit tests
- Integration tested — covered by integration tests
- Lab validated — proven in an isolated lab
- SIEM verified — proven against a real SIEM
- Production deployed — running in production

## Code of conduct

See `CODE_OF_CONDUCT.md`.

## License

By contributing, you agree your contributions are licensed under Apache-2.0.
