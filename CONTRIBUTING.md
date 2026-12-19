# Contributing to Septone v3.0

Thank you for contributing to Septone! All contributions must preserve our architectural, typing, and security invariants defined in [`AGENTS.md`](AGENTS.md).

## Development Setup

### Python Backend

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate

pip install -e ".[dev,platform]"
```

### React + TypeScript Triage Console (`web/`)

```bash
cd web
npm ci
```

## Verification Gates

Before opening a pull request, all backend and frontend checks must pass with zero errors:

```bash
# Backend lint, strict typing, and network-mocked unit tests
ruff check .
mypy src/septone
pytest tests/unit --cov=src/septone --cov-report=term-missing

# Frontend strict typecheck, Vitest unit tests, and production build
cd web
npm run typecheck
npm test
npm run build
```

## Coding & Security Guidelines

- **Strict Typing**: `mypy --strict src/septone` and TypeScript `strict: true` (no `any`).
- **Logging**: Use Python `logging`; no `print()` in library code.
- **Safety & Privacy**: Never bypass `TargetPolicyGuard`, never commit secrets or `.env` files, and ensure `PIIRedactor` runs before persisting or exporting evidence.
- **Network-Mocked Tests**: All tests under `tests/unit/` must remain 100% network-mocked (`respx` or ASGI transports).
- **Legacy Boundary**: `legacy_v2/` is a read-only historical archive and is excluded from `ruff`, `mypy`, and `pytest`.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
