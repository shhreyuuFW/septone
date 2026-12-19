# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `3.0.x` | Yes |
| `legacy_v2/` | No (read-only historical archive) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities in Septone itself.

Instead, report vulnerabilities privately with:
1. A concise description of the issue and affected component (`src/septone/...` or `web/src/...`).
2. Steps to reproduce or a minimal proof of concept.
3. Potential impact and any suggested remediation.

You can use GitHub Security Advisories (private vulnerability reporting) on the repository once published.

## Built-In Security Guarantees

Septone enforces strict self-security invariants across its codebase:
- **DNS-Pinning Anti-SSRF Transport** (`src/septone/security/ssrf.py`, `src/septone/core/transport.py`) blocking cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`) and re-validating redirects.
- **Zero-Raw-PII Privacy Pipeline** (`src/septone/security/redactor.py`) running before persistence, logging, and report export.
- **Encrypted Credential Vault** (`src/septone/security/vault.py`) using AES-256-GCM.
- **Offline XSS-Safe HTML & Formula-Safe CSV Reports** (`src/septone/reporting/`).
- **Control Plane AuthN/AuthZ** (`src/septone/api/`) using Argon2id, `HttpOnly`/`SameSite` cookies, synchronizer CSRF tokens, RBAC, and hashed `spt_` API keys.
- **Non-Root Container Runtime** (`Dockerfile` runs as unprivileged user `septone`).

## Authorized Testing Policy

Septone is built exclusively for authorized security assessments, defensive schema/code linting, and local educational labs. Users are solely responsible for obtaining written authorization before scanning any external system.
