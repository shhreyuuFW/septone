<div align="center">

# Septone v3.0

**Evidence-backed, dual-mode API security assessment framework (`septone` / `spt`)**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![OWASP API Top 10 (2023)](https://img.shields.io/badge/OWASP-API%20Top%2010%202023-orange.svg)](https://owasp.org/API-Security/)

</div>

---

Septone v3.0 is a 100% MIT open-source API security assessment framework designed for CI/CD pipelines, security engineers, and AppSec teams. It supports both **zero-service local CLI usage** and a **self-hosted Team Platform** with no Redis/ARQ dependency.

## Architecture: Dual-Mode Core

Both deployment modes execute the exact same async `septone` core engine:

| Mode | Services Required | Storage & Queue | Interface |
|---|---|---|---|
| **Local CLI / CI (`local-cli`)** | None | SQLite (WAL mode) + in-process `asyncio` supervisor | `septone` / `spt` CLI + GitHub Action (`action.yml`) |
| **Team Platform (`team-platform`)** | FastAPI + PostgreSQL 16 | PostgreSQL `FOR UPDATE SKIP LOCKED` job queue (**no Redis/ARQ**) | REST + SSE API + React/TypeScript Triage Console (`web/`) |

## Key Capabilities

- **Canonical `OperationGraph` Discovery**: Normalizes **OpenAPI 2.0/3.0/3.1** (JSON/YAML), **HAR 1.2**, **Postman v2.1**, and **GraphQL** (SDL & introspection) into a unified graph.
- **Safety Profiles**:
  - `passive` — zero mutating requests; audits specs, schemas, OIDC metadata, headers, and PII/tokens.
  - `safe-active` *(default)* — strictly non-destructive probes; hard-blocks destructive SQL, unowned deletes, and DoS bursts.
  - `aggressive` — explicit opt-in for extended active checks.
- **Nuclei-Compatible YAML Runner**: Async `ScanOrchestrator` with semaphore concurrency, token-bucket rate limiting, cooperative cancellation, and 20 curated defensive header/CORS/cookie/misconfiguration templates.
- **Offline GraphQL Schema Linter & AST Query Validator**: Uses `graphql-core` to detect unbounded recursive cycles, missing pagination caps, sensitive fields, introspection exposure, depth/alias/directive limits, circular fragments, and batch query caps.
- **Auth Manager & Passive JWT/OIDC Auditor**: Multi-role auth profiles, AES-256-GCM encrypted credential vault, and offline JWT/OIDC discovery checks.
- **Scoring & Honest Compliance Framing**: CVSS v3.1 base scoring and **Control Reference Mapping** (OWASP API Top 10 2023, OWASP ASVS v4.0.3, CWE, PCI-DSS v4.0, GDPR Art. 32, India DPDP Act 2023, and ISO/IEC 27001 control IDs/short titles). Control references aid engineering triage and do **not** claim automated regulatory certification.
- **Zero-Raw-PII Reports**: Self-contained offline **HTML/print-PDF** report (zero external CDNs, CSP header, strict XSS escaping), formula-safe **CSV** export, and **OASIS SARIF v2.1.0** for GitHub Code Scanning.
- **Reusable GitHub Action**: Drop-in composite action in [`action.yml`](action.yml) supporting `lint` and `scan` modes with optional SARIF upload.

## Self-Security Invariants

- **DNS-Pinning Anti-SSRF Transport**: Resolves DNS once, validates all IPs via `ipaddress` (catching IPv4-mapped IPv6, octal, hex, and decimal encodings), hard-blocks cloud metadata IPs (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`), preserves TLS SNI/hostname verification, and re-validates every redirect hop.
- **Untrusted Spec & Regex Hardening**: Remote OpenAPI `$ref` resolution is disabled by default; XML uses `defusedxml`; user/template regex executes via `regex` with explicit timeouts.
- **Zero-Raw-PII Privacy Pipeline**: `PIIRedactor` (Luhn, Verhoeff, entropy + prefix checks, HMAC-SHA256 correlation digest) runs before persistence, logging, and report export.
- **Control Plane Hardening**: Argon2id password hashing, `HttpOnly`/`SameSite=Lax` sessions, synchronizer `X-CSRF-Token`, RBAC (`viewer` / `analyst` / `admin`), hashed `spt_` CI API keys, strict CORS, and security headers.

## Quick Start

### 1. Install Locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate

pip install -e ".[platform]"
spt --version
spt info
```

### 2. Offline Linting (No Target Required)

```bash
# Lint an OpenAPI specification and export SARIF + HTML + CSV
spt lint --openapi api.yaml --sarif results.sarif --html-out report.html --csv-out findings.csv

# Lint a GraphQL SDL schema and query payload
spt lint --graphql-sdl schema.graphql --graphql-query query.graphql --env production

# Audit an OIDC discovery document
spt lint --oidc-config openid-configuration.json
```

### 3. Active Scanning & Benchmarks

```bash
# Scan using built-in defensive templates
spt scan --openapi api.yaml --builtin-templates --profile safe-active --fail-on high \
  --sarif results.sarif --html-out report.html --csv-out findings.csv

# Evaluate precision/recall against a benchmark manifest
spt benchmark --target vampi --results-json scan_result.json --min-recall 0.80
```

### 4. Team Platform (Docker Compose)

```bash
cp .env.example .env
# Edit .env to set POSTGRES_PASSWORD, SEPTONE_MASTER_KEY, and SEPTONE_PII_HMAC_KEY
docker compose --profile platform up -d --build
```

Open **http://localhost:8000** to bootstrap the initial admin user and access the **React + TypeScript Triage Console**.

To also run intentionally vulnerable local lab targets (`vampi`, `dvga`, `genuni`):

```bash
docker compose --profile labs up -d
```

### 5. GitHub Action (`action.yml`)

```yaml
- name: Septone API Security Lint
  uses: ./
  with:
    mode: lint
    openapi: api/openapi.yaml
    fail-on: high
    sarif-output: septone-results.sarif
    html-output: septone-report.html
    upload-sarif: "true"
```

## Project Structure

```text
├── action.yml              # Reusable composite GitHub Action
├── Dockerfile              # Multi-stage non-root build (Node 22 + Python 3.12)
├── docker-compose.yml      # `platform` (Postgres 16 + Septone) and `labs` profiles
├── pyproject.toml          # Packaging, dependencies, ruff, mypy, pytest config
├── alembic/                # Async database migrations
├── benchmarks/             # Labeled ground-truth benchmark manifests
├── src/septone/            # Core v3.0 Python package
│   ├── api/                # FastAPI control plane, RBAC, CSRF, DB job queue, SSE
│   ├── auth/               # Target Auth Manager & passive JWT/OIDC auditor
│   ├── benchmark/          # Precision/recall evaluator
│   ├── cli/                # Typer CLI (`septone` / `spt`)
│   ├── compliance/         # Honest Control Reference Mapping
│   ├── core/               # Config, logging, safety, anti-SSRF transport, H2 seam
│   ├── discovery/          # OpenAPI, HAR, Postman, GraphQL adapters & linters
│   ├── engine/             # Async ScanOrchestrator & runner
│   ├── models/             # Canonical OperationGraph, Finding, ScanResult models
│   ├── plugins/            # Detection plugins
│   ├── reporting/          # SARIF v2.1.0, offline HTML/print-PDF, formula-safe CSV
│   ├── scoring/            # CVSS v3.1 calculator
│   ├── security/           # Anti-SSRF guard, PIIRedactor, AES-256-GCM vault
│   ├── storage/            # SQLAlchemy 2.0 async models & repository
│   └── templates/          # Nuclei-compatible YAML loader, runner, 20 templates
├── web/                    # Vite + React + TypeScript Triage Console
├── tests/                  # Network-mocked unit tests
└── legacy_v2/              # Read-only archive of Semester-2 prototype
```

## Documentation & Governance

- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [MIT License](LICENSE)

## Authorized Use Disclaimer

Septone is intended for **authorized security testing, defensive engineering, and educational labs only**. Never scan targets without explicit permission from the owner.
