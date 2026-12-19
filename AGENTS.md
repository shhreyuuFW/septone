# Septone (`septone` / `spt`) v3.0 — Engineering & Security Contract

This file defines the non-negotiable architectural, detection, and security invariants for **Septone v3.0**. All contributors and AI sessions must follow these rules.

---

## 1. Identity, Licensing & Deployment Model

- **Project Name**: Septone (`septone` Python package; `septone` and `spt` CLI aliases).
- **License**: 100% MIT Open-Source.
- **Dual-Mode Architecture**:
  - **Local CLI / CI Mode (`local-cli`)**: Zero external services required; uses an in-process `asyncio` task supervisor and local SQLite with `PRAGMA journal_mode=WAL` and `busy_timeout=5000`.
  - **Team Platform Mode (`team-platform`)**: FastAPI control plane + PostgreSQL 16 (`FOR UPDATE SKIP LOCKED` job queue — **no Redis/ARQ dependency**) + React/TypeScript SPA.
- Both modes execute the exact same `septone` async core engine.

---

## 2. Core Architecture Seams

- **Canonical `OperationGraph`**: All protocol adapters (`REST`, `GraphQL`, and future `gRPC`, `WebSocket/SSE`, `Webhook/AsyncAPI`, `SOAP/XML`, `LLM/MCP`) translate schemas and traffic into a single normalized `OperationNode` + `ParameterSpec` graph.
- **Dedicated HTTP/2 Race Seam**: Single-packet HTTP/2 race condition testing (Phase 4) must use a dedicated `RawH2RaceTransport` seam built on `h2` + `ssl` over raw sockets, separate from the standard `httpx.AsyncClient` transport.

---

## 3. Safety Profiles

Septone enforces three explicit safety profiles at the transport and plugin layers:

1. `passive`: Zero mutating requests; audits schemas, captured traffic, response headers, and PII/tokens only.
2. `safe-active` *(default)*: Strictly non-destructive probes (boolean/timing differentials, harmless canaries, OAST callbacks, read-only cross-tenant ID swaps). Destructive SQL (`DROP`, `TRUNCATE`), unowned `DELETE` calls, and high-concurrency DoS bursts are **hard-blocked**.
3. `aggressive`: Unlocks HTTP/2 race bursts, resource-scaling probes, and state-mutating BOLA/mass-assignment checks; requires explicit opt-in.

---

## 4. Evidence-Backed Detection & Confidence Tiers

Every finding must carry reproducible differential or OAST evidence and an explicit confidence tier: `CONFIRMED`, `FIRM`, or `TENTATIVE`.

Mandatory detection rules:
- **XSS**: Never flag reflected XSS on `Content-Type: application/json` responses when `X-Content-Type-Options: nosniff` is present; require unencoded reflection in an HTML/XML/SVG or sniffable sink.
- **SSTI**: Use high-entropy arithmetic canaries (e.g., `{{9731*8647}}` -> `84143957` verified absent from baseline), never `{{7*7}}` -> `49`.
- **Boolean Blind SQLi**: Require 3-way differential proof (`baseline ≈ true_payload` AND `baseline != false_payload`).
- **Time-Based Blind SQLi / CMDi**: Require proportional multi-step timing verification (e.g., `0s` vs `2s` vs `4s`), never a single timeout.
- **BOLA / BFLA**: Always baseline `Anonymous` access first to exclude intentionally public catalog endpoints; diff response JSON ASTs against high-privilege baselines.

---

## 5. Self-Security & Anti-SSRF Invariants

- **DNS-Pinning Anti-SSRF Transport**: Resolve DNS once, normalize and validate every resolved IP via `ipaddress` (catching IPv4-mapped IPv6 `::ffff:169.254.169.254`, octal, hex, and decimal encodings), hard-block cloud metadata/IMDS IPs (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`), preserve **TLS SNI and certificate hostname verification** on the original hostname, and manually re-validate every `30x` redirect hop.
- **Untrusted Spec Parsing**:
  - Remote OpenAPI `$ref` resolution is **disabled by default** (`allow_remote_refs=False`) and must route through `TargetPolicyGuard` when enabled.
  - All XML/WSDL parsing must use `defusedxml` (never stdlib `xml.etree.ElementTree` or `lxml` with external entities).
- **ReDoS Protection**: All user-supplied or rule-supplied regular expressions must execute via the `regex` library with an explicit `timeout=` (never `google-re2` on Windows, and never untrusted stdlib `re`).

---

## 6. Zero-Raw-PII Privacy Pipeline

- `PIIRedactor` runs **before** any `Evidence` object is persisted to the database, written to logs, or exported to reports.
- Credit card numbers require **Luhn** validation; Indian Aadhaar numbers require **Verhoeff** checksum validation; API keys/secrets combine prefix patterns with Shannon entropy checks.
- Matched values are replaced with masked previews (e.g., `4111-XXXX-XXXX-1111`) plus an HMAC-SHA256 correlation digest.
- Stored target credentials must be encrypted at rest with **AES-256-GCM**.

---

## 7. Honest Compliance Framing

- Septone maps findings to **Control References** — never claim automated pass/fail regulatory certification.
- Supported reference frameworks: **OWASP API Security Top 10 (2023)**, **OWASP ASVS v4.0.3**, **CWE**, **PCI-DSS v4.0 (Req 6)**, **GDPR Art. 32**, and **India DPDP Act 2023**.
- Any **ISO/IEC 27001** references must use control IDs and short titles only (no copyrighted control prose).

---

## 8. Code Quality, Verification & Legacy Boundary

- **Strict Typing & Linting**: `mypy --strict src/septone` and `ruff check .` must pass with zero errors. No `print()` in library code; use `logging`.
- **Network-Mocked Unit Tests**: All tests under `tests/unit/` must be 100% network-mocked (using `respx` or local ASGI/mock transports).
- **Detection Benchmarks**: Detection precision and recall are tracked in `benchmarks/` against labeled vulnerable targets (VAmPI, DVGA, Generic University, crAPI).
- **Legacy Boundary**: `legacy_v2/` is a read-only historical archive of the Semester-2 prototype and is excluded from `pytest`, `ruff`, and `mypy`.
