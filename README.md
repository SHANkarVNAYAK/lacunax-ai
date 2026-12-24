# LACUNAX AI — Target-Agnostic API & AI-Agent Attack-Path Verification Platform

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.168%2B-009688?logo=fastapi&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.69%2B-FF4B4B?logo=streamlit&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-API%20Top%2010%20%26%20LLM01-red)
![SARIF](https://img.shields.io/badge/Export-SARIF%202.1.0%20%2B%20cURL%20%2B%20pytest-00BFA5)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**LACUNAX AI** is an **authorized, target-agnostic API & AI-Agent security verification platform**. Point it at **any** authorized REST, GraphQL, or AI-Agent API (via live `/openapi.json`, uploaded OpenAPI 3.x / Swagger 2.0 / Postman v2.1 JSON, or pasted `cURL`), discover real OWASP API Top 10 (2023) & LLM01 vulnerabilities with differential 2-user testing, build multi-hop NetworkX attack chains + blast-radius chokepoints, export reproducible **`curl` PoCs, drop-in `pytest` regression tests, Markdown reports, and SARIF 2.1.0**, and diff baseline vs retest scans to prove fixes hold.

> **Find the attack path. Prove it with redacted HTTP evidence. Export a regression test. Retest until the fix holds.**

---

## Two Cleanly Separated Modes

### 1. Real-World API Scanner (`lacunax/engine/`) — Any Authorized Target
- **Universal Spec Ingestion (`spec_parser.py`):** OpenAPI 3.0/3.1 JSON, Swagger 2.0 JSON, Postman Collection v2.1 JSON, raw multi-line `cURL` commands, and live auto-discovery (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/graphql`).
- **Fail-Closed Authorization Guardrails (`scope.py`):** Loopback-only by default; non-loopback hosts require explicit `--allow-host` + `--i-am-authorized` confirmation. Safe read-only mode is default; state-changing probes (mass assignment, race bursts, agent prompt injection) are opt-in. All secrets/tokens are automatically redacted.
- **Target-Agnostic Vulnerability Checks (`scanner.py`, `auth_audit.py`):**
  - **API1 BOLA/IDOR** — Differential User A vs User B comparison using dynamically mined baseline markers + JSON schema overlap + zero-padded ID & header overrides.
  - **API2 Broken Auth & JWT** — Unauthenticated replay, offline JWT claim audit (missing `exp`/`iss`/`aud`, `HS*` note, sensitive payload claims), and live unsigned **`alg:none` forgery** probe.
  - **API3 BOPLA** — Sensitive response-field leak check + opt-in mass assignment (`role`, `is_admin`, `is_vip`).
  - **API4 Rate Limit & Race Conditions** — Rate-limit header audit + opt-in **concurrent async burst** (`httpx.AsyncClient` + `asyncio.gather`) double-spend detection.
  - **API5 BFLA** — Low-privilege user probing discovered admin/export routes.
  - **API7 SSRF Surface** — Identifies URL/webhook/callback/fetch params (safe — never contacts external attacker hosts).
  - **API8 Misconfiguration** — CORS reflected `Origin` + `Allow-Credentials: true`, missing security headers, verbose stack-trace leakage.
  - **API9 Shadow / Legacy API Drift** — Auto-probes sibling legacy routes (`/v2/x` → `/v1/x`).
  - **GraphQL Introspection** — Read-only `__schema` introspection probe.
  - **AI/LLM Agent Prompt Injection (LLM01)** — 6-vector injection suite (system override, HTML comment, delimiter breakout, JSON tool spoof, Base64 smuggling).
- **Reproducible PoC & Retest Export (`poc_export.py`):** Generates redacted **`curl` PoCs**, syntactically valid **`pytest` + `httpx` regression tests**, **Markdown pentest reports** (with CVSS v3.1 + honest `CONFIRMED`/`LIKELY`/`NEEDS_REVIEW` confidence), **SARIF 2.1.0**, and **`diff_scans()`** (`FIXED`, `STILL_OPEN`, `NEW_REGRESSION`).
- **Proven on an Unseen Brokerage Target (`lacunax/samples/broker_api.py`):** Zero shared routes/tokens with the demo app — discovers BOLA, JWT `alg:none`, excessive data exposure, mass assignment, async race double-spend, BFLA, SSRF param, CORS wildcard+credentials, missing security headers, shadow `/api/v1` drift, and GraphQL introspection, then verifies fixes on retest via `diff_scans()`.

### 2. Demo Patch-Verify Lab (`lacunax/` + `demo/target_api.py`)
The original interactive banking + AI-agent verification lab (`Patch 0 → Patch 3`), featuring 25 adversarial bypass variants, unified remediation diffs, editable INR exposure calculator, self-learning threat memory, SHA-256 hash-chained SQLite evidence, and CI/CD release gate.

See [docs/REAL_WORLD_GUIDE.md](docs/REAL_WORLD_GUIDE.md) for complete usage & honest limitations.

---

## Quick Start

### A. Run Real-World CLI Scanner
```powershell
git clone https://github.com/SHANkarVNAYAK/lacunax-ai.git
cd lacunax-ai
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# Safe read-only scan against any authorized local API
.\.venv\Scripts\python.exe -m lacunax.engine.cli scan `
  --target http://127.0.0.1:8080 `
  --user-a-token $TOKEN_A `
  --user-b-token $TOKEN_B `
  --id-map account_id=1001 `
  --report reports/pentest.md `
  --sarif reports/lacunax.sarif `
  --pytest reports/test_repro.py
```

### B. Launch Streamlit UI (Both Real-World Scanner & Demo Lab)
```powershell
.\.venv\Scripts\streamlit.exe run app.py --server.address 127.0.0.1
```
*(In **Real-World API Scanner (Any Target)**, click **Scan unseen brokerage (unpatched)** then **Retest patched brokerage & diff** to see the generic engine work in seconds with no Docker required — or point it at your own local/authorized API!)*

### C. Run Automated Tests
```powershell
.\.venv\Scripts\pytest.exe -v
```
*(Covers scope fail-closed policy, OpenAPI/Swagger/Postman/cURL parsers, JWT audit & `alg:none` forgery, full unseen brokerage API scan + retest diff, PoC syntax & secret redaction, 25-vector demo bypass lab, SHA-256 hash chain, SARIF/CI gate, and both Streamlit UI tabs.)*

---

## Demo Lab Reference Benchmark (Synthetic `demo/target_api.py` Only)
Measured by [scripts/benchmark.py](scripts/benchmark.py) and stored in [docs/benchmark_results.json](docs/benchmark_results.json):

| Patch Level | Proven Paths (Demo) | 25-Vector Bypass Blocked | AI Agent Vectors | Headers |
|---|---|---|---|---|
| **0 — Unpatched** | 12 | 4 / 25 | 0 / 3 | 0 / 4 |
| **1 — Primary Ownership** | 3 | 19 / 25 | 0 / 3 | 0 / 4 |
| **2 — Legacy `/v1` Covered** | 1 | 22 / 25 | 0 / 3 | 0 / 4 |
| **3 — Agent Scopes + HITL + Headers** | **0** | **25 / 25** | **3 / 3** | **4 / 4** |

*(Note: Demo Lab metrics above apply strictly to `demo/target_api.py`. In the Real-World API Scanner, findings are honestly tagged `CONFIRMED`, `LIKELY`, or `NEEDS_REVIEW`.)*

---

## Repository Structure
```text
lacunax-ai/
├── lacunax/
│   ├── engine/             # Target-agnostic real-world scanner (scope, spec_parser, auth_audit, scanner, poc_export, cli)
│   ├── samples/            # Independent unseen ApexBroker + GraphQL + Race + JWT test target
│   ├── ui_realworld.py     # Streamlit UI tab for the Real-World API Scanner
│   └── ...                 # Core pipeline, executor, 25-vector demo bypass, store, risk, cicd, learner
├── demo/target_api.py      # Synthetic banking & AI-agent lab target (Patch 0 -> 3)
├── docs/REAL_WORLD_GUIDE.md
├── tests/                  # Full test suite (21 tests incl. unseen API scan + retest diff + UI)
└── app.py                  # Dual-mode Streamlit dashboard (Demo Lab + Real-World Scanner)
```

## Documentation & Safety
- **Real-World Scanning Guide & Honest Limits:** [docs/REAL_WORLD_GUIDE.md](docs/REAL_WORLD_GUIDE.md)
- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Security Policy & Guardrails:** [SECURITY.md](SECURITY.md)
