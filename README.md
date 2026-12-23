# LACUNAX AI — Enterprise Attack-Path Intelligence & Verification Platform

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.168%2B-009688?logo=fastapi&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.69%2B-FF4B4B?logo=streamlit&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-API%20Top%2010%20%26%20LLM01-red)
![DPDP](https://img.shields.io/badge/Compliance-DPDP%20Act%202023-00BFA5)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**LACUNAX AI** is an **evidence-driven API & AI-Agent attack-path intelligence platform** that discovers multi-hop vulnerabilities, proves exploitability with replayable HTTP evidence, generates production code-fix diffs, and attacks its own fixes with **25 adversarial bypass variants** until the fix is proven to hold.

> **Find the vulnerability. Prove the attack path. Generate the fix. Defeat every bypass.**

---

## Key Capabilities

1. **OpenAPI Ingestion & Compliance Tagging** — Parses full OpenAPI specs (paths, schemas, parameters, `securitySchemes`) and tags PII, financial endpoints, trust boundaries, OWASP API Top 10 (2023), and India DPDP Act (2023) categories.
2. **NetworkX Multi-Hop Attack-Path Engine** — Models 2-hop and 3-hop attack chains (e.g., `/accounts/{id}/statement` → `/accounts/{id}` → `/transfer`) alongside single-step probes and optional LLM-proposed chains.
3. **Zero-False-Positive Safe Executor** — Loopback-only, strictly allowlisted HTTPX executor with per-request latency tracking and automatic bearer-token redaction (`Bearer ***REDACTED***`), classifying every probe as `PROVEN`, `INFERRED`, or `DISPROVEN`.
4. **25-Vector Adversarial Bypass Suite** — Automatically attacks every approved patch across BOLA, zero-padded IDs, `X-Forwarded-Host`, method overrides, `Accept-Version`, `X-Original-URL`, `X-Rewrite-URL`, missing/forged tokens, mass assignment, legacy `/v1` routes, and AI agent prompt injection.
5. **AI Agent Security & Guardrail Verification** — Tests prompt injection → over-broad tool execution → cross-tenant data exfiltration/transfer, and verifies least-privilege tool scopes plus a human-in-the-loop (HITL) approval gate.
6. **Production Code Diffs & Security Headers Audit** — Generates unified diffs (`app/dependencies/authz.py`, `app/routers/legacy_v1.py`, `app/agent/guardrails.py`) and audits OWASP API8:2023 headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`, `Referrer-Policy`).
7. **Tamper-Evident SHA-256 Hash Chain** — Persists every HTTP probe in SQLite linked via `prev_sha256` → `sha256`, verifiable end-to-end via `store.verify_chain()`.
8. **Business & Insurer-Ready Reporting** — Editable Rupee (`₹`) exposure calculator (direct fraud, DPDP regulatory liability, IR cost) and one-click Markdown + JSON evidence packs mapped to OWASP, DPDP Act 2023, SOC 2 CC6, and ISO 27001 A.8.

---

## Repository Structure

```text
lacunax-ai/
├── demo/
│   └── target_api.py              # Synthetic Core Banking & AI Support Agent API
├── docs/
│   ├── ARCHITECTURE.md            # Mermaid architecture & compliance mapping
│   └── benchmark_results.json     # Verified Patch 0 -> Patch 3 benchmark output
├── lacunax/
│   ├── agent_sec.py               # AI Agent prompt-injection & HITL gate verifier
│   ├── config.py                  # Single source of truth for environment settings
│   ├── executor.py                # Loopback-only, allowlisted HTTPX executor
│   ├── fix.py                     # Patch state + 25-vector adversarial bypass suite
│   ├── hypothesis.py              # NetworkX multi-hop attack-path builder
│   ├── ingest.py                  # OpenAPI schema & security scheme parser
│   ├── llm.py                     # Optional Anthropic LLM hypothesis/fix helper
│   ├── pipeline.py                # End-to-end scan, proof & run-history engine
│   ├── remediation.py             # Production code-fix diffs & security header audit
│   ├── report.py                  # Insurer-ready Markdown & JSON evidence pack
│   ├── risk.py                    # Risk ranking, INR exposure & proof metrics
│   ├── semantic.py                # PII, trust-boundary, OWASP & DPDP tagger
│   └── store.py                   # SQLite store with SHA-256 hash-chain integrity
├── scripts/
│   ├── benchmark.py               # Reproducible Patch 0 -> 3 benchmark runner
│   └── demo_lacunax_full.py       # Interactive / --auto full CLI walkthrough
├── tests/
│   ├── conftest.py                # Isolated ephemeral target API test fixture
│   └── test_lacunax.py            # 12-test end-to-end & Streamlit AppTest suite
├── .env.example                   # Documented environment variables
├── app.py                         # Enterprise Streamlit dashboard (:8501)
├── DEMO_SCRIPT.md                 # 4–5 minute executive & CISO presentation script
├── docker-compose.yml             # Runs target-api (:8000) + lacunax-dashboard (:8501)
├── Dockerfile                     # Non-root Python 3.12 container image
├── LICENSE                        # MIT License
├── pyproject.toml                 # Project metadata, pytest & ruff configuration
├── requirements.txt               # Pinned Python dependencies
└── SECURITY.md                    # Safety guardrails & vulnerability disclosure policy
```

---

## Quick Start

### Option 1: Docker Compose (Recommended)
```bash
git clone https://github.com/SHANkarVNAYAK/lacunax-ai.git
cd lacunax-ai
docker compose up --build
```
- **LACUNAX AI Dashboard:** `http://127.0.0.1:8501`
- **Target API & OpenAPI Docs:** `http://127.0.0.1:8000/docs`

### Option 2: Local Setup (Windows PowerShell)
```powershell
git clone https://github.com/SHANkarVNAYAK/lacunax-ai.git
cd lacunax-ai
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# Run automated test suite (12 tests)
.\.venv\Scripts\pytest.exe -v

# Terminal 1: Start target Core Banking + AI Agent API (:8000)
.\.venv\Scripts\uvicorn.exe demo.target_api:app --host 127.0.0.1 --port 8000

# Terminal 2: Start LACUNAX AI Dashboard (:8501)
.\.venv\Scripts\streamlit.exe run app.py --server.address 127.0.0.1
```

### Option 3: CLI Benchmark & Full Demo
```powershell
.\.venv\Scripts\python.exe scripts/benchmark.py
.\.venv\Scripts\python.exe scripts/demo_lacunax_full.py --auto
```

---

## Verified Benchmark Results

Measured by [scripts/benchmark.py](scripts/benchmark.py) and stored in [docs/benchmark_results.json](docs/benchmark_results.json) (140 SHA-256 hash-chained records, integrity verified):

| Patch Level | Proven Attack Paths | 25-Vector Bypass Blocked | AI Agent Vectors Blocked | Security Headers | Estimated Exposure (INR) | False-Positive Rate |
|---|---|---|---|---|---|---|
| **0 — Baseline (Unpatched)** | 12 | 4 / 25 | 0 / 3 | 0 / 4 | ₹3,55,00,000 | 0.0% |
| **1 — Primary Ownership** | 3 | 19 / 25 | 0 / 3 | 0 / 4 | ₹3,55,00,000 | 0.0% |
| **2 — Legacy `/v1` Covered** | 1 | 22 / 25 | 0 / 3 | 0 / 4 | ₹3,55,00,000 | 0.0% |
| **3 — Agent Scopes + HITL + Headers** | **0** | **25 / 25 (`FIX HOLDS`)** | **3 / 3** | **4 / 4** | **₹0** | **0.0%** |

---

## Documentation & Safety
- **Architecture & Compliance Mapping:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Executive Presentation Script:** [DEMO_SCRIPT.md](DEMO_SCRIPT.md)
- **Security Policy & Guardrails:** [SECURITY.md](SECURITY.md)
