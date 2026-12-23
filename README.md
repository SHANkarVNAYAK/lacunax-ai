# LACUNAX AI — Enterprise Attack-Path Intelligence & Verification Platform

**Find the vulnerability. Prove the attack path. Generate the fix. Defeat every bypass.**

```mermaid
flowchart LR
  A[OpenAPI Spec] --> B[Semantic & Compliance Tagging] --> C[NetworkX Attack Chains] --> D[Allowlisted Safe Executor]
  D --> E[(SHA-256 Hash-Chained SQLite)] --> F[Risk & Rupee Exposure] --> G[Human Approves Patch + Diff] --> H[15-Variant Bypass + AI Agent + Header Audit] --> D
```

## Enterprise Capabilities
- **Zero-False-Positive Attack Path Proof (`PROVEN` / `INFERRED` / `DISPROVEN`)**: Proves multi-hop cross-tenant BOLA chains (`statement -> account -> transfer`), shadow `/v1` routes, and privilege-escalation boundaries with replayable HTTP evidence.
- **15-Variant Adversarial Bypass Engine**: Attacks every approved patch with 15 bypass variants (zero-padded IDs, `X-Forwarded-Host`, method overrides, `Accept-Version`, `X-Original-URL`, legacy `/v1` routes, AI agent prompt injection) until **15/15 variants are blocked (`FIX HOLDS`)**.
- **AI Agent Security & Guardrail Verification**: Tests prompt injection -> over-broad tool execution -> sensitive data exfiltration/transfer, and verifies least-privilege tool scopes + human-in-the-loop approval gates.
- **Production Remediation Diffs & Security Header Audit**: Generates ready-to-apply code diffs and audits OWASP API8 HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`, `Referrer-Policy`).
- **Business & Compliance Layer**: Editable Rupee (`₹`) exposure calculator, OWASP API Top 10 (2023), OWASP LLM Top 10 (2025), India DPDP Act (2023), SOC 2 CC6 / ISO 27001 A.8 mapping, and one-click **Insurer-Ready Evidence Pack** (Markdown + JSON) backed by a tamper-evident SHA-256 hash chain.

## Quick Start (Windows PowerShell)
```powershell
cd "c:\Users\SHANKAR\Downloads\lacunax (1)\lacunax"
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\uvicorn.exe demo.target_api:app --host 127.0.0.1 --port 8000   # Terminal 1
.\.venv\Scripts\streamlit.exe run app.py --server.address 127.0.0.1            # Terminal 2
```
Executive presentation script: see [DEMO_SCRIPT.md](DEMO_SCRIPT.md).

## Safety & Governance
- Loopback-only target enforcement + strict route allowlist.
- Bearer tokens are automatically redacted (`Bearer ***REDACTED***`) before persistence.
- Human approval is required before every remediation step.
