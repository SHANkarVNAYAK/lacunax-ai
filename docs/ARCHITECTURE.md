# LACUNAX AI — System Architecture

## Overview

LACUNAX AI separates **hypothesis generation** (AI/graph-assisted) from **exploitation proof** (deterministic, allowlisted HTTP execution). Every finding is backed by replayable HTTP evidence stored in a tamper-evident SHA-256 hash chain.

```mermaid
flowchart TB
    subgraph Ingestion & Modeling
        A[OpenAPI /openapi.json] --> B[ingest.py: Paths, Schemas, Security]
        B --> C[semantic.py: PII, Trust Boundaries, OWASP/DPDP]
        C --> D[hypothesis.py: NetworkX Multi-Hop Attack Graph]
    end

    subgraph Safe Verification Engine
        D --> E[executor.py: Loopback + Allowlist + Token Redaction]
        E --> F[(store.py: SQLite + SHA-256 Hash Chain)]
        E --> G[agent_sec.py: Prompt Injection & HITL Gate]
        E --> H[remediation.py: Security Headers Audit]
    end

    subgraph Remediation & Business Layer
        F --> I[risk.py: Risk Rank & INR Exposure]
        I --> J[fix.py: 25-Vector Adversarial Bypass Suite]
        J --> K[remediation.py: Unified Code Diffs]
        K --> L[report.py: Insurer-Ready MD & JSON Pack]
    end
```

## Defense & Compliance Mapping

| Module | Standard / Framework | Controls Verified |
|---|---|---|
| `fix.py` + `executor.py` | **OWASP API1:2023** | Broken Object Level Authorization (BOLA / IDOR) |
| `fix.py` | **OWASP API2:2023** | Missing, forged, or mismatched authentication schemes |
| `fix.py` | **OWASP API3:2023** | Mass assignment / property-level authorization |
| `fix.py` | **OWASP API5:2023** | Broken Function Level Authorization & verb tampering |
| `remediation.py` | **OWASP API8:2023** | Security headers (`nosniff`, `DENY`, `no-store`, `no-referrer`) |
| `fix.py` | **OWASP API9:2023** | Shadow & legacy `/v1` API inventory |
| `agent_sec.py` | **OWASP LLM01 / LLM06** | Prompt injection, excessive agency & HITL approval gate |
| `risk.py` + `report.py` | **India DPDP Act 2023** | Personal/financial data exposure & INR liability model |
| `store.py` | **SOC 2 CC6 / ISO 27001 A.8** | Tamper-evident SHA-256 hash-chained audit evidence |
