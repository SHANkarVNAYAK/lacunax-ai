# LACUNAX AI — Executive & Technical Demo Script

**Audience:** CISOs, Enterprise Security Teams, FinTech Engineering Leaders, Cyber Insurers  
**Duration:** 4–5 Minutes  

---

## 0:00 — The Problem (30 seconds)
> "Traditional API scanners hand your team a spreadsheet of 500 isolated alerts with high false-positive rates. They don't show how an attacker actually chains flaws together to steal data or move money—and when you patch a bug, they only retest the original payload, missing legacy routes and bypass variants.
>
> **LACUNAX AI** solves this with **evidence-driven attack-path intelligence**: we don't guess. AI proposes the attack chains, deterministic code proves them with replayable HTTP evidence, and then we attack our own fix with 15 adversarial bypass variants until the fix is proven to hold."

---

## 0:45 — Live Scan & Multi-Hop Proof (60 seconds)
*(Click **`Scan (resets patches)`**)*

> "Here we're scanning a core banking API and its embedded AI support agent. Within milliseconds, LACUNAX AI ingests the OpenAPI specification, tags PII, financial endpoints, and trust boundaries, and builds a NetworkX attack graph.
>
> Every node is tested safely through our allowlisted executor:
> - **Red (`PROVEN`)**: Attacker Alice (`1001`) actually read Bob's (`1002`) statement, extracted PII, and initiated a transfer—and even hijacked the AI support agent via prompt injection.
> - **Grey (`DISPROVEN`)**: `/admin/export` returned `403 Forbidden`, so we don't waste analyst time chasing false positives.
> - **False-Positive Rate**: **0.0%** on every `PROVEN` path, because every claim has a SHA-256 hash-chained HTTP request and response behind it."

---

## 1:45 — AI Agent Attack Path (45 seconds)
*(Open **`AI Agent Security`** tab)*

> "Modern enterprises are deploying AI agents on top of their APIs. Here, LACUNAX AI tests indirect prompt injection inside customer support chat. You can see the agent followed a hidden instruction to call `transfer_funds` and `export_all_accounts` across tenant boundaries—proving excessive agency (`OWASP LLM01`) with live HTTP evidence."

---

## 2:30 — Patch, Production Diff & 15-Variant Bypass Verification (60 seconds)
*(Click **`Approve patch 1: ownership check`** -> Open **`Fix, Diffs & 15-Variant Bypass Lab`**)*

> "Now a human engineer approves **Patch 1**—ownership checks on primary routes. Most scanners would mark this ticket 'Resolved.'
>
> LACUNAX AI immediately attacks its own fix with **15 adversarial variants**: zero-padded IDs, `X-HTTP-Method-Override`, `Accept-Version`, `X-Original-URL`, legacy `/v1` routes, and AI agent injection. Immediately it flags **`BYPASS FOUND`**: the forgotten `/v1/accounts` shadow route and the AI agent are still exploitable!"

*(Click **`Approve patch 2`** -> then **`Approve patch 3`**)*

> "After approving Patch 2 (legacy `/v1` coverage) and Patch 3 (AI agent least-privilege scopes, human-in-the-loop approval gate, and HTTP security headers), we re-run all 15 bypass variants and the header audit:
> - **15 / 15 variants blocked — `FIX HOLDS`**
> - **Proven attack paths: `0`**
> - **Human-in-the-loop approval gate: `VERIFIED`**
> - **Exact production code diffs** are ready for the engineering team right below."

---

## 3:30 — Business Impact & Insurer-Ready Evidence Pack (45 seconds)
*(Open **`Business & Compliance (₹ + DPDP)`** and **`Evidence Drawer & Audit Log`**)*

> "Finally, we translate technical risk into boardroom numbers. Our editable **Rupee (`₹`) Exposure Calculator** quantifies direct fraud loss, India **DPDP Act (2023)** regulatory exposure, and incident response cost—dropping from **₹3.55 Crore+ at risk down to ₹0** once the fix holds.
>
> Every piece of evidence is stored in a tamper-evident **SHA-256 hash chain** and exports with one click as an **Insurer-Ready & Compliance Evidence Pack** (Markdown + JSON) mapped to OWASP API Top 10, OWASP LLM Top 10, DPDP Act 2023, SOC 2 CC6, and ISO 27001 A.8."
