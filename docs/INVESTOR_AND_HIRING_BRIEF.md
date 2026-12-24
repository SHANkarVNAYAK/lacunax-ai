# LACUNAX AI — Executive, Hiring & Investment Brief

## 1. The Core Idea (One-Sentence Pitch)
**LACUNAX AI** is an **autonomous API & AI-Agent attack-path verification platform** that proves multi-hop exploitability with **0% false positives**, generates production code-fix diffs, and attacks its own fixes with **25 adversarial bypass variants** before a single line of code reaches production.

---

## 2. Why Traditional Security & Trading/FinTech Tools Fall Short
| Capability | Legacy SAST / DAST Scanners | **LACUNAX AI** |
|---|---|---|
| **Findings Model** | Isolated alerts, high noise | **Connected NetworkX multi-hop attack chains** |
| **False Positives** | 30%–60% analyst triage waste | **0.0% on `PROVEN` paths** (live HTTP proof) |
| **Fix Verification** | Retests original payload only | **Attacks its own fix with 25 bypass variants** |
| **AI Agent Security** | Blind to prompt injection / tool misuse | **Tests LLM01 injection + HITL approval gates** |
| **Remediation** | Generic PDF advice | **Unified code diffs + Blast-radius chokepoints** |
| **Business & CI/CD** | Technical scores only | **INR (₹) exposure, DPDP Act 2023, SARIF 2.1.0 & CI Gate** |

---

## 3. High-Value Features Built for Enterprise & Financial/Trading Teams
1. **Blast-Radius Chokepoint Analytics (`lacunax/cicd.py`)**: Uses NetworkX betweenness centrality and path-hit analysis to tell engineers *which single endpoint to patch first* to collapse the maximum number of downstream attack chains.
2. **CI/CD Release Gate & SARIF 2.1.0 (`scripts/ci_gate.py`)**: Blocks pull requests/deployments automatically (exit code `1`) if any `PROVEN` attack path or adversarial bypass exists, and exports native GitHub Code Scanning **SARIF 2.1.0** telemetry.
3. **Self-Learning Adaptive Threat Memory (`lacunax/learner.py`)**: Persists historical bypass hit-rates in SQLite (`threat_memory`), dynamically boosting priority weights for high-yield attack families across runs.
4. **AI Agent Guardrail Verification (`lacunax/agent_sec.py`)**: Proves whether an embedded AI support/trading agent can be hijacked via prompt injection to leak statements, execute unauthorized transfers, or dump databases—and verifies least-privilege scopes + human-in-the-loop (HITL) approval.
5. **Tamper-Evident Audit & Rupee (`₹`) Liability Engine (`lacunax/store.py`, `lacunax/risk.py`)**: Links every HTTP probe in a SHA-256 hash chain (`prev_sha256` → `sha256`) and quantifies financial + India DPDP Act (2023) exposure in INR.

---

## 4. Verified Results (Reproducible via `scripts/benchmark.py`)
- **Patch 0 (Baseline):** 12 Proven Paths | 4/25 Bypasses Blocked | ₹3,55,00,000 Exposure
- **Patch 1 (Primary Ownership):** 3 Proven Paths | 19/25 Bypasses Blocked *(caught `/v1` shadow API bypass!)*
- **Patch 2 (Legacy `/v1` Covered):** 1 Proven Path | 22/25 Bypasses Blocked *(caught AI agent prompt injection!)*
- **Patch 3 (Agent Scopes + HITL + Headers):** **0 Proven Paths | 25/25 Blocked (`FIX HOLDS`) | 4/4 Security Headers | ₹0 Exposure | 0.0% False-Positive Rate**
