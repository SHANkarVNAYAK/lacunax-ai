# Real-World API & AI-Agent Scanning Guide — LACUNAX AI

LACUNAX AI now includes two clearly separated modes:
1. **Real-World API Scanner (`lacunax.engine`)** — target-agnostic engine that works against **any authorized REST, GraphQL, or AI-Agent API** via OpenAPI 3.x JSON, Swagger 2.0 JSON, Postman Collection v2.1 JSON, pasted cURL, or live `/openapi.json` discovery.
2. **Demo Patch-Verify Lab (`lacunax/` + `demo/target_api.py`)** — the original synthetic banking & AI agent API (`Patch 0 -> Patch 3` walkthrough).

---

## Quick Examples (Authorized Local/Staging Targets Only)

### 1. Scan a local OWASP API lab (e.g., VAmPI, crAPI, Juice Shop, or your own FastAPI/Express API)
```powershell
# Safe read-only mode (default — GET/HEAD/OPTIONS + GraphQL introspection + JWT audit)
python -m lacunax.engine.cli scan `
  --target http://127.0.0.1:8080 `
  --user-a-token $TOKEN_USER_A `
  --user-b-token $TOKEN_USER_B `
  --id-map account_id=1001 `
  --report reports/api_pentest.md `
  --sarif reports/lacunax.sarif `
  --pytest reports/test_repro_generated.py
```

### 2. Enable active probes (mass assignment, race conditions, AI prompt injection)
```powershell
python -m lacunax.engine.cli scan `
  --target http://127.0.0.1:8080 `
  --spec path/to/postman_or_openapi.json `
  --user-a-token $TOKEN_USER_A `
  --user-b-token $TOKEN_USER_B `
  --allow-state-change `
  --allow-race-probes `
  --fail-on-high
```

### 3. Scan a non-loopback staging target (explicit opt-in required)
```powershell
python -m lacunax.engine.cli scan `
  --target https://staging-api.example.internal `
  --allow-host staging-api.example.internal `
  --i-am-authorized `
  --user-a-token $TOKEN_USER_A `
  --user-b-token $TOKEN_USER_B
```
Without both `--allow-host` and `--i-am-authorized`, LACUNAX AI fails closed with `PermissionError`.

---

## What It Checks (OWASP API Top 10 2023 + GraphQL + AI)
| Check Code | OWASP Category | Method |
|---|---|---|
| `API1_BOLA` / `API1_BYPASS` | API1:2023 BOLA/IDOR | Differential 2-user response comparison (dynamic victim markers + JSON overlap) + zero-padded ID & header overrides |
| `API2_UNAUTH` / `API2_JWT_ALG_NONE` / `API2_JWT_HYGIENE` | API2:2023 Broken Auth | Unauthenticated replay, offline JWT claim audit, live unsigned `alg:none` forgery probe |
| `API3_EXCESSIVE_DATA` / `API3_MASS_ASSIGNMENT` | API3:2023 BOPLA | Sensitive response-field scan + opt-in privilege-field injection |
| `API4_NO_RATE_LIMIT` / `API4_RACE_CONDITION` | API4:2023 Resource Consumption | Rate-limit header check + opt-in concurrent async burst double-spend test |
| `API5_BFLA` | API5:2023 BFLA | Low-privilege user hitting discovered admin/export/manage routes |
| `API7_SSRF_SURFACE` | API7:2023 SSRF | Flags URL/webhook/callback/fetch params (safe — never fetches external attacker hosts) |
| `API8_CORS_MISCONFIG` / `API8_SEC_HEADERS` / `API8_INFO_DISCLOSURE` | API8:2023 Misconfig | Reflected Origin + credentials check, security headers audit, stack-trace leak detection |
| `API9_SHADOW_API` | API9:2023 Inventory | Auto-probes sibling legacy routes (`/v2/x` -> `/v1/x`) |
| `GRAPHQL_INTROSPECTION` | API8:2023 / GraphQL | Read-only `__schema` introspection check |
| `LLM01_PROMPT_INJECTION` | OWASP LLM01:2025 | 6-vector prompt-injection suite on discovered/configured agent endpoints (opt-in) |

---

## Honest Limitations
- **Two valid test accounts give best accuracy:** Differential BOLA/BFLA testing requires valid `User A` (owner) and `User B` (low-privilege) test tokens — it cannot magically invent valid credentials.
- **No YAML parser bundled:** Convert OpenAPI YAML files to JSON (or point at live `/openapi.json` / Swagger JSON / Postman JSON / cURL).
- **Safe SSRF auditing only:** Flags risky URL/webhook parameters for manual verification; does not spin up an out-of-band collaborator callback server.
- **Confidence levels are honest:** Findings are tagged `CONFIRMED`, `LIKELY`, or `NEEDS_REVIEW` — never claim 0% false positives across arbitrary third-party APIs.
- **Always get written permission** before scanning any system you do not own.
