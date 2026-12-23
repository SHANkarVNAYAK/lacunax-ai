"""Enterprise Audit, Compliance & Insurer-Ready Evidence Pack (Markdown + JSON)."""
import json
from . import remediation, store


def markdown(
    results,
    evidence,
    bypass=None,
    exposure=None,
    agent_results=None,
    metrics=None,
    header_audit=None,
):
    chain_ok, total_rows = store.verify_chain()
    lines = [
        "# LACUNAX AI — Enterprise Attack-Path & Verification Report",
        "",
        "**Platform:** LACUNAX AI — Autonomous Attack-Path Intelligence & Remediation Engine  ",
        f"**Audit Hash Chain Integrity:** **{'VERIFIED' if chain_ok else 'BROKEN'}** ({total_rows} tamper-evident records)",
        "",
    ]

    if metrics:
        lines += [
            "## Executive Proof Metrics",
            f"- Proven Exploitable Attack Paths: **{metrics['proven']}**",
            f"- Inferred / Needs Review: **{metrics['inferred']}**",
            f"- Disproven (Access Controls Verified): **{metrics['disproven']}**",
            f"- False-Positive Rate (Proven Paths): **{metrics['false_positive_rate_pct']}%**",
            f"- Scan Execution Time: **{metrics['duration_ms']} ms**",
            "",
        ]

    if exposure:
        lines += [
            "## Quantified Financial & Regulatory Exposure (INR)",
            f"- Total Estimated Exposure: **INR {exposure['total_exposure_inr']:,}**",
            f"- Direct Fraud / Transfer Loss: INR {exposure['fraud_loss_inr']:,}",
            f"- DPDP Act 2023 Regulatory Exposure: INR {exposure['dpdp_regulatory_inr']:,}",
            f"- Incident Response & Forensics: INR {exposure['incident_response_inr']:,}",
            "",
        ]

    lines += [
        "## Ranked Attack Paths (OWASP API Top 10 & DPDP Act 2023)",
        "| Risk | Verdict | OWASP Mapping | Attack Path |",
        "|---|---|---|---|",
    ]
    lines += [
        f"| {r['risk']} | {r['label']} | {r.get('owasp', 'API1:2023')} | `{r['path']}` |"
        for r in results
    ]

    lines += ["", "## Replayable HTTP Evidence (SHA-256 Hash Chained)"]
    lines += [
        f"- `{n}`: HTTP {e['status']} ({e.get('duration_ms', 0)} ms), **{e['label']}**, sha256 `{e['sha256']}`"
        for n, e in evidence.items()
    ]

    if agent_results:
        lines += ["", "## AI Agent Attack-Path & Guardrail Verification"]
        for a in agent_results:
            lines.append(f"- **{a['name']}**: `{a['label']}` (HTTP {a['status']}) — {a['attack_chain']}")

    if header_audit:
        lines += ["", "## HTTP Security Headers Audit (OWASP API8:2023 / ISO 27001 A.8)"]
        for h in header_audit:
            lines.append(f"- `{h['header']}`: **{h['status']}** (actual: `{h['actual']}`, expected: `{h['expected']}`)")

    if bypass:
        blocked = sum(1 for v in bypass.values() if v == "DISPROVEN")
        lines += ["", f"## Adversarial Bypass Retest ({blocked}/{len(bypass)} Blocked)"]
        lines += [f"- {k}: **{v}**" for k, v in bypass.items()]

    lines += ["", "## Recommended Production Remediation Diffs"]
    for d in remediation.get_remediation_diffs(3):
        lines += [f"### {d['title']} (`{d['file']}`)", "```diff", d["diff"].strip(), "```", ""]

    return "\n".join(lines) + "\n"


def evidence_pack_json(
    results,
    evidence,
    bypass=None,
    exposure=None,
    agent_results=None,
    metrics=None,
    header_audit=None,
) -> str:
    chain_ok, total_rows = store.verify_chain()
    pack = {
        "platform": "LACUNAX AI — Enterprise Attack-Path Intelligence",
        "compliance_frameworks": ["OWASP API Top 10 (2023)", "OWASP LLM Top 10 (2025)", "India DPDP Act (2023)", "SOC 2 CC6 / ISO 27001 A.8"],
        "hash_chain_verified": chain_ok,
        "total_evidence_records": total_rows,
        "metrics": metrics or {},
        "exposure_inr": exposure or {},
        "ranked_attack_paths": results,
        "http_evidence": evidence,
        "ai_agent_security": agent_results or [],
        "security_headers_audit": header_audit or [],
        "bypass_retest": bypass or {},
    }
    return json.dumps(pack, indent=2)
