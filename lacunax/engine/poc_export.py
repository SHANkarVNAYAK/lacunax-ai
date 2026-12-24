"""Reproducible PoC exporters (cURL, pytest+httpx regression test, Markdown, SARIF 2.1.0) & Scan Diff."""
from __future__ import annotations

import json
import shlex
from typing import Any

from lacunax.engine.scanner import Finding, ScanReport


def _render_pytest_fn(finding: Finding, fn_name: str, base_expr: str, token_expr: str) -> str:
    body_arg = f", json={finding.request_body_redacted!r}" if finding.request_body_redacted is not None else ""
    if finding.check_code == "API2_JWT_ALG_NONE":
        return (
            f"def {fn_name}():\n"
            f'    """[{finding.severity}] Regression test for: {finding.title} ({finding.owasp})"""\n'
            f'    forged = os.getenv("FORGED_ALG_NONE_JWT", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0In0.")\n'
            f'    headers = {{"Authorization": f"Bearer {{forged}}"}}\n'
            f"    r = httpx.request({finding.method!r}, {base_expr} + {finding.url_tested!r}, headers=headers, timeout=5.0)\n"
            f'    assert r.status_code in (401, 403), f"Still vulnerable (alg:none accepted): HTTP {{r.status_code}}"\n'
        )
    if finding.check_code == "API8_SEC_HEADERS":
        hdr_expr = f'{{"Authorization": f"Bearer {{{token_expr}}}"}}' if finding.auth_context != "unauth" else "{}"
        return (
            f"def {fn_name}():\n"
            f'    """[{finding.severity}] Regression test for: {finding.title} ({finding.owasp})"""\n'
            f"    headers = {hdr_expr}\n"
            f"    r = httpx.request({finding.method!r}, {base_expr} + {finding.url_tested!r}, headers=headers{body_arg}, timeout=5.0)\n"
            f"    expected = {{\n"
            f'        "x-content-type-options": "nosniff",\n'
            f'        "x-frame-options": "deny",\n'
            f'        "cache-control": "no-store",\n'
            f'        "referrer-policy": "no-referrer",\n'
            f"    }}\n"
            f"    actual = {{k.lower(): v.lower() for k, v in r.headers.items()}}\n"
            f'    missing = [h for h, exp in expected.items() if exp not in actual.get(h, "")]\n'
            f'    assert not missing, f"Missing/weak security headers: {{missing}}"\n'
        )
    if finding.check_code == "API8_CORS_MISCONFIG":
        hdr_expr = (
            f'{{"Authorization": f"Bearer {{{token_expr}}}", "Origin": "https://evil-check.invalid"}}'
            if finding.auth_context != "unauth"
            else '{"Origin": "https://evil-check.invalid"}'
        )
        return (
            f"def {fn_name}():\n"
            f'    """[{finding.severity}] Regression test for: {finding.title} ({finding.owasp})"""\n'
            f"    headers = {hdr_expr}\n"
            f"    r = httpx.request({finding.method!r}, {base_expr} + {finding.url_tested!r}, headers=headers, timeout=5.0)\n"
            f'    acao = r.headers.get("access-control-allow-origin", "")\n'
            f'    acac = r.headers.get("access-control-allow-credentials", "").lower()\n'
            f'    assert not ((acao in ("https://evil-check.invalid", "*")) and acac == "true"), f"CORS misconfig: ACAO={{acao}} ACAC={{acac}}"\n'
        )
    if finding.check_code == "API3_EXCESSIVE_DATA":
        hdr_expr = f'{{"Authorization": f"Bearer {{{token_expr}}}"}}' if finding.auth_context != "unauth" else "{}"
        return (
            f"def {fn_name}():\n"
            f'    """[{finding.severity}] Regression test for: {finding.title} ({finding.owasp})"""\n'
            f"    import re\n"
            f"    headers = {hdr_expr}\n"
            f"    r = httpx.request({finding.method!r}, {base_expr} + {finding.url_tested!r}, headers=headers{body_arg}, timeout=5.0)\n"
            f'    pat = re.compile(r\'"(?:password|passwd|password_hash|secret|private_key|api_key|apikey|access_token|ssn|pan_number|card_number|cvv|internal_margin\\w*|internal_note\\w*|margin_secret\\w*)"\\s*:\', re.I)\n'
            f'    assert r.status_code in (401, 403, 404) or not pat.search(r.text), "Still vulnerable: sensitive field exposed in response"\n'
        )
    if finding.check_code == "API3_MASS_ASSIGNMENT":
        hdr_expr = f'{{"Authorization": f"Bearer {{{token_expr}}}"}}' if finding.auth_context != "unauth" else "{}"
        return (
            f"def {fn_name}():\n"
            f'    """[{finding.severity}] Regression test for: {finding.title} ({finding.owasp})"""\n'
            f"    headers = {hdr_expr}\n"
            f"    r = httpx.request({finding.method!r}, {base_expr} + {finding.url_tested!r}, headers=headers{body_arg}, timeout=5.0)\n"
            f"    data = r.json() if r.is_success and 'application/json' in r.headers.get('content-type', '') else {{}}\n"
            f'    assert not (isinstance(data, dict) and (data.get("role") == "admin" or data.get("is_admin") is True or data.get("is_vip") is True)), "Still vulnerable: mass assignment accepted"\n'
        )
    hdr_expr = f'{{"Authorization": f"Bearer {{{token_expr}}}"}}' if finding.auth_context != "unauth" else "{}"
    return (
        f"def {fn_name}():\n"
        f'    """[{finding.severity}] Regression test for: {finding.title} ({finding.owasp})"""\n'
        f"    headers = {hdr_expr}\n"
        f"    r = httpx.request({finding.method!r}, {base_expr} + {finding.url_tested!r}, headers=headers{body_arg}, timeout=5.0)\n"
        f'    assert r.status_code in (401, 403, 404, 422, 429), f"Still vulnerable: HTTP {{r.status_code}}"\n'
    )


def finding_to_curl(finding: Finding, base_url: str) -> str:
    """Render a copy-paste cURL PoC command with secrets replaced by $AUTH_TOKEN placeholder."""
    url = base_url.rstrip("/") + finding.url_tested
    parts = ["curl", "-i", "-sS", "-X", finding.method]
    for k, v in finding.request_headers_redacted.items():
        if k.lower() == "authorization" and (finding.auth_context == "forged_jwt" or "forged_alg_none" in v):
            parts += ["-H", "Authorization: Bearer $FORGED_ALG_NONE_JWT"]
        elif k.lower() == "authorization" and "REDACTED" in v:
            parts += ["-H", "Authorization: Bearer $AUTH_TOKEN"]
        else:
            parts += ["-H", f"{k}: {v}"]
    if finding.request_body_redacted is not None:
        parts += ["-H", "Content-Type: application/json", "-d", json.dumps(finding.request_body_redacted)]
    parts.append(url)
    return " ".join(shlex.quote(p) for p in parts)


def finding_to_pytest(finding: Finding, base_url: str) -> str:
    """Generate a drop-in pytest regression test that fails while vulnerable and passes once fixed."""
    fn_name = f"test_fix_{finding.finding_id.replace('-', '_')}_{finding.check_code.lower()}"
    base_default = base_url.rstrip("/")
    base_expr = f'os.getenv("TARGET_BASE_URL", {base_default!r})'
    token_expr = 'os.getenv("LOW_PRIV_TOKEN", "REPLACE_ME")'
    return (
        "import os\n"
        "import httpx\n\n"
        f"{_render_pytest_fn(finding, fn_name, base_expr, token_expr)}"
    )


def export_pytest_suite(report: ScanReport) -> str:
    chunks = [
        '"""Auto-generated LACUNAX AI regression test suite."""',
        "import os",
        "import httpx",
        "",
        f"BASE_URL = os.getenv('TARGET_BASE_URL', {report.target_url!r})",
        "LOW_PRIV_TOKEN = os.getenv('LOW_PRIV_TOKEN', 'REPLACE_WITH_TEST_TOKEN')",
        "",
    ]
    for f in report.findings:
        if f.confidence in ("CONFIRMED", "LIKELY") and 200 <= f.http_status < 300:
            fn = f"test_{f.finding_id.replace('-', '_')}_{f.check_code.lower()}"
            chunks.append(_render_pytest_fn(f, fn, "BASE_URL", "LOW_PRIV_TOKEN"))
    return "\n".join(chunks) + "\n"


def export_sarif_v2(report: ScanReport) -> str:
    """Export findings as GitHub Code Scanning SARIF 2.1.0 JSON."""
    results = []
    rules = []
    seen_rules: set[str] = set()
    for f in report.findings:
        if f.check_code not in seen_rules:
            seen_rules.add(f.check_code)
            rules.append({
                "id": f.check_code,
                "name": f.owasp,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "properties": {"security-severity": str(f.cvss_score), "tags": ["security", f.cwe_id]},
            })
        level = "error" if f.severity in ("CRITICAL", "HIGH") else ("warning" if f.severity == "MEDIUM" else "note")
        results.append({
            "ruleId": f.check_code,
            "level": level,
            "message": {"text": f"[{f.confidence} | CVSS {f.cvss_score}] {f.title} — {f.evidence_summary}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.endpoint},
                    "region": {"startLine": 1},
                }
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LACUNAX AI Real-World API Scanner",
                    "version": "3.0.0",
                    "informationUri": "https://github.com/SHANkarVNAYAK/lacunax-ai",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def export_markdown_report(report: ScanReport, diff: dict[str, Any] | None = None) -> str:
    counts = report.summary_counts()
    lines = [
        f"# LACUNAX AI — Authorized API Penetration Test Report",
        "",
        f"- **Target:** `{report.target_url}`",
        f"- **Specification:** `{report.spec_title}` (`{report.spec_format}`, SHA-256 `{report.spec_sha256[:16]}...`)",
        f"- **Run ID:** `{report.run_id}` | **Started (UTC):** `{report.started_at}` | **Duration:** `{report.duration_ms} ms`",
        f"- **Mode:** `{'SAFE (Read-Only)' if report.safe_mode else 'ACTIVE (State-Changing Probes Enabled)'}` | **Requests Sent:** `{report.requests_sent}`",
        f"- **Evidence Hash Chain:** `{'VERIFIED' if report.chain_verified else 'BROKEN'}` ({report.chain_records} records)",
        "",
        "## Executive Summary",
        f"| Total | Confirmed | Likely | Needs Review | Critical | High | Medium | Low |",
        f"|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| {counts['total']} | {counts['confirmed']} | {counts['likely']} | {counts['needs_review']} | {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} |",
        "",
    ]

    if diff:
        lines += [
            "## Retest Diff Summary",
            f"- **Fixed:** `{len(diff['fixed'])}` | **Still Open:** `{len(diff['still_open'])}` | **New Regressions:** `{len(diff['new_regressions'])}`",
            "",
        ]

    if report.attack_chains:
        lines += ["## Multi-Hop Attack Chains", "| Hops | Max CVSS | Path |", "|---:|---:|---|"]
        for ch in report.attack_chains[:10]:
            lines.append(f"| {ch['hops']} | {ch['max_cvss']} | `{ch['path']}` |")
        lines.append("")

    lines.append("## Findings & Reproducible PoCs")
    for idx, f in enumerate(report.findings, start=1):
        lines += [
            f"### {idx}. [{f.severity} · CVSS {f.cvss_score} · {f.confidence}] {f.title}",
            f"- **OWASP / CWE:** `{f.owasp}` / `{f.cwe_id}` | **Vector:** `{f.cvss_vector}`",
            f"- **Endpoint:** `{f.method} {f.url_tested}` (auth: `{f.auth_context}`, HTTP `{f.http_status}`)",
            f"- **Evidence:** {f.evidence_summary}",
            f"- **SHA-256 Digest:** `{f.sha256}`",
            f"- **Remediation:** {f.remediation}",
        ]
        if f.http_status > 0:
            lines += ["", "**Reproduce (`curl`):**", "```bash", finding_to_curl(f, report.target_url), "```"]
        lines.append("")

    if report.warnings:
        lines += ["## Honest Scan Notes & Limits"] + [f"- {w}" for w in report.warnings] + [""]
    return "\n".join(lines) + "\n"


def diff_scans(baseline: ScanReport, retest: ScanReport) -> dict[str, Any]:
    """Compare baseline vs retest scans to prove exactly which findings were fixed or regressed."""
    b_map = {f.finding_id: f for f in baseline.findings}
    r_map = {f.finding_id: f for f in retest.findings}
    fixed = [b_map[fid].to_dict() for fid in sorted(set(b_map) - set(r_map))]
    still_open = [r_map[fid].to_dict() for fid in sorted(set(b_map) & set(r_map))]
    new_reg = [r_map[fid].to_dict() for fid in sorted(set(r_map) - set(b_map))]
    return {
        "baseline_run_id": baseline.run_id,
        "retest_run_id": retest.run_id,
        "fixed": fixed,
        "still_open": still_open,
        "new_regressions": new_reg,
        "retest_passed": len(still_open) == 0 and len(new_reg) == 0,
    }
