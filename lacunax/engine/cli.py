"""Real-world CLI scanner for any authorized OpenAPI, Swagger, Postman, cURL, or GraphQL API.

Examples:
  python -m lacunax.engine.cli scan --target http://127.0.0.1:8080 --user-a-token $TOK_A --user-b-token $TOK_B
  python -m lacunax.engine.cli scan --target http://127.0.0.1:8080 --spec api_spec.json --id-map account_id=1001 --allow-state-change --sarif out.sarif --report report.md --pytest test_repro.py
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from lacunax.engine.poc_export import export_markdown_report, export_pytest_suite, export_sarif_v2
from lacunax.engine.scanner import ScanConfig, run_real_scan
from lacunax.engine.scope import ScopePolicy
from lacunax.engine.spec_parser import discover_live_spec, parse_spec_bytes


def main() -> None:
    parser = argparse.ArgumentParser(description="LACUNAX AI target-agnostic API & AI-Agent security scanner.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="Scan an authorized API target")
    sp.add_argument("--target", required=True, help="Target base URL (loopback by default)")
    sp.add_argument("--spec", type=Path, default=None, help="OpenAPI/Swagger/Postman JSON or cURL file (auto-discovers if omitted)")
    sp.add_argument("--user-a-token", default=None, help="Victim/owner Bearer token (baseline)")
    sp.add_argument("--user-b-token", default=None, help="Low-privilege attacker test account token")
    sp.add_argument("--id-map", action="append", default=[], help="Path param binding key=val (repeatable)")
    sp.add_argument("--allow-host", action="append", default=[], help="Explicitly allowlisted non-loopback host[:port]")
    sp.add_argument("--i-am-authorized", action="store_true", help="Confirm written authorization for non-loopback target")
    sp.add_argument("--allow-state-change", action="store_true", help="Enable active POST/PUT/PATCH/mass-assignment/agent probes")
    sp.add_argument("--allow-race-probes", action="store_true", help="Enable concurrent async double-spend race probes")
    sp.add_argument("--max-requests", type=int, default=250)
    sp.add_argument("--report", type=Path, default=None, help="Write Markdown pentest report")
    sp.add_argument("--json-out", type=Path, default=None, help="Write JSON scan report")
    sp.add_argument("--sarif", type=Path, default=None, help="Write SARIF 2.1.0 output")
    sp.add_argument("--pytest", dest="pytest_out", type=Path, default=None, help="Write pytest regression suite")
    sp.add_argument("--fail-on-high", action="store_true", help="Exit code 1 if any CRITICAL/HIGH finding is CONFIRMED")

    args = parser.parse_args()
    scope = ScopePolicy(
        allowed_hosts=set(args.allow_host),
        authorization_confirmed=bool(args.i_am_authorized),
        allow_state_change=bool(args.allow_state_change),
        allow_race_probes=bool(args.allow_race_probes),
        max_requests=int(args.max_requests),
    )

    param_map: dict[str, str] = {}
    for pair in args.id_map:
        if "=" in pair:
            k, v = pair.split("=", 1)
            param_map[k.strip()] = v.strip()

    if args.spec:
        spec = parse_spec_bytes(args.spec.read_bytes(), filename=args.spec.name)
    else:
        spec = discover_live_spec(args.target, scope=scope)

    cfg = ScanConfig(
        base_url=args.target,
        scope=scope,
        user_a_token=args.user_a_token,
        user_b_token=args.user_b_token,
        param_values=param_map,
    )
    report = run_real_scan(spec, cfg)
    counts = report.summary_counts()
    print(f"=== LACUNAX AI Scan Complete: {report.target_url} ===")
    print(f"  Spec: {report.spec_title} ({report.spec_format}, {report.endpoints_tested} endpoints)")
    print(f"  Requests: {report.requests_sent} | Duration: {report.duration_ms} ms | Mode: {'SAFE' if report.safe_mode else 'ACTIVE'}")
    print(f"  Findings: total={counts['total']} (confirmed={counts['confirmed']}, likely={counts['likely']}, review={counts['needs_review']})")
    for f in report.findings[:20]:
        print(f"    - [{f.severity} | {f.confidence} | CVSS {f.cvss_score}] {f.check_code}: {f.title}")

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(export_markdown_report(report), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    if args.sarif:
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(export_sarif_v2(report), encoding="utf-8")
    if args.pytest_out:
        args.pytest_out.parent.mkdir(parents=True, exist_ok=True)
        args.pytest_out.write_text(export_pytest_suite(report), encoding="utf-8")

    if args.fail_on_high and any(f.confidence == "CONFIRMED" and f.severity in ("CRITICAL", "HIGH") for f in report.findings):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
