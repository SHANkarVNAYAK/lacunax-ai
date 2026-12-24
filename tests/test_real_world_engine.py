"""End-to-end tests proving LACUNAX AI discovers & retests flaws on an UNSEEN real-world API."""
from __future__ import annotations

import json

import httpx
import pytest

from lacunax.engine.auth_audit import audit_jwt_token, forge_alg_none_jwt
from lacunax.engine.poc_export import (
    diff_scans,
    export_markdown_report,
    export_pytest_suite,
    export_sarif_v2,
    finding_to_curl,
    finding_to_pytest,
)
from lacunax.engine.scanner import ScanConfig, run_real_scan
from lacunax.engine.scope import ScopePolicy
from lacunax.engine.spec_parser import discover_live_spec, parse_curl, parse_spec_bytes
from tests.external_broker_api import create_broker_app, mint_jwt


def test_scope_policy_blocks_unauthorized_and_safe_mode():
    p = ScopePolicy()
    p.check_url("http://127.0.0.1:8080/api")
    with pytest.raises(PermissionError):
        p.check_url("https://api.example.com/v1")
    with pytest.raises(PermissionError):
        ScopePolicy(allowed_hosts={"api.example.com"}, authorization_confirmed=False).check_url("https://api.example.com/v1")
    ScopePolicy(allowed_hosts={"api.example.com"}, authorization_confirmed=True).check_url("https://api.example.com/v1")
    with pytest.raises(PermissionError):
        p.check_method("POST")


def test_spec_parsers_openapi_swagger_postman_curl():
    # Postman Collection v2.1
    postman = json.dumps({
        "info": {"name": "Trading API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": [{
            "name": "Wallets",
            "item": [{
                "name": "Get Wallet",
                "request": {
                    "method": "GET",
                    "url": {"raw": "https://api.local/v2/wallets/:wallet_id"},
                    "header": [{"key": "Authorization", "value": "Bearer secret-tok"}],
                },
            }],
        }],
    }).encode("utf-8")
    sp = parse_spec_bytes(postman, "trading.postman_collection.json")
    assert sp.source_format == "postman_v2"
    assert sp.endpoints[0].path == "/v2/wallets/{wallet_id}"
    assert sp.endpoints[0].has_object_id is True

    # Swagger 2.0
    sw2 = json.dumps({
        "swagger": "2.0",
        "info": {"title": "Legacy Pay", "version": "1.0"},
        "host": "pay.local",
        "basePath": "/api",
        "paths": {"/webhooks": {"post": {"parameters": [{"in": "body", "name": "body", "schema": {"type": "object", "properties": {"callback_url": {"type": "string"}}}}]}}},
    }).encode("utf-8")
    sp2 = parse_spec_bytes(sw2, "swagger.json")
    assert sp2.source_format == "swagger2"
    assert "callback_url" in sp2.endpoints[0].ssrf_params

    # Raw cURL command
    curl_txt = """curl -X POST https://api.local/api/v2/transfer \\
      -H "Authorization: Bearer abc.def.ghi" \\
      -d '{"amount": 100, "to": "acct-2"}'"""
    sc = parse_curl(curl_txt)
    assert sc.source_format == "curl"
    assert sc.endpoints[0].is_financial is True
    assert sc.endpoints[0].method == "POST"


def test_jwt_audit_and_alg_none_forgery():
    tok = mint_jwt("trader_zoe", role="trader", extra={"api_key_secret": "leak"})
    aud = audit_jwt_token(tok)
    assert aud["is_jwt"] is True
    codes = {i["code"] for i in aud["issues"]}
    assert "JWT_NO_EXP" in codes
    assert "JWT_SENSITIVE_CLAIM" in codes
    forged = forge_alg_none_jwt(tok)
    assert forged and forged.endswith(".")
    assert audit_jwt_token(forged)["header"]["alg"] == "none"


def test_unseen_broker_api_full_scan_and_retest_diff():
    tok_zoe = mint_jwt("trader_zoe", role="trader")
    tok_sam = mint_jwt("trader_sam", role="trader")

    # 1. Scan UNPATCHED unseen brokerage API
    vuln_app = create_broker_app(patched=False)
    from fastapi.testclient import TestClient

    with TestClient(vuln_app) as tc:
        spec = discover_live_spec("http://testserver", client=tc)
        cfg = ScanConfig(
            base_url="http://testserver",
            scope=ScopePolicy(allow_state_change=True, allow_race_probes=True),
            user_a_token=tok_zoe,
            user_b_token=tok_sam,
            param_values={"account_id": "pf-9001"},
            persist_evidence=True,
        )
        rep_vuln = run_real_scan(
            spec,
            cfg,
            http_client=tc,
            async_transport=httpx.ASGITransport(app=vuln_app),
        )

    codes = {f.check_code for f in rep_vuln.findings}
    assert {
        "API1_BOLA",
        "API2_JWT_ALG_NONE",
        "API3_EXCESSIVE_DATA",
        "API3_MASS_ASSIGNMENT",
        "API4_RACE_CONDITION",
        "API5_BFLA",
        "API7_SSRF_SURFACE",
        "API8_CORS_MISCONFIG",
        "API8_SEC_HEADERS",
        "API9_SHADOW_API",
        "GRAPHQL_INTROSPECTION",
    }.issubset(codes)
    assert len(rep_vuln.attack_chains) >= 1
    assert len(rep_vuln.chokepoints) >= 1

    # Verify zero secret leakage in exported PoCs, SARIF, Markdown & pytest syntax
    md = export_markdown_report(rep_vuln)
    sarif = json.loads(export_sarif_v2(rep_vuln))
    py_suite = export_pytest_suite(rep_vuln)
    assert tok_zoe not in md and tok_sam not in md
    assert tok_zoe not in py_suite and tok_sam not in py_suite
    assert sarif["version"] == "2.1.0"
    compile(py_suite, "test_repro_generated.py", "exec")
    sample_f = rep_vuln.findings[0]
    assert "curl" in finding_to_curl(sample_f, "http://127.0.0.1:8000")
    compile(finding_to_pytest(sample_f, "http://127.0.0.1:8000"), "single_repro.py", "exec")

    # Verify targeted PoCs for alg:none, security headers, CORS, and excessive data exposure
    for f in rep_vuln.findings:
        if f.http_status > 0:
            compile(finding_to_pytest(f, "http://127.0.0.1:8000"), f"{f.finding_id}.py", "exec")
    by_code = {f.check_code: f for f in rep_vuln.findings}
    assert "$FORGED_ALG_NONE_JWT" in finding_to_curl(by_code["API2_JWT_ALG_NONE"], "http://127.0.0.1:8000")
    assert "forged" in finding_to_pytest(by_code["API2_JWT_ALG_NONE"], "http://127.0.0.1:8000")
    assert "Missing/weak security headers" in finding_to_pytest(by_code["API8_SEC_HEADERS"], "http://127.0.0.1:8000")
    assert "evil-check.invalid" in finding_to_pytest(by_code["API8_CORS_MISCONFIG"], "http://127.0.0.1:8000")
    assert "sensitive field exposed" in finding_to_pytest(by_code["API3_EXCESSIVE_DATA"], "http://127.0.0.1:8000")

    # 2. Retest PATCHED brokerage API and verify diff_scans catches FIXED items!
    fixed_app = create_broker_app(patched=True)
    with TestClient(fixed_app) as tc2:
        spec2 = discover_live_spec("http://testserver", client=tc2)
        rep_fixed = run_real_scan(
            spec2,
            cfg,
            http_client=tc2,
            async_transport=httpx.ASGITransport(app=fixed_app),
        )

    diff = diff_scans(rep_vuln, rep_fixed)
    fixed_codes = {f["check_code"] for f in diff["fixed"]}
    assert {"API1_BOLA", "API2_JWT_ALG_NONE", "API3_EXCESSIVE_DATA", "API3_MASS_ASSIGNMENT", "API5_BFLA", "API8_CORS_MISCONFIG", "API8_SEC_HEADERS", "API9_SHADOW_API", "GRAPHQL_INTROSPECTION"}.issubset(fixed_codes)


def test_dashboard_real_world_tab_flow():
    from streamlit.testing.v1 import AppTest
    from lacunax import config

    at = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=60).run()
    assert not at.exception
    at.button(key="rw_broker_vuln_btn").click().run()
    assert not at.exception
    at.button(key="rw_broker_fix_btn").click().run()
    assert not at.exception


def test_race_probe_runs_inside_active_event_loop():
    import asyncio
    from lacunax.engine.scanner import _run_race_probe

    async def _inner():
        app = create_broker_app(patched=False)
        tok = mint_jwt("trader_zoe", role="trader")
        return _run_race_probe(
            "http://testserver",
            "POST",
            "/api/v2/withdraw",
            {"amount": 100.0},
            {"Authorization": f"Bearer {tok}"},
            3,
            5.0,
            transport=httpx.ASGITransport(app=app),
        )

    res = asyncio.run(_inner())
    assert len(res) == 3
    assert all(status == 200 for status, _ in res)

