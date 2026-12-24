"""Streamlit UI panel for LACUNAX AI's Target-Agnostic Real-World API & AI-Agent Scanner."""
from __future__ import annotations

import json

import httpx
import pandas as pd
import streamlit as st
from fastapi.testclient import TestClient

from lacunax.engine.auth_audit import audit_jwt_token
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
from lacunax.samples.broker_api import create_broker_app, mint_jwt


def render_real_world_scanner() -> None:
    st.caption(
        "Point LACUNAX AI at any authorized REST, GraphQL, or AI-Agent API via OpenAPI/Swagger JSON, "
        "Postman Collection v2.1, or pasted cURL. Runs differential 2-user BOLA, JWT alg:none, "
        "excessive data exposure, mass assignment, async race conditions, BFLA, SSRF surface, CORS, "
        "security headers, shadow /v1 drift, GraphQL introspection, and prompt-injection checks."
    )

    col_cfg, col_demo = st.columns([2.2, 1], gap="medium")

    with col_cfg.container(border=True):
        st.subheader("1. Target & scope authorization", anchor=False)
        rw_target = st.text_input(
            "Target base URL",
            value="http://127.0.0.1:8000",
            key="rw_target_url",
            help="Loopback addresses are allowed by default. Non-loopback hosts require allowlist + confirmation.",
        )
        c_s1, c_s2 = st.columns(2)
        allowed_hosts_raw = c_s1.text_input(
            "Non-loopback allowlist (comma-separated)",
            value="",
            placeholder="staging.internal:8080",
            key="rw_allowed_hosts",
        )
        auth_confirmed = c_s2.checkbox(
            "I have written authorization for non-loopback host(s)",
            value=False,
            key="rw_auth_confirmed",
        )
        c_m1, c_m2, c_m3 = st.columns(3)
        allow_state = c_m1.checkbox(
            "Active state-changing probes",
            value=False,
            key="rw_allow_state",
            help="Enables POST/PUT/PATCH mass assignment and AI-agent prompt-injection probes. Off = read-only Safe Mode.",
        )
        allow_race = c_m2.checkbox(
            "Async race-condition bursts",
            value=False,
            key="rw_allow_race",
            disabled=not allow_state,
        )
        max_reqs = int(c_m3.number_input("Max requests cap", 10, 1000, 200, step=25, key="rw_max_reqs"))

        st.subheader("2. Input API specification", anchor=False)
        spec_mode = st.segmented_control(
            "API discovery mode",
            ["Live OpenAPI auto-discover", "Upload JSON spec", "Paste cURL command(s)"],
            default="Live OpenAPI auto-discover",
            key="rw_spec_mode",
        )
        uploaded_spec = None
        curl_input = ""
        if spec_mode == "Upload JSON spec":
            uploaded_spec = st.file_uploader(
                "OpenAPI 3.x / Swagger 2.0 / Postman v2.1 JSON",
                type=["json"],
                key="rw_spec_uploader",
            )
        elif spec_mode == "Paste cURL command(s)":
            curl_input = st.text_area(
                "Raw cURL command(s)",
                height=110,
                placeholder='curl -X GET http://127.0.0.1:8080/api/v2/orders/101 -H "Authorization: Bearer ..."',
                key="rw_curl_input",
            )

        st.subheader("3. Differential test identities (optional, never persisted)", anchor=False)
        ct1, ct2 = st.columns(2)
        tok_a = ct1.text_input("User A token (owner / baseline)", value="", type="password", key="rw_tok_a")
        tok_b = ct2.text_input("User B token (low-privilege attacker test account)", value="", type="password", key="rw_tok_b")
        cp1, cp2 = st.columns(2)
        id_map_raw = cp1.text_input(
            "Path parameter values (key=val, comma-separated)",
            value="",
            placeholder="account_id=pf-9001, order_id=42",
            key="rw_id_map",
        )
        markers_raw = cp2.text_input(
            "Explicit victim markers (optional, comma-separated)",
            value="",
            placeholder="alice@example.com, acct-1001",
            key="rw_markers",
        )

        if st.button("Run real-world security scan", icon=":material/radar:", type="primary", width="stretch", key="rw_run_scan_btn"):
            try:
                scope = ScopePolicy(
                    allowed_hosts={h.strip() for h in allowed_hosts_raw.split(",") if h.strip()},
                    authorization_confirmed=auth_confirmed,
                    allow_state_change=allow_state,
                    allow_race_probes=allow_race and allow_state,
                    max_requests=max_reqs,
                )
                if spec_mode == "Upload JSON spec":
                    if uploaded_spec is None:
                        raise ValueError("Please upload an OpenAPI, Swagger, or Postman JSON file first.")
                    spec = parse_spec_bytes(uploaded_spec.getvalue(), filename=uploaded_spec.name)
                elif spec_mode == "Paste cURL command(s)":
                    spec = parse_curl(curl_input)
                else:
                    spec = discover_live_spec(rw_target, scope=scope)

                param_map = {}
                for part in id_map_raw.split(","):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        param_map[k.strip()] = v.strip()
                markers = [m.strip() for m in markers_raw.split(",") if m.strip()]

                cfg = ScanConfig(
                    base_url=rw_target,
                    scope=scope,
                    user_a_token=tok_a or None,
                    user_b_token=tok_b or None,
                    param_values=param_map,
                    victim_markers=markers,
                )
                with st.spinner(f"Scanning {rw_target} ({len(spec.endpoints)} endpoints)..."):
                    rep = run_real_scan(spec, cfg)
                st.session_state["rw_last_report"] = rep
                st.session_state.pop("rw_last_diff", None)
                st.success(f"Completed scan {rep.run_id}: {len(rep.findings)} finding(s) across {rep.endpoints_tested} endpoint(s) ({rep.requests_sent} requests).", title="Scan complete")
            except Exception as exc:
                st.error(f"Scan failed: {exc}", title="Scanner error")

    with col_demo.container(border=True):
        st.subheader("Unseen target demo", anchor=False)
        st.caption(
            "Runs the generic engine against a separate in-process ApexBroker API "
            "(zero shared routes with Demo Lab): JWT alg:none, BOLA, shadow /v1, "
            "mass assignment, async race condition, BFLA, SSRF param, CORS, and GraphQL introspection."
        )
        if st.button("Scan unseen brokerage (unpatched)", icon=":material/bug_report:", width="stretch", key="rw_broker_vuln_btn"):
            tok_zoe = mint_jwt("trader_zoe", role="trader")
            tok_sam = mint_jwt("trader_sam", role="trader")
            app_v = create_broker_app(patched=False)
            with st.spinner("Auto-discovering OpenAPI & testing unseen brokerage API..."):
                with TestClient(app_v) as tc:
                    spec_v = discover_live_spec("http://testserver", client=tc)
                    cfg_v = ScanConfig(
                        base_url="http://testserver",
                        scope=ScopePolicy(allow_state_change=True, allow_race_probes=True),
                        user_a_token=tok_zoe,
                        user_b_token=tok_sam,
                        param_values={"account_id": "pf-9001"},
                        persist_evidence=True,
                    )
                    rep_v = run_real_scan(spec_v, cfg_v, http_client=tc, async_transport=httpx.ASGITransport(app=app_v))
            st.session_state["rw_broker_baseline"] = rep_v
            st.session_state["rw_last_report"] = rep_v
            st.session_state.pop("rw_last_diff", None)
            st.success(f"Found {len(rep_v.findings)} real findings on unseen ApexBroker API!", title="Baseline complete")

        if st.button("Retest patched brokerage & diff", icon=":material/verified:", width="stretch", disabled="rw_broker_baseline" not in st.session_state, key="rw_broker_fix_btn"):
            tok_zoe = mint_jwt("trader_zoe", role="trader")
            tok_sam = mint_jwt("trader_sam", role="trader")
            app_p = create_broker_app(patched=True)
            with st.spinner("Re-running identical checks against patched brokerage API..."):
                with TestClient(app_p) as tc:
                    spec_p = discover_live_spec("http://testserver", client=tc)
                    cfg_p = ScanConfig(
                        base_url="http://testserver",
                        scope=ScopePolicy(allow_state_change=True, allow_race_probes=True),
                        user_a_token=tok_zoe,
                        user_b_token=tok_sam,
                        param_values={"account_id": "pf-9001"},
                        persist_evidence=True,
                    )
                    rep_p = run_real_scan(spec_p, cfg_p, http_client=tc, async_transport=httpx.ASGITransport(app=app_p))
            diff = diff_scans(st.session_state["rw_broker_baseline"], rep_p)
            st.session_state["rw_last_report"] = rep_p
            st.session_state["rw_last_diff"] = diff
            st.success(f"Retest diff: {len(diff['fixed'])} FIXED, {len(diff['still_open'])} still open, {len(diff['new_regressions'])} new.", title="Retest verified")

        st.divider()
        st.caption("Quick offline JWT inspector")
        jwt_sample = st.text_input("Paste JWT to inspect header & claims", value="", type="password", key="rw_jwt_check")
        if jwt_sample:
            j_aud = audit_jwt_token(jwt_sample)
            if j_aud["is_jwt"]:
                st.json({"alg": j_aud["alg"], "payload_keys": j_aud["payload_keys"], "issues": j_aud["issues"]})
            else:
                st.caption("Not a valid 3-segment JWT.")

    # Results view
    rep = st.session_state.get("rw_last_report")
    diff = st.session_state.get("rw_last_diff")
    if rep is not None:
        counts = rep.summary_counts()
        st.divider()
        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Findings total", counts["total"])
        k2.metric("Confirmed", counts["confirmed"])
        k3.metric("Critical / High", counts["critical"] + counts["high"])
        k4.metric("Requests sent", rep.requests_sent)
        k5.metric("Attack chains", len(rep.attack_chains))

        if diff:
            st.info(
                f"Retest diff — Fixed: **{len(diff['fixed'])}** | Still open: **{len(diff['still_open'])}** | New regressions: **{len(diff['new_regressions'])}**",
                title="Before / After Verification Diff",
            )

        res_view = st.segmented_control(
            "Results view",
            ["Findings & PoCs", "Attack chains & chokepoints", "Exports (MD/JSON/SARIF/pytest)"],
            default="Findings & PoCs",
            key="rw_res_view",
        )

        if res_view == "Findings & PoCs":
            if rep.findings:
                fdf = pd.DataFrame(
                    [
                        {
                            "id": f.finding_id,
                            "severity": f.severity,
                            "cvss": f.cvss_score,
                            "confidence": f.confidence,
                            "check": f.check_code,
                            "owasp": f.owasp,
                            "method": f.method,
                            "url": f.url_tested,
                            "http": f.http_status,
                            "title": f.title,
                        }
                        for f in rep.findings
                    ]
                )
                st.dataframe(fdf, hide_index=True, alt="Discovered API security findings ranked by CVSS score")
                f_map = {f.finding_id: f for f in rep.findings}
                sel_fid = st.selectbox(
                    "Inspect finding PoC & response diff",
                    list(f_map.keys()),
                    format_func=lambda fid: f"[{f_map[fid].severity} · {f_map[fid].confidence}] {f_map[fid].title}",
                    key="rw_sel_finding",
                )
                sf = f_map[sel_fid]
                st.markdown(f"**{sf.owasp}** · `{sf.cwe_id}` · `{sf.cvss_vector}` · SHA-256: `{sf.sha256[:20]}...`")
                st.markdown(f"**Evidence:** {sf.evidence_summary}")
                st.markdown(f"**Remediation:** {sf.remediation}")
                if sf.http_status > 0:
                    st.markdown("**Copy-paste `curl` PoC (secrets redacted)**")
                    st.code(finding_to_curl(sf, rep.target_url), language="bash")
                    st.markdown("**Drop-in `pytest` regression test**")
                    st.code(finding_to_pytest(sf, rep.target_url), language="python")
                dc1, dc2 = st.columns(2)
                with dc1:
                    st.caption(f"Baseline response (HTTP {sf.baseline_status or '-'})")
                    st.code(sf.baseline_snippet or "(N/A)", language="json")
                with dc2:
                    st.caption(f"Attack response (HTTP {sf.http_status})")
                    st.code(sf.response_snippet or "(N/A)", language="json")
            else:
                st.success("Zero findings triggered in this scan.", title="Clean scan")

        elif res_view == "Attack chains & chokepoints":
            if rep.attack_chains:
                st.subheader("Multi-hop attack chains", anchor=False)
                st.dataframe(pd.DataFrame(rep.attack_chains), hide_index=True, alt="Multi-hop API attack chains ordered by hop count and CVSS")
            if rep.chokepoints:
                st.subheader("Blast-radius chokepoints", anchor=False)
                st.dataframe(pd.DataFrame(rep.chokepoints), hide_index=True, alt="API endpoints impacting the most attack chains")

        elif res_view == "Exports (MD/JSON/SARIF/pytest)":
            d1, d2, d3, d4 = st.columns(4)
            d1.download_button("Pentest report (.md)", export_markdown_report(rep, diff), f"{rep.run_id}_report.md", "text/markdown", width="stretch", key="rw_dl_md")
            d2.download_button("Evidence pack (.json)", json.dumps(rep.to_dict(), indent=2), f"{rep.run_id}_evidence.json", "application/json", width="stretch", key="rw_dl_js")
            d3.download_button("SARIF 2.1.0 (.sarif)", export_sarif_v2(rep), f"{rep.run_id}.sarif", "application/json", width="stretch", key="rw_dl_sarif")
            d4.download_button("Regression suite (.py)", export_pytest_suite(rep), f"test_repro_{rep.run_id}.py", "text/x-python", width="stretch", key="rw_dl_py")

        if rep.warnings:
            st.warning("; ".join(rep.warnings[:8]), title="Scan notes")
