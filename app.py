"""8. LACUNAX AI — Enterprise Attack-Path Intelligence & Verification Platform."""
import httpx
import streamlit as st
from lacunax import agent_sec, config, fix, llm, pipeline, remediation, report, risk, store

st.set_page_config(page_title="LACUNAX AI | Enterprise Attack-Path Platform", page_icon="🛡️", layout="wide")

st.markdown(
    """
    <style>
    .stApp { background-color: #070b14; color: #e2e8f0; }
    h1, h2, h3 { color: #f8fafc; font-weight: 700; }
    .enterprise-banner {
        background: linear-gradient(135deg, #0b1324 0%, #101c36 60%, #13223f 100%);
        border: 1px solid #00f5d4;
        border-radius: 12px;
        padding: 18px 24px;
        margin-bottom: 16px;
    }
    .enterprise-sub { color: #00f5d4; font-size: 0.85rem; letter-spacing: 0.1em; text-transform: uppercase; font-weight: 700; }
    .fix-holds {
        display: inline-block; padding: 6px 16px; border-radius: 8px;
        border: 2px solid #00f5d4; color: #00f5d4; font-weight: 800; letter-spacing: 0.08em;
        background: rgba(0, 245, 212, 0.08);
    }
    .bypass-found {
        display: inline-block; padding: 6px 16px; border-radius: 8px;
        border: 2px solid #ff4d6d; color: #ff4d6d; font-weight: 800; letter-spacing: 0.08em;
        background: rgba(255, 77, 109, 0.12);
    }
    </style>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.header("Target & Scope Policy")
    target_url = st.text_input("Target Base URL (Loopback Only)", value=config.BASE)
    if target_url and target_url != config.BASE:
        config.BASE = target_url.rstrip("/")
    st.caption("Safety Guardrail: Loopback-only execution + strict route allowlist + token redaction enabled.")
    st.divider()
    st.markdown("**Compliance Coverage**")
    st.markdown("- OWASP API Top 10 (2023)\n- OWASP LLM Top 10 (2025)\n- India DPDP Act (2023)\n- SOC 2 CC6 / ISO 27001 A.8")

st.markdown(
    """
    <div class="enterprise-banner">
        <div class="enterprise-sub">ENTERPRISE SECURITY PLATFORM &nbsp;|&nbsp; CONTINUOUS ATTACK-PATH VERIFICATION</div>
        <h1 style="margin:4px 0;">LACUNAX AI</h1>
        <div style="color:#94a3b8;">Find the vulnerability. Prove the attack path. Generate the fix. Defeat every bypass.</div>
    </div>
    """,
    unsafe_allow_html=True,
)

COLOR = {"PROVEN": "#ff4d6d", "INFERRED": "#ffb703", "DISPROVEN": "#475569"}
FONT_COLOR = {"PROVEN": "#ffffff", "INFERRED": "#0f172a", "DISPROVEN": "#e2e8f0"}


def _run_patch_cycle(level: int):
    fix.apply(level)
    scan_out = pipeline.scan()
    if "before" not in st.session_state:
        st.session_state.before = scan_out
    st.session_state.now = scan_out
    st.session_state.bypass = fix.bypass()
    st.session_state.agent_res = agent_sec.run_suite()
    st.session_state.header_audit = remediation.audit_security_headers()
    st.rerun()


col_scan, col_p1, col_p2, col_p3 = st.columns(4)
with col_scan:
    if st.button("Scan (resets patches)", use_container_width=True, type="primary"):
        fix.apply(0)
        st.session_state.pop("bypass", None)
        try:
            st.session_state.before = st.session_state.now = pipeline.scan()
            st.session_state.agent_res = agent_sec.run_suite()
            st.session_state.header_audit = remediation.audit_security_headers()
        except httpx.HTTPError as e:
            st.error(f"Cannot reach target API at {config.BASE}. Start the target service first. ({e})")

with col_p1:
    if st.button("Approve patch 1: ownership check", use_container_width=True):
        _run_patch_cycle(1)

with col_p2:
    if st.button("Approve patch 2: cover legacy routes", use_container_width=True):
        _run_patch_cycle(2)

with col_p3:
    if st.button("Approve patch 3: AI agent least-privilege", use_container_width=True):
        _run_patch_cycle(3)

if "now" in st.session_state:
    results, ev, g = st.session_state.now
    before_results = st.session_state.before[0]
    bypass = st.session_state.get("bypass")
    agent_res = st.session_state.get("agent_res", [])
    header_audit = st.session_state.get("header_audit", [])
    metrics = risk.proof_metrics(results, bypass)
    exposure = risk.estimate_rupee_exposure(results, st.session_state.get("assumptions"))

    k1, k2, k3, k4 = st.columns(4)
    proven_now = pipeline.proven(results)
    proven_before = pipeline.proven(before_results)
    k1.metric("Proven paths", proven_now, proven_now - proven_before, delta_color="inverse")

    if bypass:
        blocked = sum(1 for v in bypass.values() if v == "DISPROVEN")
        k2.metric("Bypass variants blocked", f"{blocked} / {len(bypass)}")
    else:
        k2.metric("Bypass variants blocked", "Approve patch to verify")

    k3.metric("Estimated Exposure (INR)", f"₹{exposure['total_exposure_inr']:,}")
    k4.metric("False-Positive Rate", f"{metrics['false_positive_rate_pct']}%")

    tab_graph, tab_bypass, tab_agent, tab_biz, tab_ev = st.tabs([
        "Attack Graph & Paths",
        "Fix, Diffs & 25-Vector Bypass Lab",
        "AI Agent Security",
        "Business & Compliance (₹ + DPDP)",
        "Evidence Drawer & Audit Log",
    ])

    with tab_graph:
        nodes = "".join(
            f'"{n}"[style=filled,fillcolor="{COLOR[ev[n]["label"]]}",fontcolor="{FONT_COLOR[ev[n]["label"]]}",color="#00f5d4"];'
            for n in g.nodes
        )
        edges = "".join(f'"{a}"->"{b}"[color="#00f5d4"];' for a, b in g.edges)
        st.graphviz_chart(
            f'digraph{{bgcolor="#0a0e1a";rankdir=LR;node[shape=box,style="rounded,filled",fontname="Helvetica"];{nodes}{edges}}}'
        )
        st.subheader("Ranked Attack Paths")
        st.dataframe(results, use_container_width=True)

        if st.button("Explain and suggest a fix (LLM)"):
            st.write(
                llm.ask(f"Explain these tested API findings and suggest a code fix: {results}")
                or "Set ANTHROPIC_API_KEY to enable live AI remediation analysis."
            )

    with tab_bypass:
        st.subheader("Adversarial Attack & Bypass Verification (25 Vectors)")
        if bypass:
            blocked = sum(1 for v in bypass.values() if v == "DISPROVEN")
            if blocked == len(bypass):
                st.markdown(f'<div class="fix-holds">FIX HOLDS — {blocked}/{len(bypass)} VECTORS BLOCKED</div>', unsafe_allow_html=True)
            else:
                st.markdown(
                    f'<div class="bypass-found">BYPASS FOUND — {len(bypass) - blocked} VECTOR(S) STILL EXPLOITABLE</div>',
                    unsafe_allow_html=True,
                )
            st.table([{"Attack / Bypass Vector": k, "Verdict": v} for k, v in bypass.items()])
        else:
            st.info("Approve a patch above to trigger the 25-vector adversarial bypass suite.")

        st.subheader("HTTP Security Headers Audit (OWASP API8:2023)")
        if header_audit:
            st.table(header_audit)

        st.subheader("Production Code Remediation Diffs")
        for d in remediation.get_remediation_diffs(max(1, fix.current_level())):
            with st.expander(f"{d['title']} — {d['file']}"):
                st.code(d["diff"], language="diff")

    with tab_agent:
        st.subheader("AI Agent Attack-Path & Guardrail Verification")
        if agent_res:
            st.dataframe(
                [
                    {
                        "Vector": a["name"],
                        "Verdict": a["label"],
                        "HTTP": a["status"],
                        "Attack Chain": a["attack_chain"],
                        "Defense": a["defense"],
                    }
                    for a in agent_res
                ],
                use_container_width=True,
            )
            gate = agent_sec.verify_human_approval_gate()
            if gate["gate_enforced"]:
                st.success(
                    f"Human-in-the-loop approval gate VERIFIED "
                    f"(unapproved={gate['without_approval_status']}, approved={gate['with_approval_status']})."
                )
            else:
                st.warning(
                    f"Human-in-the-loop approval gate NOT enforced "
                    f"(unapproved={gate['without_approval_status']}). Approve Patch 3 to enforce."
                )

    with tab_biz:
        st.subheader("Editable Rupee (₹) Exposure & Compliance Layer")
        c1, c2, c3 = st.columns(3)
        accts = c1.number_input("Accounts at risk", min_value=100, max_value=1000000, value=10000, step=500)
        bal = c2.number_input("Avg balance (₹)", min_value=1000, max_value=500000, value=45000, step=1000)
        dpdp = c3.number_input("DPDP penalty base (₹)", min_value=0, max_value=500000000, value=25000000, step=1000000)
        st.session_state.assumptions = {
            "accounts_at_risk": accts,
            "avg_balance_inr": bal,
            "dpdp_penalty_base_inr": dpdp,
        }
        exposure = risk.estimate_rupee_exposure(results, st.session_state.assumptions)
        st.json(exposure)

        st.subheader("Audit & Insurer-Ready Evidence Pack")
        dl1, dl2 = st.columns(2)
        dl1.download_button(
            "Download evidence report (Markdown)",
            report.markdown(results, ev, bypass, exposure, agent_res, metrics, header_audit),
            "lacunax_evidence_report.md",
            use_container_width=True,
        )
        dl2.download_button(
            "Download evidence pack (JSON)",
            report.evidence_pack_json(results, ev, bypass, exposure, agent_res, metrics, header_audit),
            "lacunax_evidence_pack.json",
            use_container_width=True,
        )

    with tab_ev:
        chain_ok, total_rows = store.verify_chain()
        st.write(f"SHA-256 Hash Chain Integrity: **{'VERIFIED' if chain_ok else 'BROKEN'}** ({total_rows} records)")
        st.subheader("Run History (Before / After)")
        st.dataframe(store.list_runs(), use_container_width=True)
        with st.expander("Raw Replayable HTTP Evidence (Tokens Redacted)"):
            st.json(ev)
else:
    st.info("Click **Scan (resets patches)** above to launch LACUNAX AI against the target.")
