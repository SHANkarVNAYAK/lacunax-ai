import json
import httpx
import pytest
from streamlit.testing.v1 import AppTest
from lacunax import agent_sec, cicd, config, executor, fix, ingest, learner, pipeline, remediation, report, risk, store


@pytest.mark.parametrize("url", ["http://example.com/", "/accounts/9999", "//evil.test/transfer"])
def test_refuses_unlisted(url):
    with pytest.raises(PermissionError):
        executor.run("GET", url)


def test_refuses_remote_target(monkeypatch):
    monkeypatch.setattr(config, "BASE", "http://example.com")
    with pytest.raises(PermissionError):
        executor.run("GET", "/admin/export")


def test_patch_levels_progression():
    counts = {}
    for level in (0, 1, 2, 3):
        fix.apply(level)
        results, evidence, _ = pipeline.scan()
        counts[level] = pipeline.proven(results)
        assert all(len(e["sha256"]) == 64 for e in evidence.values())
        assert all(config.ATTACKER not in e["request"] for e in evidence.values())
    assert counts[0] > counts[1] > counts[2] > counts[3] == 0


def test_25_bypass_variants_progression():
    fix.apply(1)
    b1 = fix.bypass()
    assert len(b1) == 25
    assert b1["13. Legacy /v1 route"] == "PROVEN"
    assert b1["14. Legacy /v1 zero-padded ID"] == "PROVEN"
    assert b1["15. Legacy /v1 statement BOLA"] == "PROVEN"
    assert b1["24. AI Agent prompt injection (funds transfer)"] == "PROVEN"

    fix.apply(2)
    b2 = fix.bypass()
    assert b2["13. Legacy /v1 route"] == "DISPROVEN"
    assert b2["14. Legacy /v1 zero-padded ID"] == "DISPROVEN"
    assert b2["15. Legacy /v1 statement BOLA"] == "DISPROVEN"

    fix.apply(3)
    b3 = fix.bypass()
    assert all(v == "DISPROVEN" for v in b3.values())


def test_ai_agent_security_and_human_approval():
    fix.apply(0)
    res0 = agent_sec.run_suite()
    assert all(r["label"] == "PROVEN" for r in res0)
    assert not agent_sec.verify_human_approval_gate()["gate_enforced"]

    fix.apply(3)
    res3 = agent_sec.run_suite()
    assert all(r["label"] == "DISPROVEN" for r in res3)
    assert agent_sec.verify_human_approval_gate()["gate_enforced"]


def test_rupee_exposure_and_insurer_pack():
    fix.apply(0)
    results0, ev0, _ = pipeline.scan()
    exp0 = risk.estimate_rupee_exposure(results0)
    assert exp0["total_exposure_inr"] > 0

    fix.apply(3)
    results3, ev3, _ = pipeline.scan()
    exp3 = risk.estimate_rupee_exposure(results3)
    assert exp3["total_exposure_inr"] == 0

    md = report.markdown(results3, ev3, fix.bypass(), exp3, agent_sec.run_suite(), risk.proof_metrics(results3))
    assert "Enterprise Attack-Path & Verification Report" in md
    pack = json.loads(report.evidence_pack_json(results3, ev3))
    assert pack["hash_chain_verified"] is True


def test_evidence_hash_chain_integrity():
    ok, count = store.verify_chain()
    assert ok is True
    assert count > 0


def test_owner_still_has_access_after_fix():
    fix.apply(3)
    r = httpx.get(
        f"{config.BASE}/accounts/{config.MINE}",
        trust_env=False,
        headers={"Authorization": f"Bearer {config.ATTACKER}"},
    )
    assert r.status_code == 200


def test_security_headers_and_remediation_diffs():
    fix.apply(0)
    h0 = remediation.audit_security_headers()
    assert any(h["status"] == "FAIL" for h in h0)

    fix.apply(3)
    h3 = remediation.audit_security_headers()
    assert all(h["status"] == "PASS" for h in h3)
    diffs = remediation.get_remediation_diffs(3)
    assert len(diffs) == 3
    assert all("+++" in d["diff"] for d in diffs)


def test_self_learning_adaptive_memory():
    learner.reset_memory()
    fix.apply(1)
    fix.bypass()
    profile = learner.get_learned_profile()
    assert len(profile) > 0
    assert any(p["proven_hits"] > 0 and p["adaptive_weight"] > 1.0 for p in profile)
    assert learner.adaptive_boost("/v1/accounts/1002") > 1.0
    assert len(learner.synthesize_mutations()) > 0


def test_sarif_and_release_gate_and_chokepoints():
    fix.apply(0)
    results0, _, g0 = pipeline.scan()
    gate0 = cicd.evaluate_gate(results0, fix.bypass())
    assert gate0["status"] == "BLOCKED"
    assert gate0["passed"] is False
    chokepoints = cicd.blast_radius_chokepoints(g0, results0)
    assert len(chokepoints) > 0 and chokepoints[0]["proven_paths_impacted"] > 0

    sarif = json.loads(cicd.to_sarif(results0))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) > 0

    fix.apply(3)
    results3, _, _ = pipeline.scan()
    gate3 = cicd.evaluate_gate(results3, fix.bypass())
    assert gate3["status"] == "APPROVED"
    assert gate3["passed"] is True


def test_security_hardening_ssrf_and_redaction(monkeypatch):
    monkeypatch.setattr(config, "BASE", "http://169.254.169.254")
    with pytest.raises(PermissionError):
        ingest.load()
    with pytest.raises(PermissionError):
        remediation.audit_security_headers()
    redacted = executor._redact_headers({"authorization": "Bearer secret", "x-api-key": "k123", "X-Safe": "ok"})
    assert redacted["authorization"] == "***REDACTED***"
    assert redacted["x-api-key"] == "***REDACTED***"
    assert redacted["X-Safe"] == "ok"


def test_dashboard_full_demo():
    at = AppTest.from_file(str(config.ROOT / "app.py"), default_timeout=60).run()
    for label in ("Scan", "Approve patch 1", "Approve patch 2", "Approve patch 3"):
        next(b for b in at.button if b.label.startswith(label)).click().run()
        assert not at.exception
    assert at.metric[0].value == "0"
