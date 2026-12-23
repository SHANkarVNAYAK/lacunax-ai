"""Interactive or automated (--auto) full CLI demonstration of LACUNAX AI."""
import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lacunax import agent_sec, config, fix, pipeline, remediation, report, risk, store


def main():
    parser = argparse.ArgumentParser(description="LACUNAX AI full lifecycle demo")
    parser.add_argument("--auto", action="store_true", help="Run all patch levels non-interactively")
    args = parser.parse_args()

    print("=== LACUNAX AI: Baseline Scan (Patch 0) ===")
    fix.apply(0)
    results, ev, _ = pipeline.scan()
    print(f"Proven attack paths: {pipeline.proven(results)} | Exposure: INR {risk.estimate_rupee_exposure(results)['total_exposure_inr']:,}")

    for level in (1, 2, 3):
        if not args.auto:
            ans = input(f"\nApprove Patch {level} ({fix.PATCH_DESCRIPTIONS[level]})? [y/N] ")
            if ans.strip().lower() != "y":
                break
        fix.apply(level)
        results, ev, _ = pipeline.scan()
        bypass = fix.bypass()
        blocked = sum(1 for v in bypass.values() if v == "DISPROVEN")
        exp = risk.estimate_rupee_exposure(results)["total_exposure_inr"]
        print(f"Patch {level} -> Proven paths: {pipeline.proven(results)} | Bypass blocked: {blocked}/{len(bypass)} | Exposure: INR {exp:,}")

    agent_res = agent_sec.run_suite()
    headers = remediation.audit_security_headers()
    chain_ok, total = store.verify_chain()
    print(f"\nAudit Hash Chain: {'VERIFIED' if chain_ok else 'BROKEN'} ({total} records)")
    (config.ROOT / "report.md").write_text(
        report.markdown(results, ev, fix.bypass(), risk.estimate_rupee_exposure(results), agent_res, risk.proof_metrics(results), headers)
    )
    print(f"Evidence report written to {config.ROOT / 'report.md'}")


if __name__ == "__main__":
    main()
