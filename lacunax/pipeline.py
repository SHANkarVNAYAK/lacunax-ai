"""End-to-end LACUNAX AI scan, proof, fix, and verification pipeline."""
import time
import uuid
from . import config, ingest, semantic, hypothesis, executor, store, risk, fix, report, learner


def scan():
    run_id = uuid.uuid4().hex[:8]
    t0 = time.perf_counter()
    steps, graph, chains = hypothesis.build(semantic.tag(ingest.load()))
    ev = {}
    for name, s in steps.items():
        ev[name] = executor.run(s["method"], s["url"], s["body"])
        ev[name]["sha256"] = store.save(run_id, ev[name])

    results = []
    for c in chains:
        labels = [ev[n]["label"] for n in c]
        label = (
            "DISPROVEN"
            if "DISPROVEN" in labels
            else "PROVEN"
            if set(labels) == {"PROVEN"}
            else "INFERRED"
        )
        results.append({
            "path": " -> ".join(c),
            "label": label,
            "risk": risk.rank(label, [steps[n] for n in c]),
            "owasp": steps[c[-1]].get("owasp_api", ""),
            "dpdp": steps[c[-1]].get("dpdp_category", ""),
        })

    sorted_results = sorted(results, key=lambda r: -r["risk"])
    learner.record_outcomes({r["path"]: r["label"] for r in sorted_results})
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    store.save_run(
        run_id,
        fix.current_level(),
        proven(sorted_results),
        sum(r["label"] == "INFERRED" for r in sorted_results),
        sum(r["label"] == "DISPROVEN" for r in sorted_results),
        duration_ms,
    )
    return sorted_results, ev, graph


def proven(results):
    return sum(r["label"] == "PROVEN" for r in results)


def main():
    """Terminal demo: scan, then approve each patch and retest."""
    fix.apply(0)
    results, ev, _ = scan()
    for r in results:
        print(f'{r["risk"]:>3}  {r["label"]:<10} {r["path"]}')
    bypass = None
    for level in (1, 2, 3):
        if input(f"Approve patch {level}? [y/N] ").lower() != "y":
            break
        fix.apply(level)
        results, ev, _ = scan()
        bypass = fix.bypass()
        blocked = sum(1 for v in bypass.values() if v == "DISPROVEN")
        print(f"Proven paths left: {proven(results)} | bypass blocked: {blocked}/{len(bypass)}")
    (config.ROOT / "report.md").write_text(report.markdown(results, ev, bypass))


if __name__ == "__main__":
    main()
