"""CI/CD Release Gate, SARIF 2.1.0 Export, and NetworkX Blast-Radius Chokepoint Analysis."""
import json
import networkx as nx


def blast_radius_chokepoints(graph: nx.DiGraph, results: list[dict]) -> list[dict]:
    """Identify which single endpoints sit on the most PROVEN attack paths (highest remediation ROI)."""
    proven_paths = [r["path"].split(" -> ") for r in results if r["label"] == "PROVEN"]
    centrality = nx.betweenness_centrality(graph) if len(graph) > 0 else {}
    chokepoints = []
    for node in graph.nodes:
        hits = sum(1 for p in proven_paths if node in p)
        if hits > 0 or len(proven_paths) == 0:
            chokepoints.append({
                "endpoint": node,
                "proven_paths_impacted": hits,
                "centrality": round(centrality.get(node, 0.0), 3),
                "priority": "CRITICAL" if hits >= 3 else "HIGH" if hits >= 1 else "CLEAN",
            })
    return sorted(chokepoints, key=lambda x: (-x["proven_paths_impacted"], -x["centrality"]))


def evaluate_gate(results: list[dict], bypass: dict | None = None) -> dict:
    """Evaluate whether the build/deployment passes the security release gate."""
    proven_count = sum(1 for r in results if r["label"] == "PROVEN")
    bypass_found = sum(1 for v in (bypass or {}).values() if v == "PROVEN")
    passed = proven_count == 0 and bypass_found == 0
    return {
        "status": "APPROVED" if passed else "BLOCKED",
        "passed": passed,
        "proven_paths": proven_count,
        "bypass_found": bypass_found,
        "reason": (
            "Zero proven attack paths and 100% adversarial bypasses blocked."
            if passed
            else f"Blocked: {proven_count} proven attack path(s) and {bypass_found} bypass(es) remain."
        ),
    }


def to_sarif(results: list[dict]) -> str:
    """Export PROVEN/INFERRED findings as GitHub Code Scanning SARIF 2.1.0 JSON."""
    sarif_results = []
    for idx, r in enumerate(results, start=1):
        if r["label"] == "DISPROVEN":
            continue
        level = "error" if r["label"] == "PROVEN" else "warning"
        sarif_results.append({
            "ruleId": f"LACUNAX-{idx:03d}",
            "level": level,
            "message": {
                "text": (
                    f"[{r['label']}] Risk {r['risk']}/100 | {r.get('owasp', 'API1:2023')} | "
                    f"Attack Path: {r['path']}"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r["path"].split(" -> ")[-1]},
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
                    "name": "LACUNAX AI",
                    "version": "2.0.0",
                    "informationUri": "https://github.com/SHANkarVNAYAK/lacunax-ai",
                }
            },
            "results": sarif_results,
        }],
    }
    return json.dumps(sarif, indent=2)
