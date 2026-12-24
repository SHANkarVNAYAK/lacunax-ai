"""CI/CD Release Gate CLI: exits 0 if zero PROVEN paths & 0 bypasses, exits 1 to block merge/deploy."""
import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lacunax import cicd, fix, pipeline


def main():
    parser = argparse.ArgumentParser(description="LACUNAX AI CI/CD Security Release Gate")
    parser.add_argument("--sarif-out", default="", help="Optional path to write SARIF 2.1.0 JSON")
    args = parser.parse_args()

    results, _, _ = pipeline.scan()
    bypass = fix.bypass()
    gate = cicd.evaluate_gate(results, bypass)

    if args.sarif_out:
        pathlib.Path(args.sarif_out).write_text(cicd.to_sarif(results))
        print(f"SARIF 2.1.0 written to {args.sarif_out}")

    print(f"CI/CD RELEASE GATE: {gate['status']} — {gate['reason']}")
    sys.exit(0 if gate["passed"] else 1)


if __name__ == "__main__":
    main()
