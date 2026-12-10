"""Rebuild the documented, simulated two-case SAST fixture evaluation."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "reproducible-evaluation"


def run_cli(*arguments: str) -> None:
    subprocess.run([sys.executable, "-m", "sast_audit.cli", *arguments], cwd=ROOT, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=EXAMPLE / "results",
                        help="Dossier de sortie (par défaut: examples/reproducible-evaluation/results)")
    args = parser.parse_args()
    output = args.out.resolve()
    raw = EXAMPLE / "raw"
    expected = EXAMPLE / "expectedresults-mini.csv"
    root = EXAMPLE
    semgrep_json = raw / "semgrep.fixture.json"
    codeql_sarif = raw / "codeql.fixture.sarif"

    run_cli("analyze", "--semgrep-json", str(semgrep_json), "--source-root", str(root),
            "--out", str(output / "semgrep"))
    run_cli("analyze", "--codeql-sarif", str(codeql_sarif), "--source-root", str(root),
            "--out", str(output / "codeql"))
    run_cli("analyze", "--semgrep-json", str(semgrep_json), "--codeql-sarif", str(codeql_sarif),
            "--source-root", str(root), "--out", str(output / "fusion"))
    run_cli("evaluate", "--report", str(output / "fusion" / "report.json"), "--dataset", "benchmark",
            "--expected-csv", str(expected), "--out", str(output / "fusion" / "metrics.json"))

    metrics_path = output / "fusion" / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    metrics["provenance"] = {
        "classification": "SIMULATED_FIXTURE_EVALUATION",
        "real_semgrep_execution": False,
        "real_codeql_execution": False,
        "scanner_outputs": "Hand-authored Semgrep-shaped JSON and CodeQL-shaped SARIF fixtures.",
        "dataset_scope": "Two local illustrative Python cases; not OWASP Benchmark or Juliet corpus results.",
        "scanner_configuration": "semgrep-rules.yml is included as a rule example but did not generate the committed fixtures.",
    }
    metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Fixture evaluation and explicit provenance written under {output}")


if __name__ == "__main__":
    main()
