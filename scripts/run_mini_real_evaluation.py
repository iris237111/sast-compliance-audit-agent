"""Run real Semgrep and CodeQL scans on the tiny checked-in evaluation dataset."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "reproducible-evaluation"
DEFAULT_SEMGREP = ROOT / ".venv" / "Scripts" / "semgrep.exe"
DEFAULT_CODEQL = ROOT / "data" / "codeql" / "codeql" / "codeql.exe"


def run(command: list[str], *, cwd: Path = ROOT) -> None:
    print("+", subprocess.list2cmdline(command))
    subprocess.run(command, cwd=cwd, check=True)


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _replace_paths(value: Any, replacements: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        for source, destination in replacements:
            value = value.replace(source, destination)
        return value
    if isinstance(value, list):
        return [_replace_paths(item, replacements) for item in value]
    if isinstance(value, dict):
        return {key: _replace_paths(item, replacements) for key, item in value.items()}
    return value


def _portable_command(command: list[str], database: Path, report: Path) -> list[str]:
    replacements = [(str(database), "build/<unique-mini-codeql-db>"),
                    (database.as_posix(), "build/<unique-mini-codeql-db>"),
                    (str(report), "build/<unique-mini-codeql-report>"),
                    (report.as_posix(), "build/<unique-mini-codeql-report>"),
                    (str(ROOT), "."), (ROOT.as_posix(), ".")]
    return [_replace_paths(part, replacements) for part in command]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semgrep", default=str(DEFAULT_SEMGREP if DEFAULT_SEMGREP.is_file() else "semgrep"))
    parser.add_argument("--codeql", default=str(DEFAULT_CODEQL if DEFAULT_CODEQL.is_file() else "codeql"))
    parser.add_argument("--out", type=Path, default=EXAMPLE / "results" / "real")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    output = args.out.resolve()
    raw_dir = output / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    semgrep_raw = raw_dir / "semgrep.json"
    codeql_raw = raw_dir / "codeql.sarif"
    dataset = EXAMPLE / "dataset"
    config = EXAMPLE / "semgrep-rules.yml"

    semgrep_version = subprocess.run([args.semgrep, "--version"], cwd=ROOT, check=True,
                                     capture_output=True, text=True).stdout.strip()
    codeql_version = subprocess.run([args.codeql, "version"], cwd=ROOT, check=True,
                                    capture_output=True, text=True).stdout.strip().splitlines()[0]
    semgrep_command = [args.semgrep, "scan", "--config", "semgrep-rules.yml", "--json", "--output",
                       "results/real/raw/semgrep.json", "dataset"]
    run(semgrep_command, cwd=EXAMPLE)

    database = ROOT / "build" / f"mini-codeql-db-{uuid.uuid4().hex[:12]}"
    codeql_report = ROOT / "build" / f"mini-codeql-report-{uuid.uuid4().hex[:12]}"
    codeql_command = [sys.executable, "-m", "sast_audit.cli", "analyze",
                      "--codeql-source-root", str(dataset), "--codeql-language", "python",
                      "--codeql-build-mode", "none", "--codeql-db-out", str(database),
                      "--codeql-cli", args.codeql, "--codeql-sarif-out", str(codeql_raw),
                      "--timeout", str(args.timeout), "--out", str(codeql_report)]
    run(codeql_command)

    # Keep authentic scanner data, but remove machine-specific absolute paths before archiving it.
    codeql_replacements = [
        (str(database), "build/<unique-mini-codeql-db>"),
        (database.as_posix(), "build/<unique-mini-codeql-db>"),
        (f"file:///{quote((ROOT / 'data' / 'codeql').as_posix(), safe='/:')}", "file:///CODEQL_INSTALL"),
        (f"file:///{quote(ROOT.as_posix(), safe='/:')}", "file:///workspace"),
        (f"file:///{ROOT.as_posix()}", "file:///workspace"),
        (str(ROOT), "."), (ROOT.as_posix(), "."),
    ]
    codeql_data = _replace_paths(read_json(codeql_raw), codeql_replacements)
    codeql_raw.write_text(json.dumps(codeql_data, ensure_ascii=False, separators=(",", ":")) + "\n",
                          encoding="utf-8")

    run([sys.executable, "-m", "sast_audit.cli", "analyze", "--semgrep-json", str(semgrep_raw),
         "--source-root", str(EXAMPLE), "--out", str(output / "semgrep")])
    run([sys.executable, "-m", "sast_audit.cli", "analyze", "--codeql-sarif", str(codeql_raw),
         "--source-root", str(dataset), "--out", str(output / "codeql")])
    run([sys.executable, "-m", "sast_audit.cli", "analyze", "--semgrep-json", str(semgrep_raw),
         "--codeql-sarif", str(codeql_raw), "--source-root", str(EXAMPLE),
         "--out", str(output / "fusion")])
    metrics_path = output / "fusion" / "metrics.json"
    run([sys.executable, "-m", "sast_audit.cli", "evaluate", "--report",
         str(output / "fusion" / "report.json"), "--dataset", "benchmark",
         "--expected-csv", str(EXAMPLE / "expectedresults-mini.csv"), "--out", str(metrics_path)])

    semgrep_data = read_json(semgrep_raw)
    semgrep_findings = len(semgrep_data.get("results", []))
    codeql_findings = sum(len(run_record.get("results", []))
                          for run_record in codeql_data.get("runs", []) if isinstance(run_record, dict))
    execution = {
        "classification": "REAL_SCANNER_EXECUTION_ON_TWO_CASE_FIXTURE",
        "dataset_scope": "Two checked-in Python cases; not the full OWASP Benchmark or Juliet corpus.",
        "semgrep": {"version": semgrep_version, "status": "success", "finding_count": semgrep_findings,
                    "command": _portable_command(semgrep_command, database, codeql_report)},
        "codeql": {"version": codeql_version, "status": "success", "finding_count": codeql_findings,
                   "command": _portable_command(codeql_command, database, codeql_report)},
        "fixture_evaluation": "Metrics score only these two local expected labels and must not be generalized.",
    }
    (output / "scanner-execution.json").write_text(
        json.dumps(execution, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    metrics = read_json(metrics_path)
    metrics["provenance"] = execution
    metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Real scanner outputs and scoped evaluation written under {output}")


if __name__ == "__main__":
    main()
