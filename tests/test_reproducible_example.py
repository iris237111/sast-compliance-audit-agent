import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "reproducible-evaluation"


def _load(relative: str):
    return json.loads((EXAMPLE / relative).read_text(encoding="utf-8"))


def test_synthetic_fixture_metrics_are_marked_as_simulated():
    metrics = _load("results/fusion/metrics.json")
    assert metrics["provenance"]["classification"] == "SIMULATED_FIXTURE_EVALUATION"
    assert metrics["provenance"]["real_semgrep_execution"] is False
    assert metrics["provenance"]["real_codeql_execution"] is False
    assert metrics["cases"] == 2


def test_real_mini_scan_artifacts_match_the_recorded_results_and_are_portable():
    execution = _load("results/real/scanner-execution.json")
    semgrep = _load("results/real/raw/semgrep.json")
    codeql = _load("results/real/raw/codeql.sarif")
    metrics = _load("results/real/fusion/metrics.json")
    assert execution["classification"] == "REAL_SCANNER_EXECUTION_ON_TWO_CASE_FIXTURE"
    assert execution["semgrep"]["status"] == execution["codeql"]["status"] == "success"
    assert execution["semgrep"]["finding_count"] == len(semgrep["results"]) == 1
    assert execution["codeql"]["finding_count"] == sum(len(run["results"]) for run in codeql["runs"]) == 0
    assert codeql["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert metrics["provenance"]["classification"] == "REAL_SCANNER_EXECUTION_ON_TWO_CASE_FIXTURE"
    assert (metrics["TP"], metrics["FP"], metrics["TN"], metrics["FN"]) == (1, 0, 1, 0)
    assert "Users/PC" not in json.dumps([execution, semgrep, codeql, metrics])
    assert "Users\\\\PC" not in json.dumps([execution, semgrep, codeql, metrics])
