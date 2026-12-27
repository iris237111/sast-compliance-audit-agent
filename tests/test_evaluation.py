from __future__ import annotations

import csv
import json

import pytest

from sast_audit.evaluation import (
    _metric_counts, comparison_markdown, evaluate, evaluate_benchmark, evaluate_juliet, evaluate_comparison, format_precision,
)


def test_metric_definitions_include_detection_and_false_positive_rates():
    result = _metric_counts([(True, True, "CWE-89"), (True, False, "CWE-78"),
                             (False, True, "CWE-89"), (False, False, "CWE-79")])
    assert (result["TP"], result["FP"], result["TN"], result["FN"]) == (1, 1, 1, 1)
    assert result["precision"] == result["recall"] == result["f1"] == 0.5
    assert result["detection_rate"] == 0.5
    assert result["false_positive_rate"] == 0.5


def test_empty_dataset_metrics_are_zero_not_division_error():
    result = _metric_counts([])
    assert result["cases"] == 0
    assert result["precision"] == result["recall"] == result["f1"] == 0
    assert result["false_positive_rate"] == 0


def test_undefined_precision_is_displayed_as_na():
    result = _metric_counts([(True, False, "CWE-89"), (False, False, "CWE-89")])
    assert result["precision"] == 0
    assert result["precision_defined"] is False
    assert format_precision(result) == "N/A"
    assert format_precision({"TP": 0, "FP": 2, "precision": 0}) == "0.00%"


def test_published_summaries_have_consistent_counts():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "examples" / "published-results"
    for filename, cases in (("owasp-python.json", 1230), ("juliet-java.json", 766)):
        summary = json.loads((root / filename).read_text(encoding="utf-8"))
        assert summary["provenance"]["classification"] == "HISTORICAL_DOCUMENTED_SUMMARY"
        for metrics in summary["configurations"].values():
            assert sum(metrics[key] for key in ("TP", "FP", "TN", "FN")) == cases
            assert metrics["cases"] == cases
    juliet = json.loads((root / "juliet-java.json").read_text(encoding="utf-8"))
    assert format_precision(juliet["configurations"]["CodeQL"]) == "N/A"


def test_benchmark_duplicate_alerts_count_once_per_case(tmp_path):
    csv_path = tmp_path / "expected.csv"
    csv_path.write_text(
        "# test name,category,real vulnerability,CWE\n"
        "BenchmarkTest001,sql,true,CWE-89\n"
        "BenchmarkTest002,cmd,true,CWE-78\n"
        "BenchmarkTest003,sql,false,CWE-89\n",
        encoding="utf-8",
    )
    report = {"findings": [
        {"finding": {"path": "BenchmarkTest001.py", "cwes": ["CWE-89"]}},
        {"finding": {"path": "BenchmarkTest001.py", "cwes": ["CWE-89"]}},
        {"finding": {"path": "BenchmarkTest003.py", "cwes": ["CWE-89"]}},
    ]}
    result = evaluate_benchmark(report, csv_path)
    assert result["cases"] == 3
    assert (result["TP"], result["FP"], result["TN"], result["FN"]) == (1, 1, 0, 1)


def test_benchmark_requires_ground_truth_rows(tmp_path):
    csv_path = tmp_path / "expected.csv"
    csv_path.write_text("not the expected-results format\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Aucun cas OWASP Benchmark"):
        evaluate_benchmark({"findings": []}, csv_path)


def test_evaluate_rejects_raw_or_malformed_report(tmp_path):
    report = tmp_path / "raw.json"
    report.write_text('{"results": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="report.json normalisé"):
        evaluate(report, "benchmark", tmp_path / "expected.csv")


def test_juliet_mixed_file_scores_bad_and_good_methods_separately(tmp_path):
    source = tmp_path / "testcases" / "CWE89_SQL__Example.java"
    source.parent.mkdir()
    source.write_text(
        "public class CWE89_SQL__Example {\n"
        "  public void bad() {\n    execute(userInput);\n  }\n"
        "  public void good1() {\n    executePrepared(userInput);\n  }\n"
        "}\n",
        encoding="utf-8",
    )
    report = {"findings": [{"finding": {"path": "testcases/CWE89_SQL__Example.java", "line": 3,
                                            "cwes": ["CWE-89"]}}]}
    result = evaluate_juliet(report, tmp_path / "testcases", "full")
    assert result["cases"] == 2
    assert (result["TP"], result["FP"], result["TN"], result["FN"]) == (1, 0, 1, 0)
    assert result["positive_units"] == result["negative_units"] == 1


def test_juliet_excludes_generated_build_directories(tmp_path):
    generated = tmp_path / "antbuild" / "CWE89_SQL__Generated_bad.java"
    generated.parent.mkdir()
    generated.write_text("public class Generated { public void bad() {} }", encoding="utf-8")
    with pytest.raises(ValueError, match="Aucun scénario Juliet"):
        evaluate_juliet({"findings": []}, tmp_path, "full")


def test_comparison_report_keeps_three_configurations_and_delta(tmp_path):
    csv_path = tmp_path / "expected.csv"
    csv_path.write_text("# test name,category,real vulnerability,CWE\nBenchmarkTest1,sql,true,CWE-89\nBenchmarkTest2,sql,false,CWE-89\n", encoding="utf-8")
    semgrep = {"findings": [{"finding": {"path": "BenchmarkTest1.py", "cwes": ["CWE-89"]}}]}
    codeql = {"findings": []}
    fusion = {"findings": semgrep["findings"]}
    result = evaluate_comparison(semgrep, codeql, fusion, "benchmark", expected_csv=csv_path)
    assert set(result["configurations"]) == {"Semgrep", "CodeQL", "Fusion"}
    assert result["configurations"]["Semgrep"]["TP"] == 1
    assert result["configurations"]["Fusion"]["FN"] == 0
    assert result["comparison"]["fusion_f1_delta_vs_semgrep"] == 0
    markdown = comparison_markdown(result)
    assert "| Semgrep | 2 |" in markdown
    assert "Résultats par CWE" in markdown
