from __future__ import annotations

from types import SimpleNamespace

from sast_audit.core import Finding
from sast_audit.orchestrator import SASTOrchestrator
from sast_audit.ui.components import get_audit, get_verdicts, set_run, store_result
from sast_audit.ui.evaluation_data import (
    DATASETS, interpretation, load_dataset_comparison, mini_comparison, normalize_comparison,
)
from sast_audit.ui.state import audit_status, build_audit, reports_for


def _finding(tool: str = "Semgrep") -> Finding:
    return Finding(tool=tool, rule_id="demo.sql", message="SQL query", severity="HIGH",
                   path="src/app.py", line=12, cwes=["CWE-89"], confidence="MEDIUM")


def test_audit_status_distinguishes_empty_partial_and_failed_runs():
    assert audit_status("demo", {}) == "demonstration"
    assert audit_status("scan", {"Semgrep": {"status": "success"}, "CodeQL": {"status": "success"}}) == "completed"
    assert audit_status("scan", {"Semgrep": {"status": "success"}, "CodeQL": {"status": "failed"}}) == "partial"
    assert audit_status("scan", {"Semgrep": {"status": "failed"}, "CodeQL": {"status": "failed"}}) == "failed"
    assert audit_status("scan", {"Semgrep": {"status": "unrecognized"}}) == "failed"
    assert audit_status("import", {}) == "completed"


def test_zero_findings_audit_keeps_execution_and_export_metadata():
    audit = build_audit([], mode="scan", label="SCAN", execution={
        "Semgrep": {"tool": "Semgrep", "status": "success", "version": "1.2", "finding_count": 0},
        "CodeQL": {"tool": "CodeQL", "status": "success", "version": "2.3", "finding_count": 0},
    })
    assert audit["status"] == "completed_no_findings"
    assert audit["raw_findings_count"] == 0
    report, markdown = reports_for(audit)
    assert report["audit"]["status"] == "completed_no_findings"
    assert report["execution"]["Semgrep"]["version"] == "1.2"
    assert "Analyse terminée sans constat" not in markdown  # no misleading statement is invented
    assert "Constat(s) normalisés : 0" in markdown


def test_partial_and_failed_audits_keep_findings_errors_and_export():
    execution = {
        "Semgrep": {"tool": "Semgrep", "status": "success", "finding_count": 1},
        "CodeQL": {"tool": "CodeQL", "status": "failed", "finding_count": 0, "error": "timeout"},
    }
    partial = build_audit([_finding()], mode="scan", label="PARTIEL", execution=execution)
    assert partial["status"] == "partial"
    assert len(partial["verdicts"]) == 1
    partial_report, partial_md = reports_for(partial)
    assert partial_report["execution"]["CodeQL"]["error"] == "timeout"
    assert "timeout" in partial_md

    failed = build_audit([], mode="scan", label="ÉCHEC", execution={
        "Semgrep": {"tool": "Semgrep", "status": "failed", "error": "missing"},
        "CodeQL": {"tool": "CodeQL", "status": "failed", "error": "missing"},
    }, warnings=["Aucun analyseur disponible"])
    report, markdown = reports_for(failed)
    assert failed["status"] == "failed"
    assert report["audit"]["status"] == "failed"
    assert "Aucun analyseur disponible" in markdown


def test_new_audit_starts_without_previous_ai_reviews():
    old = build_audit([_finding()], mode="import", label="A")
    old["ai_reviews"]["old-audit-finding"] = {"summary": "old"}
    fresh = build_audit([_finding("CodeQL")], mode="import", label="B")
    report, _ = reports_for(fresh)
    assert fresh["audit_id"] != old["audit_id"]
    assert fresh["ai_reviews"] == {}
    assert "ai_reviews" not in report


def test_pages_share_authoritative_audit_and_reset_reviews_on_new_run():
    ui = SimpleNamespace(session_state={})
    set_run(ui, "IMPORT · TEST", [_finding()],
            {"Semgrep": {"tool": "Semgrep", "status": "imported", "operation": "import", "finding_count": 1}},
            mode="import", raw_reports={"Semgrep": {"results": [{"check_id": "demo.sql"}]}})
    first = get_audit(ui)
    assert first is not None
    assert get_verdicts(ui) is not first["verdicts"]
    assert [v.dedup_id for v in get_verdicts(ui)] == [v.dedup_id for v in first["verdicts"]]
    assert first["raw_reports"]["Semgrep"]["results"][0]["check_id"] == "demo.sql"
    first["ai_reviews"]["previous"] = {"summary": "ancienne revue"}

    second_result = SASTOrchestrator().run([_finding("CodeQL")], execution={
        "CodeQL": {"tool": "CodeQL", "status": "success", "finding_count": 1},
    })
    store_result(ui, second_result, mode="scan", label="NOUVEL AUDIT")
    second = get_audit(ui)
    assert second["audit_id"] != first["audit_id"]
    assert second["ai_reviews"] == {}
    assert all(v.finding.tool == "CodeQL" for v in get_verdicts(ui))


def test_json_and_markdown_report_exports_use_same_arbitrated_verdict():
    audit = build_audit([_finding()], mode="import", label="IMPORT", execution={
        "Semgrep": {"tool": "Semgrep", "status": "imported", "finding_count": 1},
    })
    report, markdown = reports_for(audit)
    assert report["audit"]["normalized_findings_count"] == 1
    assert len(report["findings"]) == 1
    assert report["findings"][0]["severity"] == audit["verdicts"][0].severity
    assert "SQL query" in markdown
    assert audit["verdicts"][0].confidence_rationale.replace(".", r"\.") in markdown
    assert "Semgrep" in markdown


def test_evaluation_normalization_and_interpretation_use_supplied_metrics():
    imported = normalize_comparison({"configurations": {
        "Semgrep": {"TP": 2, "FP": 1, "TN": 4, "FN": 3, "precision": .66, "recall": .4, "f1": .5},
        "CodeQL": {"TP": 1, "FP": 0, "TN": 5, "FN": 4, "precision": 1, "recall": .2, "f1": .33},
        "Fusion": {"TP": 3, "FP": 2, "TN": 3, "FN": 2, "precision": .6, "recall": .6, "f1": .6},
    }})
    statements = interpretation(imported["configurations"])
    assert any("précision -6.0%" in item and "rappel +20.0%" in item and "+1 faux positif" in item for item in statements)
    assert any("Face à CodeQL" in item and "F1-score" in item for item in statements)
    assert any("faux positifs" in item for item in statements)


def test_mini_evaluation_preserves_simulated_and_real_provenance():
    simulated, sim_provenance = mini_comparison(False)
    real, real_provenance = mini_comparison(True)
    assert simulated["configurations"]["Fusion"]["cases"] == 2
    assert sim_provenance["classification"] == "SIMULATED_FIXTURE_EVALUATION"
    assert real["configurations"]["Fusion"]["cases"] == 2
    assert real_provenance["classification"] == "REAL_SCANNER_EXECUTION_ON_TWO_CASE_FIXTURE"


def test_missing_evaluation_files_and_invalid_imports_are_clear(tmp_path, monkeypatch):
    missing = tmp_path / "not-present.json"
    monkeypatch.setitem(DATASETS["OWASP Benchmark"], "comparison", missing)
    monkeypatch.setitem(DATASETS["OWASP Benchmark"], "published", missing)
    comparison, source = load_dataset_comparison("OWASP Benchmark")
    assert comparison is None
    assert source.endswith("not-present.json")

    import pytest
    with pytest.raises(ValueError, match="configuration"):
        normalize_comparison({"configurations": {"Semgrep": None}})
    with pytest.raises(ValueError, match="incompatible"):
        normalize_comparison({"title": "no metrics"})


def test_evaluation_uses_published_summary_without_local_build(tmp_path, monkeypatch):
    monkeypatch.setitem(DATASETS["OWASP Benchmark"], "comparison", tmp_path / "missing.json")
    comparison, source = load_dataset_comparison("OWASP Benchmark")
    assert comparison["provenance"]["classification"] == "HISTORICAL_DOCUMENTED_SUMMARY"
    assert comparison["configurations"]["Fusion"]["TP"] == 147
    assert source.endswith("owasp-python.json")
