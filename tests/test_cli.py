from __future__ import annotations

import json
from pathlib import Path

import pytest

from sast_audit import cli


def test_demo_cli_writes_json_markdown_and_agent_stages(monkeypatch, tmp_path, capsys):
    output = tmp_path / "demo"
    monkeypatch.setattr("sys.argv", ["sast-audit", "demo", "--out", str(output)])
    cli.main()
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert len(report["findings"]) == 2
    assert [stage["agent"] for stage in report["orchestration"]] == [
        "Lanceur-Analyseurs", "Déduplicateur", "Évaluateur-Sévérité", "Rédacteur-ASVS"
    ]
    assert "ASVS" in markdown
    assert "Rapports écrits" in capsys.readouterr().out


def test_compare_cli_writes_machine_and_human_reports(monkeypatch, tmp_path):
    def write(path, report):
        path.write_text(json.dumps(report), encoding="utf-8")
        return path
    semgrep_path = write(tmp_path / "semgrep.json", {"findings": []})
    codeql_path = write(tmp_path / "codeql.json", {"findings": []})
    fusion_path = write(tmp_path / "fusion.json", {"findings": []})
    csv_path = tmp_path / "expected.csv"
    csv_path.write_text("# test name,category,real vulnerability,cwe\nBenchmarkTest1,x,true,89\nBenchmarkTest2,x,false,89\n", encoding="utf-8")
    out = tmp_path / "comparison.json"
    monkeypatch.setattr("sys.argv", ["sast-audit", "compare", "--semgrep-report", str(semgrep_path),
                                      "--codeql-report", str(codeql_path), "--fusion-report", str(fusion_path),
                                      "--dataset", "benchmark", "--expected-csv", str(csv_path),
                                      "--out", str(out)])
    cli.main()
    assert json.loads(out.read_text(encoding="utf-8"))["configurations"]["Semgrep"]["cases"] == 2
    assert "Résultats globaux" in out.with_suffix(".md").read_text(encoding="utf-8")


def test_compare_rejects_invalid_format(monkeypatch, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["sast-audit", "compare", "--semgrep-report", str(bad),
                                      "--codeql-report", str(bad), "--fusion-report", str(bad),
                                      "--dataset", "benchmark"])
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 2


def test_readme_analyze_command_imports_raw_semgrep_and_codeql_and_fuses_them(monkeypatch, tmp_path, capsys):
    fixtures = Path(__file__).parent / "fixtures"
    output = tmp_path / "build" / "benchmark"
    source_root = tmp_path / "checkout"
    source_root.mkdir()
    # Same option sequence as the README analyze command, with --source-root for path normalization.
    monkeypatch.setattr("sys.argv", [
        "python", "analyze",
        "--semgrep-json", str(fixtures / "raw_semgrep.json"),
        "--codeql-sarif", str(fixtures / "raw_codeql.sarif"),
        "--source-root", str(source_root), "--out", str(output),
    ])
    cli.main()
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert len(report["findings"]) == 1
    verdict = report["findings"][0]
    assert verdict["severity"] == "HIGH"
    assert verdict["sources"] == ["CodeQL", "Semgrep"]
    assert len(verdict["evidence"]) == 2
    assert all(item["path"] == "src/vulnerable.py" for item in verdict["evidence"])
    assert {item["raw_evidence"].get("rule_id", item["raw_evidence"].get("check_id")) for item in verdict["evidence"]} == {
        "python.lang.security.audit.sql-injection", "py/sql-injection"
    }
    assert "Semgrep: imported" in capsys.readouterr().out


def test_read_report_accepts_normalized_report_but_clear_errors_for_invalid_input(tmp_path):
    normalized = tmp_path / "normalized.json"
    normalized.write_text(json.dumps({"project": "SAST orchestré", "findings": []}), encoding="utf-8")
    assert cli._read_report(normalized, "semgrep")["findings"] == []
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"alerts": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="Format Semgrep invalide"):
        cli._read_report(bad, "semgrep")


def test_cli_reimports_normalized_project_report_without_losing_tool_evidence(monkeypatch, tmp_path):
    from sast_audit.cli import _demo
    from sast_audit.core import arbitrate, report_json
    project_root = tmp_path / "checkout"
    project_root.mkdir()
    normalized = tmp_path / "normalized.json"
    normalized.write_text(json.dumps(report_json(arbitrate(_demo()))), encoding="utf-8")
    output = tmp_path / "reimport"
    monkeypatch.setattr("sys.argv", ["python", "analyze", "--semgrep-json", str(normalized),
                                      "--source-root", str(project_root), "--out", str(output)])
    cli.main()
    result = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert len(result["findings"]) == 2
    evidence_tools = {evidence["tool"] for verdict in result["findings"] for evidence in verdict["evidence"]}
    assert evidence_tools == {"Semgrep", "CodeQL"}


def test_cli_uses_unique_codeql_database_directory_by_default(monkeypatch, tmp_path, capsys):
    from sast_audit.analyzers import AnalyzerExecution, AnalyzerLauncherAgent
    captured = {}
    def fake_source(self, source, database, language, *args, **kwargs):
        captured["database"] = Path(database)
        return AnalyzerExecution("CodeQL", "success")
    monkeypatch.setattr(AnalyzerLauncherAgent, "run_codeql_source", fake_source)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["python", "analyze", "--codeql-source-root", str(tmp_path),
                                      "--codeql-language", "python", "--out", "build/output"])
    cli.main()
    assert captured["database"].parent == Path("build")
    assert captured["database"].name.startswith("codeql-db-")
    assert "CodeQL: success" in capsys.readouterr().out


def test_rebuild_option_is_rejected_when_given_an_existing_database(monkeypatch, tmp_path):
    monkeypatch.setattr("sys.argv", ["python", "analyze", "--codeql-db", str(tmp_path / "db"),
                                      "--rebuild-codeql-db"])
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 2
