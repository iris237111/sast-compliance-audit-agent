from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

from sast_audit.analyzers import AnalyzerExecution, AnalyzerLauncherAgent


def test_missing_tool_and_invalid_paths_are_explicit_failures(tmp_path):
    missing = AnalyzerLauncherAgent(semgrep_executable="does-not-exist-sast").run_semgrep(tmp_path)
    invalid = AnalyzerLauncherAgent().run_semgrep(tmp_path / "missing")
    assert missing.status == "failed" and "absent" in missing.error
    assert invalid.status == "failed" and "introuvable" in invalid.error


def test_timeout_must_be_positive():
    import pytest
    with pytest.raises(ValueError, match="supérieur à zéro"):
        AnalyzerLauncherAgent(timeout=0)


def test_semgrep_scan_uses_argument_array_timeout_and_sanitized_env(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    calls = []
    monkeypatch.setenv("GEMINI_API_KEY", "must-not-reach-scanner")
    monkeypatch.setattr("sast_audit.analyzers._resolve_executable", lambda name: "semgrep.exe")
    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if command[-1] == "--version":
            return SimpleNamespace(returncode=0, stdout="Semgrep 1.2.3", stderr="")
        return SimpleNamespace(returncode=0, stdout='{"results":[]}', stderr="")
    monkeypatch.setattr("sast_audit.analyzers.subprocess.run", fake_run)
    result = AnalyzerLauncherAgent(timeout=17).run_semgrep(source, "auto")
    assert result.status == "success"
    assert result.findings == []
    assert calls[-1][0][1:4] == ["scan", "--json", "--config"]
    assert calls[-1][1]["timeout"] == 17
    assert calls[-1][1]["shell"] is False
    assert "GEMINI_API_KEY" not in calls[-1][1]["env"]
    assert result.to_dict()["commands"] == [result.command]


def test_timeout_is_reported_and_does_not_look_like_zero_findings(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    monkeypatch.setattr("sast_audit.analyzers._resolve_executable", lambda name: "semgrep.exe")
    def fake_run(command, **kwargs):
        if command[-1] == "--version":
            return SimpleNamespace(returncode=0, stdout="Semgrep 1.2.3", stderr="")
        raise subprocess.TimeoutExpired(command, 1)
    monkeypatch.setattr("sast_audit.analyzers.subprocess.run", fake_run)
    result = AnalyzerLauncherAgent(timeout=1).run_semgrep(source)
    assert result.status == "failed"
    assert "Délai dépassé" in result.error
    assert result.to_dict()["finding_count"] == 0
    assert result.to_dict()["status"] != "success"


def test_malformed_semgrep_output_is_failure(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    monkeypatch.setattr("sast_audit.analyzers._resolve_executable", lambda name: "semgrep.exe")
    monkeypatch.setattr("sast_audit.analyzers.subprocess.run", lambda command, **kwargs:
                        SimpleNamespace(returncode=0, stdout="not-json", stderr="") if command[-1] != "--version"
                        else SimpleNamespace(returncode=0, stdout="Semgrep 1.2.3", stderr=""))
    result = AnalyzerLauncherAgent().run_semgrep(source)
    assert result.status == "failed"
    assert "Sortie Semgrep invalide" in result.error


def test_parallel_run_executes_both_and_reports_each_status(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    def semgrep(_source, _config):
        return AnalyzerExecution("Semgrep", "success")
    def codeql(_source, _db, _language, _mode, _queries):
        return AnalyzerExecution("CodeQL", "failed")
    agent = AnalyzerLauncherAgent()
    monkeypatch.setattr(agent, "run_semgrep", semgrep)
    monkeypatch.setattr(agent, "run_codeql_source", codeql)
    result = agent.run_parallel(source, codeql_database=tmp_path / "db", codeql_language="python")
    assert result["semgrep"].status == "success"
    assert result["codeql"].status == "failed"


def test_existing_codeql_database_can_run_in_parallel_with_semgrep(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    database = tmp_path / "db"
    database.mkdir()
    def semgrep(_source, _config):
        return AnalyzerExecution("Semgrep", "success")
    def codeql(_db, _queries, _sarif_out, _source_root):
        return AnalyzerExecution("CodeQL", "success")
    agent = AnalyzerLauncherAgent()
    monkeypatch.setattr(agent, "run_semgrep", semgrep)
    monkeypatch.setattr(agent, "run_codeql_database", codeql)
    results = agent.run_parallel_with_database(source, database)
    assert results["semgrep"].status == results["codeql"].status == "success"


def test_import_status_distinguishes_empty_valid_report_from_malformed():
    agent = AnalyzerLauncherAgent()
    valid = agent.import_semgrep({"results": []})
    invalid = agent.import_semgrep({"results": "bad"})
    assert valid.status == "imported"
    assert invalid.status == "failed"
