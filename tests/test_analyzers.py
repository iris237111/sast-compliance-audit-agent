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
    monkeypatch.setenv("GROQ_API_KEY", "must-not-reach-scanner-either")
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
    assert "GROQ_API_KEY" not in calls[-1][1]["env"]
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
    def codeql(_source, _db, _language, _mode, _queries, *_args, **_kwargs):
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
    assert "objet JSON" in agent.import_codeql(["not", "an", "object"]).error


def test_importers_accept_raw_semgrep_and_sarif_and_preserve_raw_evidence(tmp_path):
    import json
    fixture_root = Path(__file__).parent / "fixtures"
    source_root = tmp_path / "checkout"
    source_root.mkdir()
    semgrep = json.loads((fixture_root / "raw_semgrep.json").read_text(encoding="utf-8"))
    sarif = json.loads((fixture_root / "raw_codeql.sarif").read_text(encoding="utf-8"))
    agent = AnalyzerLauncherAgent()
    imported_semgrep = agent.import_semgrep(semgrep, source_root)
    imported_codeql = agent.import_codeql(sarif, source_root)
    assert imported_semgrep.status == imported_codeql.status == "imported"
    assert imported_semgrep.findings[0].path == imported_codeql.findings[0].path == "src/vulnerable.py"
    assert imported_semgrep.findings[0].raw_evidence["fingerprint"] == "fixture-semgrep-fingerprint"
    assert imported_codeql.findings[0].raw_evidence["fingerprints"]["sarif:primaryLocationLineHash"] == "fixture-codeql-fingerprint"
    assert imported_codeql.findings[0].cwes == ["CWE-89"]


def test_normalized_project_import_rehydrates_all_original_tool_evidence(tmp_path):
    import json
    from dataclasses import asdict
    from sast_audit.cli import _demo
    from sast_audit.core import report_json
    report = report_json(__import__("sast_audit.core", fromlist=["arbitrate"]).arbitrate(_demo()))
    agent = AnalyzerLauncherAgent()
    semgrep = agent.import_semgrep(report, tmp_path)
    codeql = agent.import_codeql(json.loads(json.dumps(report)), tmp_path)
    assert semgrep.status == codeql.status == "imported"
    assert [(item.tool, item.rule_id) for item in semgrep.findings] == [(item.tool, item.rule_id) for item in codeql.findings]
    expected = [evidence for verdict in report["findings"] for evidence in verdict["evidence"]]
    assert len(semgrep.findings) == len(expected)
    assert semgrep.findings[0].raw_evidence == expected[0]["raw_evidence"]


def test_normalized_import_rejects_malformed_findings_without_silent_drop():
    result = AnalyzerLauncherAgent().import_semgrep({"findings": [{"finding": {"rule_id": "incomplete"}}]})
    assert result.status == "failed"
    assert "tool, rule_id et path" in result.error


def test_codeql_reduces_memory_only_for_the_bundled_examples(monkeypatch, tmp_path):
    agent = AnalyzerLauncherAgent()
    monkeypatch.setattr("sast_audit.analyzers._resolve_executable", lambda name: "codeql.exe")
    monkeypatch.setattr(agent, "_version", lambda *args: "test")
    commands = []

    def analyze(tool, command, **kwargs):
        commands.append(command)
        (tmp_path / "results.sarif").write_text('{"runs":[{"results":[]}]}', encoding="utf-8")
        return AnalyzerExecution(tool, "success")

    monkeypatch.setattr("sast_audit.analyzers._run_process", analyze)
    bundled = Path(__file__).resolve().parents[1] / "examples"
    for source in (bundled, tmp_path / "examples", None):
        run = agent.run_codeql_database(tmp_path, source_root=source, sarif_out=tmp_path / "results.sarif")
        assert run.status == "success"
    assert "--ram=2048" in commands[0] and "--threads=1" in commands[0]
    assert not any(arg.startswith(("--ram=", "--threads=")) for cmd in commands[1:] for arg in cmd)


def test_repeated_codeql_database_scan_is_safe_and_rebuild_is_explicit(monkeypatch, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    database = tmp_path / "database"
    created = []
    agent = AnalyzerLauncherAgent(codeql_executable="codeql.exe")
    monkeypatch.setattr("sast_audit.analyzers._resolve_executable", lambda name: "codeql.exe")
    monkeypatch.setattr(agent, "_version", lambda *_args: "CodeQL 2.test")
    def fake_process(tool, command, **_kwargs):
        if command[1:3] == ["database", "create"]:
            Path(command[3]).mkdir(parents=True)
            created.append(command)
        return AnalyzerExecution(tool, "success", command=command, version="CodeQL 2.test")
    monkeypatch.setattr("sast_audit.analyzers._run_process", fake_process)
    monkeypatch.setattr(agent, "run_codeql_database", lambda *_args, **_kwargs: AnalyzerExecution("CodeQL", "success"))
    first = agent.run_codeql_source(source, database, "python")
    sentinel = database / "keep.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    second = agent.run_codeql_source(source, database, "python")
    assert first.status == "success"
    assert second.status == "failed" and "--rebuild-codeql-db" in second.error
    assert sentinel.read_text(encoding="utf-8") == "preserve"
    rebuilt = agent.run_codeql_source(source, database, "python", rebuild=True)
    assert rebuilt.status == "success"
    assert not sentinel.exists()
    assert len(created) == 2


def test_codeql_rebuild_refuses_to_delete_a_path_inside_source_tree(monkeypatch, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    database = source / ".git"
    database.mkdir()
    result = AnalyzerLauncherAgent().run_codeql_source(source, database, "python", rebuild=True)
    assert result.status == "failed"
    assert "à l'intérieur du dépôt source" in result.error
    assert database.is_dir()
