from sast_audit.core import Finding
from sast_audit.orchestrator import SASTOrchestrator
from sast_audit.analyzers import AnalyzerExecution


def test_full_pipeline_has_explicit_agents_and_report_output():
    findings = [
        Finding("Semgrep", "sql-a", "SQL input flow", "HIGH", "src/app.py", 20, ["CWE-89"], "MEDIUM"),
        Finding("CodeQL", "sql-b", "SQL input flow", "CRITICAL", "src/app.py", 20, ["CWE-89"], "HIGH"),
    ]
    execution = {"Semgrep": {"status": "success", "version": "test"},
                 "CodeQL": {"status": "success", "version": "test"}}
    result = SASTOrchestrator().run(findings, execution=execution)
    assert [stage.agent for stage in result.stages] == [
        "Lanceur-Analyseurs", "Déduplicateur", "Évaluateur-Sévérité", "Rédacteur-ASVS"
    ]
    assert len(result.groups) == len(result.verdicts) == 1
    assert result.verdicts[0].severity == "CRITICAL"
    assert result.report["execution"]["CodeQL"]["version"] == "test"
    assert result.report["orchestration"][1]["status"] == "success"
    assert "## Exécution des analyseurs" in result.markdown


def test_pipeline_handles_no_findings_without_claiming_compliance():
    result = SASTOrchestrator().run([])
    assert result.verdicts == []
    assert result.report["summary"]["high"] == 0
    assert "ne constitue pas une preuve" in result.markdown


def test_run_source_connects_launcher_to_all_downstream_agents(monkeypatch, tmp_path):
    def fake_parallel(self, source, **kwargs):
        return {
            "semgrep": AnalyzerExecution("Semgrep", "success", version="test-semgrep",
                                         findings=[Finding("Semgrep", "sql", "unsafe SQL", "HIGH",
                                                           "src/a.py", 5, ["CWE-89"]) ]),
            "codeql": AnalyzerExecution("CodeQL", "failed", version="test-codeql",
                                         error="simulated failure"),
        }
    monkeypatch.setattr("sast_audit.analyzers.AnalyzerLauncherAgent.run_parallel", fake_parallel)
    result = SASTOrchestrator().run_source(str(tmp_path), codeql_database=str(tmp_path / "db"),
                                           codeql_language="python")
    assert len(result.verdicts) == 1
    assert result.report["execution"]["CodeQL"]["status"] == "failed"
    assert "simulated failure" in result.markdown
