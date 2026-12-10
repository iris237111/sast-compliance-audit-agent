from __future__ import annotations

import json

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
