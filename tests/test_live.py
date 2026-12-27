"""Sources interactives, sans accès au réseau ni aux analyseurs installés."""
from io import BytesIO
import json
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile, ZipInfo
import stat
import subprocess

import pytest

from sast_audit import live, sources
from sast_audit.analyzers import AnalyzerExecution
from sast_audit.core import Finding
from sast_audit.ui.state import build_audit, reports_for


def upload(path, data=b"print(123)"):
    return SimpleNamespace(name=path, size=len(data), getvalue=lambda: data)


def archive(members):
    buf = BytesIO()
    with ZipFile(buf, "w") as z:
        z.comment = b"2" * 40
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


@pytest.mark.parametrize("url", [
    "http://github.com/test/repo", "https://github.com.example.net/org/repo",
    "https://github.com@test.com/org/repo", "https://github.com/org/repo?token=test",
    "https://github.com/org/repo/tree/main/../file", "file:///tmp/dir",
    "https://github.com/a/b/tree/main/%2e%2e",
])
def test_invalid_urls_never_download(monkeypatch, url):
    monkeypatch.setattr(sources, "_download", lambda *args: pytest.fail("URL interdite"))
    with pytest.raises(ValueError):
        sources.from_github(url)


def test_github_scope_and_owner_opt_in(monkeypatch):
    members = {"repo-main/src/test.py": "a=1", "repo-main/other.py": "b=2"}
    calls = []
    def get(repo, ref):
        calls.append((repo, ref))
        return archive(members)
    monkeypatch.setattr(sources, "_download", get)
    url = "https://github.com/classe/repo"
    with pytest.raises(ValueError, match="autorisation"):
        sources.from_github(url + ".git")
    members["repo-main/.prisme-sast"] = "allow-public-audit\n"
    p = sources.from_github(url + "/tree/main/src/")
    assert calls == [("classe/repo", "HEAD"), ("classe/repo", "main")]
    assert p.files == {"test.py": b"a=1"} and p.commit == "2" * 40


def test_no_redirect_and_fixed_host(monkeypatch):
    class Connection:
        def __init__(self, host, timeout):
            assert host == "codeload.github.com" and timeout
        def request(self, method, path, headers):
            assert path == "/classe/repo/zip/HEAD" and "Authorization" not in headers
        def getresponse(self):
            return SimpleNamespace(status=302)
        def close(self):
            pass
    monkeypatch.setattr(sources, "HTTPSConnection", Connection)
    with pytest.raises(ValueError, match="302"):
        sources.from_github("https://github.com/classe/repo")


@pytest.mark.parametrize("name", ["../escape.py", "/root.py", "C:/outside.py", r"..\out.py", "aux.py", "x//y.py"])
def test_unsafe_paths_rejected(name):
    with pytest.raises(ValueError):
        sources.from_zip(archive({name: b"pass"}))
    with pytest.raises(ValueError):
        sources.from_directory([upload(name)])


def test_limits_and_symlinks():
    info = ZipInfo("link.py")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(ValueError):
        sources.from_zip(archive({info: "target.py"}))
    with pytest.raises(ValueError):
        sources.from_zip(b"invalid")
    with pytest.raises(ValueError):
        sources.from_directory([upload("test.py", b"a" * (sources.MAX_FILE + 1))])
    with pytest.raises(ValueError):
        sources.from_directory([upload(f"{i}.py") for i in range(201)])
    with pytest.raises(ValueError):
        sources.from_directory([upload("demo/a.py"), upload("demo/A.py")])
    with pytest.raises(ValueError):
        sources.from_zip(archive({"demo/README.md": b"read me"}))


def test_selection_ignores_configuration_and_environments(tmp_path):
    project = sources.from_directory([upload("demo/sub/app.py"), upload("demo/.env"),
                                      upload("demo/.venv/foo.py"), upload("demo/.semgrep.yml")])
    assert list(project.files) == ["sub/app.py"]
    project.write_to(tmp_path / "work")
    assert (tmp_path / "work/sub/app.py").read_bytes() == b"print(123)"


def test_semgrep_runs_with_fixed_rules_and_no_secrets(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "secret")
    monkeypatch.setenv("WORKOS_API_KEY", "secret")
    monkeypatch.setattr(live, "_resolve_executable", lambda n: "semgrep")
    def run(command, **kwargs):
        assert not kwargs["shell"] and kwargs["timeout"] == 120
        assert "GROQ_API_KEY" not in kwargs["env"] and "WORKOS_API_KEY" not in kwargs["env"]
        assert str(live._RULES) in command and "--metrics=off" in command
        output = {"paths": {"scanned": ["src/test.py"]}, "results": [
            {"check_id": "demo", "path": str(Path(command[-1]) / "test.py"), "start": {"line": 1},
             "extra": {"message": "exemple", "severity": "WARNING", "lines": "privé"}}]}
        kwargs["stdout"].write(json.dumps(output).encode())
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(live.subprocess, "run", run)
    project = sources.Project({"test.py": b"pass"})
    result, warnings = live.scan_project(project, hosted=True)
    assert not warnings and list(result.report["execution"]) == ["Semgrep"]
    assert result.verdicts[0].finding.path == "test.py"
    assert "privé" not in str(result.report) and "prisme-" not in str(result.report)
    assert "CodeQL non exécuté" in result.markdown


def test_no_ghost_success_or_leaked_folder(monkeypatch):
    paths = []
    def timeout(command, **kwargs):
        paths.append(Path(command[-1]))
        raise subprocess.TimeoutExpired(command, 1)
    monkeypatch.setattr(live, "_resolve_executable", lambda n: "semgrep")
    monkeypatch.setattr(live.subprocess, "run", timeout)
    with pytest.raises(ValueError, match="délai"):
        live.scan_project(sources.Project({"x.py": b"pass"}), hosted=True)
    assert paths and not paths[0].exists()
    with live.scan_slot(), pytest.raises(ValueError, match="en cours"), live.scan_slot():
        pytest.fail("Double lancement")


def fake_semgrep(root):
    assert (root / "x.py").is_file()
    finding = Finding("Semgrep", "demo", "Exemple", "MEDIUM", "x.py", 2, ["CWE-89"])
    return AnalyzerExecution("Semgrep", "success", findings=[finding]), [], 1


def test_mixed_run_keeps_source_and_original_votes(monkeypatch):
    monkeypatch.setattr(live, "_semgrep", fake_semgrep)
    monkeypatch.setattr(live, "_codeql", lambda *_: pytest.fail("Aucun CodeQL serveur"))
    project = sources.Project({"x.py": b"pass"}, "classe/repo", "main", "a" * 40)
    sarif = {"runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": [
        {"ruleId": "sql", "properties": {"tags": ["CWE-89"]}, "level": "error",
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "x.py"},
                                               "region": {"startLine": 2}}}]}]}]}
    scan, warnings = live.scan_project(project, hosted=True, sarif=sarif)
    execution = scan.report["execution"]
    assert not warnings and execution["CodeQL"]["operation"] == "import"
    assert execution["Semgrep"]["operation"] == "scan"
    assert len(scan.verdicts) == 1 and len(scan.verdicts[0].evidence) == 2
    assert scan.verdicts[0].severity == "HIGH"
    audit = build_audit(scan.verdicts[0].evidence, mode="scan", label="GITHUB", execution=execution, orchestration=scan)
    report, md = reports_for(audit)
    assert report["source_scope"]["commit"] == "a" * 40 and "a" * 40 in md
    with pytest.raises(ValueError, match="chemins"):
        live.scan_project(sources.Project({"y.py": b"pass"}), hosted=True, sarif=sarif)


def test_local_partial_result(monkeypatch):
    monkeypatch.setattr(live, "_semgrep", fake_semgrep)
    monkeypatch.setattr(live, "_codeql", lambda *_: AnalyzerExecution("CodeQL", "failed", error="absent"))
    scan, _ = live.scan_project(sources.Project({"x.py": b"pass"}), hosted=False)
    assert scan.stages[0].status == "partial" and len(scan.verdicts) == 1
