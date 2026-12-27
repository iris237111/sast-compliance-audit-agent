"""Parcours Streamlit des sources en direct. Les outils et GitHub sont doublés ici."""
from pathlib import Path
import time

import pytest

pytest.importorskip("streamlit", minversion="1.56")
from streamlit.testing.v1 import AppTest

from sast_audit import sources
from sast_audit.analyzers import AnalyzerExecution
from sast_audit.core import Finding


@pytest.fixture(params=[False, True], ids=["local", "cloud"])
def workspace(request, monkeypatch):
    hosted = request.param
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr("sast_audit.ui.navigation.load_project_env", lambda: None)
    monkeypatch.setattr("sast_audit.ai_agent.request_json", lambda *a, **k: pytest.fail("Groq non autorisé"))
    runs = []
    def semgrep(root):
        assert (root / "test.py").read_bytes() == b"pass"
        runs.append("Semgrep")
        finding = Finding("Semgrep", "demo", "Exemple", "HIGH", "test.py", 1, ["CWE-89"])
        return AnalyzerExecution("Semgrep", "success", findings=[finding]), [], 1

    def codeql(root):
        assert not hosted, "CodeQL ne doit pas lire un dossier du serveur."
        runs.append("CodeQL")
        return AnalyzerExecution("CodeQL", "success")

    monkeypatch.setattr("sast_audit.live._semgrep", semgrep)
    monkeypatch.setattr("sast_audit.live._codeql", codeql)
    entry = "streamlit_app.py" if hosted else "app.py"
    view = AppTest.from_file(str(Path(__file__).resolve().parents[1] / entry), default_timeout=30)
    if hosted:
        view.secrets["workos"] = {"client_id": "client_test", "api_key": "sk_test"}
        view.session_state["_verified_login"] = ("client_test", "demo@example.org", time.monotonic() + 300)
    view.run().button(key="home-new-analysis").click().run()
    assert not view.exception and not runs
    assert {"GitHub", "Dossier"}.issubset(view.radio(key="source-mode").options)
    return view, hosted, runs


def test_github_example_to_report(workspace, monkeypatch):
    view, hosted, runs = workspace
    def get_project(url):
        assert url == sources.EXAMPLE_URL
        return sources.Project({"test.py": b"pass"}, sources.EXAMPLE_REPO, "main", "1" * 40)
    monkeypatch.setattr(sources, "from_github", get_project)
    view.radio(key="source-mode").set_value("GitHub").run()
    assert view.button(key="run-project-GitHub").disabled
    view.button(key="github-example").click().run()
    assert view.text_input(key="github-url").value == sources.EXAMPLE_URL and not runs
    view.button(key="run-project-GitHub").click().run()
    assert not view.exception and not view.error
    audit = view.session_state["sast_audit"]
    assert len(audit["verdicts"]) == 1 and audit["report_json"]["source_scope"]["hosted"] == hosted
    assert audit["report_json"]["source_scope"]["commit"] == "1" * 40
    view.switch_page("sast_audit/ui/pages/reports.py").run()
    assert not view.exception and len(view.get("download_button")) == 2
    assert sorted(runs) == (["Semgrep"] if hosted else ["CodeQL", "Semgrep"])


def test_invalid_url_keeps_audit(workspace):
    view, _, runs = workspace
    before = view.session_state["sast_audit"]["audit_id"]
    view.radio(key="source-mode").set_value("GitHub").run()
    view.text_input(key="github-url").set_value("https://unknown.example.org").run()
    view.button(key="run-project-GitHub").click().run()
    assert not view.exception and view.error and not runs
    assert view.session_state["sast_audit"]["audit_id"] == before


@pytest.mark.skipif(not hasattr(AppTest, "file_uploader"), reason="Simulation de dépôt indisponible")
def test_live_folder_upload(workspace):
    view, hosted, runs = workspace
    view.radio(key="source-mode").set_value("Dossier").run()
    assert view.button(key="run-project-Dossier").disabled
    view.file_uploader(key="project-directory").upload("classe/test.py", b"pass", "text/x-python").run()
    view.button(key="run-project-Dossier").click().run()
    assert not view.exception and not view.error
    audit = view.session_state["sast_audit"]
    assert audit["mode"] == "scan" and audit["status"] == "completed"
    assert audit["report_json"]["source_scope"]["origin"] == "upload"
    assert sorted(runs) == (["Semgrep"] if hosted else ["CodeQL", "Semgrep"])
