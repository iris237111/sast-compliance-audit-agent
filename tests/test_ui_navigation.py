"""Parcours Streamlit hors ligne, quand la dépendance facultative est installée."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit", minversion="1.50")
from streamlit.testing.v1 import AppTest


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr("sast_audit.ai_agent.load_project_env", lambda: None)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    entry = Path(__file__).resolve().parents[1] / "app.py"
    view = AppTest.from_file(str(entry), default_timeout=30).run()
    assert not view.exception
    assert view.session_state["prisme_title"] == "Vue d’ensemble"
    assert view.session_state["sast_audit"]["mode"] == "demo"
    return view


def test_demo_opens_the_combined_sql_finding_and_keeps_filters(app):
    app.button(key="open-0").click().run()
    assert not app.exception
    audit = app.session_state["sast_audit"]
    selected = app.session_state["selected_finding"]
    sql = next(v for v in audit["verdicts"] if v.dedup_id == selected)
    assert "CWE-89" in sql.finding.cwes
    assert sql.original_severities == {"CodeQL": ["HIGH"], "Semgrep": ["MEDIUM"]}
    assert sql.severity == "HIGH" and sql.confidence != "HIGH"
    assert next(b for b in app.button if b.key and b.key.startswith("ai-review-")).disabled
    app.button(key="back-list").click().run()
    app.text_input(key="triage-search").set_value("SQL").run()
    assert len([b for b in app.button if b.key and b.key.startswith("inspect-")]) == 1
    app.button(key="inspect-0").click().run()
    app.button(key="back-list").click().run()
    assert app.text_input(key="triage-search").value == "SQL"
    app.button(key="triage-reset").click().run()
    assert app.text_input(key="triage-search").value == ""
    assert not app.exception


def test_import_shortcut_opens_both_uploads_without_replacing_audit(app):
    original = app.session_state["sast_audit"]["audit_id"]
    app.button(key="home-import-reports").click().run()
    assert not app.exception
    assert app.radio(key="source-mode").value == "Importer"
    assert len(app.get("file_uploader")) == 2
    assert app.button(key="import-reports").disabled
    assert app.session_state["sast_audit"]["audit_id"] == original


@pytest.mark.skipif(not hasattr(AppTest, "file_uploader"), reason="Streamlit sans simulation de dépôt de fichiers")
def test_raw_uploads_replace_demo_and_reach_both_exports(app):
    from sast_audit.ui.state import reports_for

    raw = Path(__file__).resolve().parents[1] / "examples/reproducible-evaluation/results/real/raw"
    app.button(key="home-import-reports").click().run()
    for key, filename in (("semgrep-upload", "semgrep.json"), ("codeql-upload", "codeql.sarif")):
        app.file_uploader(key=key).upload(filename, (raw / filename).read_bytes(), "application/json").run()
    assert not app.button(key="import-reports").disabled
    app.button(key="import-reports").click().run()
    assert not app.exception and not app.error
    audit = app.session_state["sast_audit"]
    assert audit["mode"] == "import" and len(audit["verdicts"]) == 1
    assert {name: (row["status"], row["finding_count"]) for name, row in audit["execution"].items()} == {
        "Semgrep": ("imported", 1), "CodeQL": ("imported", 0),
    }
    next(b for b in app.button if b.label == "Voir le rapport").click().run()
    assert not app.exception and len(app.get("download_button")) == 2
    report, markdown = reports_for(app.session_state["sast_audit"])
    assert report["audit"]["mode"] == "import"
    assert "BenchmarkTest00001.py" in markdown and "vulnerable" not in markdown


@pytest.mark.skipif(not hasattr(AppTest, "file_uploader"), reason="Streamlit sans simulation de dépôt de fichiers")
def test_invalid_upload_leaves_the_previous_audit_intact(app):
    original = app.session_state["sast_audit"]["audit_id"]
    app.button(key="home-import-reports").click().run()
    app.file_uploader(key="semgrep-upload").upload("truncated.json", b'{"results":', "application/json").run()
    app.button(key="import-reports").click().run()
    assert not app.exception and app.error
    assert app.session_state["sast_audit"]["audit_id"] == original


def test_benchmarks_display_published_scores_without_replacing_audit(app, monkeypatch):
    from sast_audit.ui.evaluation_data import DATASETS

    # Les mesures publiées restent accessibles sans le dossier build de la machine de développement.
    for dataset in DATASETS.values():
        monkeypatch.setitem(dataset, "comparison", dataset["published"])
    original = app.session_state["sast_audit"]["audit_id"]
    app.switch_page("sast_audit/ui/pages/evaluation.py").run()

    def check_page(*expected):
        assert not app.exception and not app.error
        rendered = " ".join(block.proto.body for block in app.get("html"))
        for value in expected:
            assert value in rendered
        assert len(app.get("download_button")) == 1
        assert app.session_state["sast_audit"]["audit_id"] == original

    check_page("+33", "+43", "37,12 %")
    app.radio(key="evaluation-dataset").set_value("Juliet Test Suite").run()
    check_page("N/A", "19,71 %", "F1 identique")
    app.radio(key="evaluation-dataset").set_value("Mini-évaluation").run()
    check_page("Exemple simulé")
    app.radio(key="mini-origin").set_value("Exécution réelle archivée").run()
    check_page("Exécution réelle archivée")


def test_local_scan_shows_executable_availability_without_starting_a_scan(app, monkeypatch):
    from sast_audit.orchestrator import SASTOrchestrator

    def unexpected_scan(*args, **kwargs):
        pytest.fail("Opening the form should never start a scan")

    monkeypatch.setattr(SASTOrchestrator, "run_source", unexpected_scan)
    app.button(key="home-new-analysis").click().run()
    assert not app.exception
    status = next(block.proto.body for block in app.get("html") if 'class="local-tools"' in block.proto.body)
    assert "Semgrep" in status and "CodeQL" in status
    assert status.count("Exécutable") == 2
    assert app.session_state["sast_audit"]["mode"] == "demo"


def test_dashboard_displays_original_levels_and_fusion_counts(app):
    rendered = " ".join(block.proto.body for block in app.get("html"))
    assert "3 alertes brutes" in rendered and "1 doublon fusionné" in rendered
    assert "1 désaccord de sévérité" in rendered
    sql = next(item.proto.body for item in app.get("html") if "Injection SQL" in item.proto.body)
    assert "Semgrep</small>Moyenne" in sql
    assert "CodeQL</small>Élevée" in sql
    assert "CWE-89" in sql


def test_optional_single_review_requires_consent_and_survives_export(app, monkeypatch):
    from copy import deepcopy
    from sast_audit.ui.state import reports_for

    calls = []

    def fake_review(verdict):
        calls.append(verdict.dedup_id)
        return {"summary": "Revue simulée du SQL", "model": "test", "evidence_level": "insufficient_context",
                "asvs_note": "À confirmer", "review_steps": ["Vérifier la source de la donnée."]}

    monkeypatch.setenv("GROQ_API_KEY", "unit-test")
    monkeypatch.setattr("sast_audit.ai_agent.review_finding", fake_review)
    before = deepcopy(app.session_state["sast_audit"]["verdicts"])
    app.button(key="open-0").click().run()
    selected = app.session_state["selected_finding"]
    next(c for c in app.checkbox if c.key.startswith("ai-consent-")).check().run()
    assert not calls
    next(b for b in app.button if b.key and b.key.startswith("ai-review-")).click().run()
    assert not app.exception and any(t.value == "Revue simulée du SQL" for t in app.text)
    app.button(key="case-to-team").click().run()
    next(b for b in app.button if b.label == "Ouvrir le rapport").click().run()
    assert not app.exception and calls == [selected]
    audit = app.session_state["sast_audit"]
    assert audit["verdicts"] == before and not audit["assisted_review"]
    report, markdown = reports_for(audit)
    assert report["ai_reviews"][0]["summary"] == "Revue simulée du SQL"
    assert markdown.count("Revue simulée du SQL") == 1


def test_review_journal_consent_navigation_and_memory(app, monkeypatch):
    calls = []
    def fake_agent(prompt, payload, **options):
        calls.append(payload)
        return {"action": next(iter(payload["actions"]))}, "model"

    monkeypatch.setenv("GROQ_API_KEY", "unit-test")
    monkeypatch.setattr("sast_audit.ai_agent.request_json", fake_agent)
    app.button(key="open-0").click().run()
    app.button(key="case-to-team").click().run()
    assert not app.exception
    assert app.session_state["prisme_title"] == "Les quatre agents"
    assert app.button(key="team-start").disabled
    assert not calls
    assert any("critères stricts" in block.proto.body for block in app.get("html"))
    next(c for c in app.checkbox if c.key.startswith("team-consent-")).check().run()
    assert not app.button(key="team-start").disabled
    app.button(key="team-start").click().run()
    assert not app.exception
    assert app.session_state["sast_audit"]["assisted_review"]["accepted"] == 5
    assert not any(b.key == "team-start" for b in app.button)
    app.button(key="inspect-team-case").click().run()
    app.button(key="case-to-team").click().run()
    assert not app.exception and len(calls) == 5
    next(b for b in app.button if b.label == "Ouvrir le rapport").click().run()
    assert not app.exception and len(app.get("download_button")) == 2
    assert len(calls) == 5


def test_collective_review_from_demo_requires_explicit_launch(app, monkeypatch):
    calls = []
    def fake_agent(prompt, payload, **options):
        calls.append(payload)
        return {"action": next(iter(payload["actions"]))}, "model"

    monkeypatch.setenv("GROQ_API_KEY", "unit-test")
    monkeypatch.setattr("sast_audit.ai_agent.request_json", fake_agent)
    app.button(key="home-new-analysis").click().run()
    app.radio(key="source-mode").set_value("Démonstration").run()
    next(c for c in app.checkbox if c.key.startswith("launch-groq-")).check().run()
    assert not calls
    app.button(key="load-demo").click().run()
    assert not app.exception
    assert app.session_state["prisme_title"] == "Les quatre agents"
    assert app.session_state["sast_audit"]["assisted_review"]["accepted"] == len(calls) == 5
    assert not any(b.key == "team-start" for b in app.button)
    from sast_audit.ui.state import reports_for
    _, md = reports_for(app.session_state["sast_audit"])
    assert md.count("## Revue collective sur demande") == 1
    app.button(key="guided-demo").click().run()
    assert not app.exception and app.session_state["sast_audit"]["assisted_review"] is None
    assert len(calls) == 5


@pytest.mark.parametrize(("mode", "second", "message"), [
    ("scan", "failed", "Échec"),
    ("import", None, "Non fourni"),
    ("scan", "success", "0 alertes"),
])
def test_empty_failed_and_absent_scanner_have_distinct_labels(app, mode, second, message):
    from sast_audit.ui.state import build_audit

    execution = {"Semgrep": {"status": "imported" if mode == "import" else "success", "finding_count": 0}}
    if second:
        execution["CodeQL"] = {"status": second, "finding_count": 0}
    app.session_state["sast_audit"] = build_audit([], mode=mode, label="Test", execution=execution)
    app.run()
    assert not app.exception
    sources = next(block.proto.body for block in app.get("html") if 'class="optics"' in block.proto.body)
    assert f"CodeQL</strong><small>{message}</small>" in sources
    assert "Semgrep</strong><small>0 alertes</small>" in sources
    assert not any(b.key and b.key.startswith("open-") for b in app.button)
    assert app.button(key="home-report")
