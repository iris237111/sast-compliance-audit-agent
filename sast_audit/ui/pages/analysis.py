"""Atelier de démonstration, import et scan local."""
from __future__ import annotations

import logging
import json
from pathlib import Path
import shutil
import sys
import uuid

import streamlit as st

from sast_audit.cli import _demo
from sast_audit.analyzers import AnalyzerLauncherAgent
from sast_audit.core import Finding
from sast_audit.live import scan_project, scan_slot
from sast_audit.sources import EXAMPLE_URL, from_directory, from_github, from_zip
from sast_audit.orchestrator import SASTOrchestrator
from sast_audit.webapp import _read_upload
from sast_audit.ui.access import groq_available
from sast_audit.ui.components import (
    display_status, get_audit, header, html, icon, masthead, scanner_details, section, set_run, store_result, switch_to,
)

LOGGER = logging.getLogger(__name__)


def _render_demo(assisted: bool) -> None:
    section(st, "Trois alertes, deux constats", "Deux alertes signalent la même injection SQL. Observez comment les agents les regroupent et conservent le niveau le plus élevé.")
    st.caption("Exemple simulé · Aucun scan. Les contrôles locaux fonctionnent sans réseau.")
    if st.button("Explorer la démo", type="primary", key="load-demo", icon=":material/play_arrow:"):
        with st.spinner("Les agents examinent les alertes…"):
            set_run(st, "DÉMO · EXEMPLE", _demo(), groq_agents=assisted)
        switch_to(st, "method.py" if assisted else "findings.py")


def _render_archive(assisted: bool) -> None:
    section(st, "Deux fichiers Python, une alerte", "Rejouez le traitement de deux rapports réels anonymisés, déjà fournis avec Prisme.")
    st.caption("Exécution archivée · Les outils ont analysé un cas positif et un contrôle. Aucun nouveau scan ne sera lancé.")
    if not st.button("Analyser les rapports archivés", key="load-archive", type="primary"):
        return
    folder = Path(__file__).resolve().parents[3] / "examples/reproducible-evaluation/results/real/raw"
    launcher = AnalyzerLauncherAgent()
    try:
        raw = {"Semgrep": json.loads((folder / "semgrep.json").read_text(encoding="utf-8")),
               "CodeQL": json.loads((folder / "codeql.sarif").read_text(encoding="utf-8"))}
        results = [launcher.import_semgrep(raw["Semgrep"]), launcher.import_codeql(raw["CodeQL"])]
        if any(item.status != "imported" for item in results):
            raise ValueError("Rapports archivés invalides")
    except (OSError, ValueError):
        st.error("Les rapports d’exemple sont absents ou illisibles. L’audit précédent est conservé.")
        return
    findings = [f for item in results for f in item.findings]
    set_run(st, "IMPORT · EXÉCUTION ARCHIVÉE", findings, {item.tool: item.to_dict() for item in results},
            mode="import", raw_reports=raw, groq_agents=assisted)
    switch_to(st, "method.py" if assisted else "findings.py")


def _render_import(assisted: bool) -> None:
    notice = ("Les rapports sont envoyés au serveur d’hébergement. Utilisez des fichiers anonymisés sans données confidentielles."
              if st.session_state["prisme_hosted"] else "Les fichiers restent sur cette machine.")
    section(st, "Importer des rapports", f"Ajoutez un ou deux rapports bruts. {notice}")
    semgrep_col, codeql_col = st.columns(2, gap="large")
    semgrep = semgrep_col.file_uploader("Semgrep · JSON brut", type=["json"], key="semgrep-upload")
    codeql = codeql_col.file_uploader("CodeQL · SARIF", type=["sarif", "json"], key="codeql-upload")
    if st.button("Importer et arbitrer", type="primary", key="import-reports", disabled=not (semgrep or codeql)):
        findings: list[Finding] = []
        execution = {}
        raw_reports = {}
        try:
            if semgrep is not None:
                raw_reports["Semgrep"] = json.loads(semgrep.getvalue().decode("utf-8-sig"))
                parsed = _read_upload(semgrep, "semgrep")
                findings.extend(parsed)
                execution["Semgrep"] = {"tool": "Semgrep", "status": "imported", "operation": "import", "source": semgrep.name, "version": None, "duration_seconds": None, "finding_count": len(parsed)}
            if codeql is not None:
                raw_reports["CodeQL"] = json.loads(codeql.getvalue().decode("utf-8-sig"))
                parsed = _read_upload(codeql, "sarif")
                findings.extend(parsed)
                execution["CodeQL"] = {"tool": "CodeQL", "status": "imported", "operation": "import", "source": codeql.name, "version": None, "duration_seconds": None, "finding_count": len(parsed)}
            with st.spinner("Les agents examinent les alertes…"):
                set_run(st, "IMPORT · JSON / SARIF", findings, execution, mode="import",
                        raw_reports=raw_reports, groq_agents=assisted)
            st.rerun()
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            st.error(str(exc))


def _local_tools() -> tuple[str, str]:
    """Afficher les exécutables repérés, sans lancer de processus ou de scan."""
    tools = (
        ("Semgrep", "scan", Path(sys.executable).resolve().parent / "semgrep.exe"),
        ("CodeQL", "code", Path("data/codeql/codeql/codeql.exe")),
    )
    rows, executables = [], []
    for name, symbol, local in tools:
        command = name.lower()
        path = str(local) if local.is_file() else shutil.which(command)
        executables.append(path or command)
        label = "Exécutable détecté" if path else "Exécutable introuvable"
        state = "found" if path else "missing"
        rows.append(f'<div class="tool {state}"><span>{icon(symbol, 21)}</span><div>'
                    f'<strong>{name}</strong><small>{icon("check" if path else "alert", 14)} {label}</small></div></div>')
    html(st, f'<div class="local-tools">{"".join(rows)}</div>')
    return executables[0], executables[1]


def _render_local_scan(assisted: bool) -> None:
    if st.session_state["prisme_hosted"]:
        st.stop()
    semgrep_executable, codeql_executable = _local_tools()
    with st.form("local-scan-form"):
        source = st.text_input("Dossier du projet à analyser", value="examples", placeholder=r"C:\chemin\vers\mon-projet", help="Le dossier examples contient les fichiers Python fournis avec ce projet.")
        col1, col2 = st.columns([1, 1.5], gap="small")
        language = col1.selectbox("Langage CodeQL", ["python", "java-kotlin", "javascript", "csharp", "cpp", "go", "ruby", "swift"])
        config = col2.text_input("Configuration Semgrep", value="semgrep_rules.yml")
        with st.container(horizontal=True, vertical_alignment="center", key="start-scan"):
            submitted = st.form_submit_button("Lancer l’analyse", type="primary", icon=":material/play_arrow:")
            html(st, f'<div class="private-scan">{icon("shield", 17)} Le code source reste sur cette machine.</div>')
    st.caption("Le dossier examples contient les fichiers de test. CodeQL crée une base par analyse dans le dossier build.")
    if submitted:
        if not source.strip() or not Path(source.strip()).is_dir():
            st.error("Choisissez un dossier local existant avant de lancer l’analyse.")
            return
        database = Path("build") / f"codeql-ui-{uuid.uuid4().hex[:8]}"
        try:
            with st.spinner("Analyse du dépôt et revue des agents…"):
                scan = SASTOrchestrator(groq_agents=assisted).run_source(
                    source.strip(), codeql_database=str(database), codeql_language=language,
                    semgrep_config=config.strip() or "auto", semgrep_executable=semgrep_executable,
                    codeql_executable=codeql_executable,
                )
            store_result(st, scan, mode="scan", label="SCAN LOCAL · SEMGREP / CODEQL")
            st.rerun()
        except (OSError, ValueError, RuntimeError) as exc:
            LOGGER.exception("Échec de l'analyse SAST locale")
            set_run(st, "ÉCHEC · SCAN LOCAL", [], mode="scan", raw_reports={"error": str(exc)}, warnings=[str(exc)])
            st.error(f"Impossible de lancer le scan : {exc}")
        except Exception as exc:
            LOGGER.exception("Erreur inattendue pendant l'analyse SAST locale")
            set_run(st, "ÉCHEC · SCAN LOCAL", [], mode="scan", raw_reports={"error": f"{type(exc).__name__}: {exc}"}, warnings=[str(exc)])
            st.error(f"Erreur inattendue ({type(exc).__name__}). Consulte les dernières lignes du terminal pour le diagnostic.")


def _render_project(mode: str, hosted: bool, assisted: bool) -> None:
    github = mode == "GitHub"
    section(st, "Analyser un dépôt GitHub" if github else "Choisir un dossier sur cet ordinateur",
            "Semgrep en direct · CodeQL par import SARIF" if hosted else "Semgrep et CodeQL en direct sur ce PC")
    if hosted:
        st.caption("Les sources sélectionnées transitent par le serveur. Utilisez uniquement du code autorisé "
                   "sans secrets ni données confidentielles. Le dossier de travail est supprimé après le scan.")
    else:
        st.caption("Les sources sont analysées sur ce PC dans un dossier temporaire.")
    with st.container(border=True, key="live-source"):
        if github:
            if st.button("Utiliser les exemples de Prisme", key="github-example", icon=":material/science:"):
                st.session_state["github-url"] = EXAMPLE_URL
            url = st.text_input("Lien GitHub public", placeholder="https://github.com/compte/projet",
                                key="github-url", max_chars=400)
            st.caption("Collez le lien du dépôt ou d’un dossier GitHub. Sans branche précisée, "
                       "Prisme utilise la branche par défaut. Aucun jeton nécessaire.")
            with st.expander("Comment autoriser mon dépôt ?"):
                st.write("Les exemples de Prisme sont autorisés. Pour votre dépôt public, ajoutez à la racine "
                         "de la branche à analyser le fichier ci-dessous, puis publiez-le sur GitHub.")
                st.code("allow-public-audit", language=None)
                st.download_button("Télécharger .prisme-sast", "allow-public-audit\n", file_name=".prisme-sast",
                                   mime="text/plain", key="download-opt-in", on_click="ignore")
                st.caption("Pour un projet privé, utilisez plutôt Dossier sur votre poste local.")
            ready = bool(url.strip())
        else:
            kind = st.radio("Format de la source", ["Dossier Python", "Archive ZIP"], horizontal=True,
                            key="upload-kind", label_visibility="collapsed")
            if kind == "Dossier Python":
                files = st.file_uploader("Sélectionner un dossier contenant des fichiers .py",
                                         type=["py"], accept_multiple_files="directory", key="project-directory",
                                         max_upload_size=1)
                ready = bool(files)
            else:
                archive = st.file_uploader("Archive du projet · 20 Mio maximum", type=["zip"],
                                           key="project-zip", max_upload_size=20)
                ready = archive is not None
        st.caption("Python uniquement · 200 fichiers au plus · 512 Kio par fichier · 3 Mio de sources. "
                   "Deux règles Semgrep vérifient la concaténation SQL et les appels subprocess avec shell=True.")
        sarif = None
        if hosted and st.toggle("Joindre aussi un rapport CodeQL du même projet", key=f"join-codeql-{mode}"):
            sarif = st.file_uploader("CodeQL · SARIF de la même révision et de la même racine",
                                     type=["sarif", "json"], key=f"live-sarif-{mode}", max_upload_size=5)
            ready = ready and sarif is not None
        submit = st.button("Lancer l’analyse en direct", type="primary", icon=":material/play_arrow:",
                           disabled=not ready, key=f"run-project-{mode}")
    if not submit:
        return
    try:
        with scan_slot(), st.status("Préparation de l’analyse…", expanded=True) as status:
            report = json.loads(sarif.getvalue().decode("utf-8-sig")) if sarif is not None else None
            if sarif is not None and not isinstance(report, dict):
                raise ValueError("Fichier CodeQL invalide. Sélectionnez un rapport SARIF.")
            if github:
                status.write("Lecture de l’archive GitHub…")
                project = from_github(url)
            elif kind == "Dossier Python":
                project = from_directory(files)
            else:
                project = from_zip(archive.getvalue())
            result, warnings = scan_project(project, hosted=hosted, assisted=assisted,
                                            sarif=report, progress=status.write)
            label = "GITHUB" if github else "DOSSIER"
            label += " · EN LIGNE" if hosted else " · LOCAL"
            store_result(st, result, mode="scan", label=label, warnings=warnings)
        st.session_state["live-complete"] = True
        st.rerun()
    except (UnicodeDecodeError, json.JSONDecodeError):
        st.error("Le rapport CodeQL doit être un fichier SARIF lisible en UTF-8. L’audit précédent est conservé.")
    except ValueError as exc:
        st.error(str(exc) + " L’audit précédent est conservé.")
    except (OSError, RuntimeError, RecursionError, TypeError, KeyError, AttributeError):
        st.error("Impossible de traiter ces fichiers. Vérifiez le format et la taille. L’audit précédent est conservé.")


def main() -> None:
    masthead(st)
    hosted = st.session_state["prisme_hosted"]
    if hosted:
        header(st, "Nouvelle analyse", "Analysez vos sources Python en direct, importez des rapports ou consultez un exemple.")
        modes = ["Dossier", "GitHub", "Importer", "Démonstration", "Exécution archivée"]
    else:
        header(st, "Nouvelle analyse", "Utilisez un chemin local, choisissez un dossier ou collez un lien GitHub.")
        modes = ["Scanner un dépôt", "Dossier", "GitHub", "Importer", "Démonstration"]
    finished = st.session_state.pop("live-complete", False)
    if finished:
        for key in ("project-directory", "project-zip", "live-sarif-GitHub", "live-sarif-Dossier"):
            st.session_state.pop(key, None)
    requested = st.session_state.pop("analysis_mode", None)
    if requested in modes:
        st.session_state["source-mode"] = requested
    mode = st.radio("Source de l’analyse", modes, key="source-mode", horizontal=True, label_visibility="collapsed",
                    format_func=lambda value: "Chemin local" if value == "Scanner un dépôt" else value)
    audit = get_audit(st) or {}
    assisted = False
    if groq_available():
        assisted = st.checkbox("Autoriser les quatre agents à consulter Groq pour cette analyse",
                               key=f"launch-groq-{audit.get('audit_id', 'initial')}-{mode}")
        if assisted:
            st.caption("Un seul constat, en priorité un désaccord. Jusqu’à 5 requêtes, sans relance. "
                       "Groq reçoit les compteurs, statuts, niveaux, accords, qualité des preuves, "
                       "identifiants ASVS et résultats des contrôles. Aucun code ni chemin de fichier.")
    if mode in ("Dossier", "GitHub"):
        _render_project(mode, hosted, assisted)
    elif mode == "Scanner un dépôt" and not hosted:
        _render_local_scan(assisted)
    elif mode == "Exécution archivée" and hosted:
        _render_archive(assisted)
    elif mode == "Importer":
        with st.container(key="form-import"):
            _render_import(assisted)
    else:
        with st.container(key="form-demo"):
            _render_demo(assisted)
    audit = get_audit(st)
    if not audit or audit["mode"] == "demo":
        return
    if finished:
        st.success(f"Nouvel audit disponible · {len(audit['verdicts'])} constat(s).")
    section(st, "Dernier audit", audit["label"])
    scope = audit["report_json"].get("source_scope")
    if scope:
        identifier = scope["repository"] or "Dossier sélectionné"
        if scope["folder"]:
            identifier += " / " + scope["folder"]
        if scope["commit"]:
            identifier += " · " + scope["commit"][:12]
        st.caption(f"{identifier} · {scope['python_files']} fichier(s) Python")
        if hosted and "CodeQL" not in audit["execution"]:
            st.caption("Semgrep exécuté en direct. Aucun rapport CodeQL associé.")
    display_status(st, audit)
    scanner_details(st, audit)
    with st.container(horizontal=True):
        if audit["verdicts"] and st.button("Journal des agents", icon=":material/account_tree:"):
            switch_to(st, "method.py")
        if audit["verdicts"] and st.button(f"Voir les constats ({len(audit['verdicts'])})", type="primary", icon=":material/policy:"):
            switch_to(st, "findings.py")
        if st.button("Voir le rapport", icon=":material/description:"):
            switch_to(st, "reports.py")


main()
