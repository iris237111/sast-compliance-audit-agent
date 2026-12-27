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


def main() -> None:
    masthead(st)
    hosted = st.session_state["prisme_hosted"]
    if hosted:
        header(st, "Nouvelle analyse", "Explorez la démo ou importez les rapports de vos outils. Le scan de dossiers est disponible sur le poste local.")
        modes = ["Démonstration", "Exécution archivée", "Importer"]
    else:
        header(st, "Nouvelle analyse", "Analysez un dossier, importez des résultats existants ou explorez l’exemple fourni.")
        modes = ["Scanner un dépôt", "Importer", "Démonstration"]
    requested = st.session_state.pop("analysis_mode", None)
    if requested in modes:
        st.session_state["source-mode"] = requested
    mode = st.radio("Source de l’analyse", modes, key="source-mode", horizontal=True, label_visibility="collapsed")
    audit = get_audit(st) or {}
    assisted = False
    if groq_available():
        assisted = st.checkbox("Autoriser les quatre agents à consulter Groq pour cette analyse",
                               key=f"launch-groq-{audit.get('audit_id', 'initial')}-{mode}")
        if assisted:
            st.caption("Un seul constat, en priorité un désaccord. Jusqu’à 5 requêtes, sans relance. "
                       "Groq reçoit les compteurs, statuts, niveaux, accords, qualité des preuves, "
                       "identifiants ASVS et résultats des contrôles. Aucun code ni chemin de fichier.")
    if mode == "Scanner un dépôt" and not hosted:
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
    section(st, "Dernier audit", "Rapports importés" if audit["mode"] == "import" else "Analyse du dossier local")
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
