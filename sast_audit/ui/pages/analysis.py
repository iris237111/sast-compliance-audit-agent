"""Atelier de démonstration, import et scan local."""
from __future__ import annotations

import logging
import json
from pathlib import Path
import sys
import uuid

import streamlit as st

from sast_audit.ai_agent import load_project_env
from sast_audit.cli import _demo
from sast_audit.core import Finding
from sast_audit.orchestrator import SASTOrchestrator
from sast_audit.webapp import _findings_from_scan, _read_upload
from sast_audit.ui.components import clear_audit, get_audit, header, masthead, pipeline, render_agent_execution, set_run, store_result

LOGGER = logging.getLogger(__name__)


def _render_demo() -> None:
    st.markdown("Exemple statique pour comprendre la fusion. Ce contenu n’est pas une exécution réelle des scanners.")
    if st.button("Charger la démo dans l’espace de travail", type="primary", key="load-demo"):
        set_run(st, "DÉMO · EXEMPLE", _demo())
        st.success("Démo chargée. Ouvre la page Constats pour examiner le verdict.")


def _render_import() -> None:
    st.markdown("Charge un export JSON Semgrep et/ou un rapport SARIF CodeQL. Les fichiers sont traités localement.")
    semgrep_col, codeql_col = st.columns(2, gap="large")
    semgrep = semgrep_col.file_uploader("Semgrep · JSON brut", type=["json"], key="semgrep-upload")
    codeql = codeql_col.file_uploader("CodeQL · SARIF", type=["sarif", "json"], key="codeql-upload")
    if st.button("Importer et arbitrer", type="primary", key="import-reports", disabled=not (semgrep or codeql)):
        clear_audit(st)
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
            set_run(st, "IMPORT · JSON / SARIF", findings, execution, mode="import", raw_reports=raw_reports)
            st.success(f"{len(findings)} constat(s) normalisé(s). Ouvre Constats pour examiner l’arbitrage.")
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            st.error(str(exc))


def _render_local_scan() -> None:
    st.markdown("Les analyseurs s’exécutent sur cette machine. Le code source n’est pas envoyé à l’agent IA pendant le scan.")
    with st.form("local-scan-form"):
        source = st.text_input("Dossier du projet à analyser", placeholder=r"C:\chemin\vers\mon-projet")
        col1, col2 = st.columns([1, 1.5], gap="large")
        language = col1.selectbox("Langage CodeQL", ["python", "java-kotlin", "javascript", "csharp", "cpp", "go", "ruby", "swift"])
        config = col2.text_input("Configuration Semgrep", value="semgrep_rules.yml")
        submitted = st.form_submit_button("Lancer Semgrep + CodeQL  +", type="primary", width="content")
    st.caption("Semgrep applique le fichier de règles choisi; CodeQL crée une base temporaire unique pour ce scan.")
    if submitted:
        clear_audit(st)
        semgrep_candidate = Path(sys.executable).resolve().parent / "semgrep.exe"
        semgrep_executable = str(semgrep_candidate) if semgrep_candidate.is_file() else "semgrep"
        codeql_candidate = Path("data/codeql/codeql/codeql.exe")
        codeql_executable = str(codeql_candidate) if codeql_candidate.is_file() else "codeql"
        database = Path("build") / f"codeql-ui-{uuid.uuid4().hex[:8]}"
        try:
            with st.spinner("Semgrep et CodeQL analysent le dépôt…"):
                scan = SASTOrchestrator().run_source(
                    source, codeql_database=str(database), codeql_language=language,
                    semgrep_config=config.strip() or "auto", semgrep_executable=semgrep_executable,
                    codeql_executable=codeql_executable,
                )
            audit = store_result(st, scan, mode="scan", label="SCAN LOCAL · SEMGREP / CODEQL")
            if audit["status"] == "partial":
                st.warning("Analyse partielle : un analyseur a échoué. Les résultats de l’autre sont conservés et exportables.")
            elif audit["status"] == "failed":
                st.error("Les deux analyseurs ont échoué. L’audit n’est pas considéré comme réussi.")
            elif not audit["verdicts"]:
                st.success("Analyse terminée sans constat détecté. Cela ne prouve pas que le dépôt est exempt de vulnérabilités.")
            else:
                st.success("Analyse terminée. Les statuts réels des analyseurs sont enregistrés ci-dessous.")
        except (OSError, ValueError, RuntimeError) as exc:
            LOGGER.exception("Échec de l'analyse SAST locale")
            set_run(st, "ÉCHEC · SCAN LOCAL", [], mode="scan", raw_reports={"error": str(exc)}, warnings=[str(exc)])
            st.error(f"Impossible de lancer le scan : {exc}")
        except Exception as exc:
            LOGGER.exception("Erreur inattendue pendant l'analyse SAST locale")
            set_run(st, "ÉCHEC · SCAN LOCAL", [], mode="scan", raw_reports={"error": f"{type(exc).__name__}: {exc}"}, warnings=[str(exc)])
            st.error(f"Erreur inattendue ({type(exc).__name__}). Consulte les dernières lignes du terminal pour le diagnostic.")


def main() -> None:
    load_project_env()
    masthead(st)
    header(st, "Sécurité / analyse de code", "Atelier d’analyse", "Choisis un jeu d’exemple, importe des rapports bruts ou exécute les outils installés localement.")
    pipeline(st)
    modes = ["Démo", "Importer", "Scanner un dépôt"]
    selected = st.session_state.pop("analysis_mode", "Démo")
    default_index = 1 if selected == "Importer des rapports" else 2 if selected == "Analyser un dépôt" else 0
    tabs = st.tabs(modes, default=modes[default_index], key="analysis-tabs")
    with tabs[0]:
        _render_demo()
    with tabs[1]:
        _render_import()
    with tabs[2]:
        _render_local_scan()
    execution = st.session_state.get("sast_scan_execution", {})
    if execution:
        with st.expander("État réel des analyseurs importés ou exécutés", expanded=True):
            for name, detail in execution.items():
                status = detail.get("status", "unknown")
                source = detail.get("source", detail.get("version", ""))
                count = detail.get("finding_count", "?")
                message = f"{name} · {status} · {count} constat(s) · {source}"
                st.error(message) if status == "failed" else st.success(message)
    if get_audit(st):
        render_agent_execution(st)
main()
