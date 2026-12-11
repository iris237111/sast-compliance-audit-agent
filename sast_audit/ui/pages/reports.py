"""Synthèse fidèle et exports complets d’un audit de la session."""
from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from sast_audit.ui.components import empty_state, get_audit, header, masthead, pipeline, render_agent_execution
from sast_audit.ui.state import reports_for

STATUS = {
    "completed": ("Analyse terminée avec des constats", "success"),
    "completed_no_findings": ("Analyse terminée sans constat détecté", "success"),
    "partial": ("Analyse partiellement terminée · rapport incomplet", "warning"),
    "failed": ("Échec de l’analyse · aucun verdict de sécurité à conclure", "error"),
    "demonstration": ("Démonstration · données d’exemple", "info"),
}


def main() -> None:
    masthead(st)
    header(st, "Espace de travail / export", "Rapports", "Un rapport unique pour l’audit courant : exécutions, décisions, limites et éléments exportables.")
    pipeline(st)
    audit = get_audit(st)
    if not audit:
        empty_state(st, "Aucun audit à rapporter", "Aucune analyse n’a encore été lancée dans cette session. Commence par la démo, un import ou un scan local.")
        return

    title, kind = STATUS.get(audit["status"], ("Statut indisponible", "warning"))
    getattr(st, kind)(f"{title} · {audit['label']}")
    stats = st.columns(4)
    stats[0].metric("Entrées brutes", audit["raw_findings_count"])
    stats[1].metric("Constats consolidés", len(audit["verdicts"]))
    stats[2].metric("Fusionnés", audit["deduplication"].get("merged_finding_count", 0))
    stats[3].metric("Rapprochements incertains", audit["deduplication"].get("uncertain_match_count", 0))
    st.caption(f"Audit {audit['audit_id']} · {audit['timestamp']} · mode {audit['mode']}")

    execution_rows = []
    for name, record in audit["execution"].items():
        if isinstance(record, dict):
            execution_rows.append({
                "Analyseur": record.get("tool", name),
                "Opération": record.get("operation", "Non disponible"),
                "Statut": record.get("status", "Non disponible"),
                "Version": record.get("version") or "Non disponible",
                "Durée (s)": record.get("duration_seconds", "Non disponible"),
                "Constats bruts": record.get("finding_count", "Non disponible"),
                "Erreur": record.get("error") or "—",
            })
    st.markdown("<div class='section-title'>État des analyseurs</div>", unsafe_allow_html=True)
    if execution_rows:
        st.dataframe(pd.DataFrame(execution_rows), width="stretch", hide_index=True)
    elif audit["mode"] == "demo":
        st.info("Les données de démonstration n’ont pas été émises par Semgrep ou CodeQL.")
    else:
        st.warning("Aucune métadonnée d’exécution scanner n’est disponible.")
    for error in audit["errors"]:
        st.error(error)

    verdicts = audit["verdicts"]
    if audit["status"] == "completed_no_findings":
        st.success("Aucun constat n’a été détecté. Cela ne démontre pas que le dépôt est exempt de vulnérabilités.")
    if verdicts:
        severity = {name: sum(v.severity == name for v in verdicts) for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")}
        confidence = {name: sum(v.confidence == name for v in verdicts) for name in ("HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        summary_cols = st.columns(2)
        summary_cols[0].markdown("<div class='section-title'>Répartition des sévérités</div>", unsafe_allow_html=True)
        summary_cols[0].dataframe(pd.DataFrame([{"Sévérité": key, "Nombre": value} for key, value in severity.items()]), hide_index=True, width="stretch")
        summary_cols[1].markdown("<div class='section-title'>Répartition des confiances</div>", unsafe_allow_html=True)
        summary_cols[1].dataframe(pd.DataFrame([{"Confiance": key, "Nombre": value} for key, value in confidence.items()]), hide_index=True, width="stretch")
        stage = next((s for s in audit["stages"] if s.get("agent") == "Évaluateur-Sévérité"), {})
        st.markdown(f"Désaccords de sévérité : **{stage.get('severity_disagreements', 0)}** · désaccords CWE : **{stage.get('cwe_disagreements', 0)}** · revues manuelles recommandées : **{stage.get('manual_review_recommended', 0)}**.")
        st.markdown("<div class='section-title'>Pistes de correction et revue</div>", unsafe_allow_html=True)
        for verdict in verdicts:
            with st.expander(f"{verdict.severity} · {verdict.finding.rule_id} · {verdict.finding.path}:{verdict.finding.line}"):
                st.write("Arbitrage : " + verdict.rationale)
                st.write("Déduplication : " + verdict.dedup_reason)
                st.write("ASVS candidates : " + (", ".join(item.get("reference", "") for item in verdict.asvs_mappings) or "aucune, revue manuelle requise"))
                st.write("Recommandations : " + ("; ".join(verdict.remediation) or "à déterminer après vérification"))
                st.write("Revue manuelle : " + ("requise" if verdict.manual_review_recommended else "non signalée"))
    else:
        st.info("Aucun verdict consolidé n’est disponible pour cet audit. Consulte les statuts d’exécution ci-dessus.")

    st.markdown("<div class='section-title'>Exécution des agents</div>", unsafe_allow_html=True)
    render_agent_execution(st)
    st.markdown("<div class='section-title'>Limites de lecture</div><div class='rationale-card'>Une alerte statique n’est pas la confirmation d’une vulnérabilité. Une absence de résultat ne garantit pas l’absence de défaut. Une correspondance CWE–ASVS est une piste de vérification; ce rapport n’est pas une certification OWASP ASVS.</div>", unsafe_allow_html=True)

    report_json, report_markdown = reports_for(audit)
    left, right = st.columns(2, gap="large")
    with left:
        st.markdown("<div class='surface-card'><div class='eyebrow'>Export · lecture humaine</div><h3>Rapport Markdown</h3><p>Inclut les avertissements, les statuts et les verdicts présents dans cet audit.</p></div>", unsafe_allow_html=True)
        st.download_button("Télécharger le rapport Markdown  ↓", report_markdown, file_name="rapport-audit-sast.md", mime="text/markdown", width="stretch")
    with right:
        st.markdown("<div class='surface-card'><div class='eyebrow'>Export · données structurées</div><h3>Rapport JSON</h3><p>Comprend l’identité d’audit, l’exécution, les étapes et les données d’arbitrage disponibles.</p></div>", unsafe_allow_html=True)
        st.download_button("Télécharger le rapport JSON  ↓", json.dumps(report_json, indent=2, ensure_ascii=False), file_name="rapport-audit-sast.json", mime="application/json", width="stretch")
    with st.expander("Aperçu Markdown"):
        st.markdown(report_markdown)


main()
