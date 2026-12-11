"""Prévisualisation et téléchargement des rapports d’audit."""
from __future__ import annotations

import json

import streamlit as st

from sast_audit.core import markdown_escape, report_json, report_markdown
from sast_audit.webapp import _review_key
from sast_audit.ui.components import empty_state, header, masthead, pipeline, get_verdicts


def main() -> None:
    masthead(st)
    header(st, "Espace de travail / export", "Rapports", "Prévisualise puis télécharge les constats, preuves d’arbitrage et pistes ASVS de la session.")
    pipeline(st)
    verdicts = get_verdicts(st)
    if not verdicts:
        empty_state(st, "Aucun rapport à exporter", "Charge d’abord une démo, des fichiers Semgrep/CodeQL ou lance une analyse locale.")
        return
    execution = st.session_state.get("sast_scan_execution") or None
    result = report_json(verdicts, execution=execution)
    markdown_report = report_markdown(verdicts, execution=execution)
    reviews = st.session_state.get("sast_ai_reviews", {})
    ai_reviews = []
    for verdict in verdicts:
        identity = _review_key(verdict)
        if identity in reviews:
            ai_reviews.append({"rule_id": verdict.finding.rule_id, "path": verdict.finding.path, "line": verdict.finding.line, **reviews[identity]})
    if ai_reviews:
        result["ai_reviews"] = ai_reviews
        markdown_report += "\n\n## Avis consultatifs de l’agent IA\n\n"
        for review in ai_reviews:
            markdown_report += f"### {markdown_escape(review['rule_id'])} — {markdown_escape(review['path'])}:{review['line']}\n\n{markdown_escape(review['summary'])}\n\n**Niveau de preuve indicatif :** {markdown_escape(review['evidence_level'])}\n\n**Note ASVS :** {markdown_escape(review['asvs_note'])}\n\n**Piste de correction :** {markdown_escape(review.get('remediation', 'À confirmer manuellement.'))}\n\n" + "\n".join(f"- {markdown_escape(step)}" for step in review["review_steps"]) + "\n\n"
    md, js = st.columns(2, gap="large")
    with md:
        st.markdown("<div class='surface-card'><div class='eyebrow'>Export 01</div><h3>Rapport Markdown</h3><p>Format lisible pour la revue et la soutenance.</p></div>", unsafe_allow_html=True)
        st.download_button("Télécharger le rapport Markdown  ↓", markdown_report, file_name="rapport-audit-sast.md", mime="text/markdown", width="stretch")
    with js:
        st.markdown("<div class='surface-card'><div class='eyebrow'>Export 02</div><h3>Rapport JSON</h3><p>Format structuré, avec les statuts, verdicts et métadonnées disponibles.</p></div>", unsafe_allow_html=True)
        st.download_button("Télécharger le rapport JSON  ↓", json.dumps(result, indent=2, ensure_ascii=False), file_name="rapport-audit-sast.json", mime="application/json", width="stretch")
    st.markdown("<div class='section-title'>Aperçu Markdown</div>", unsafe_allow_html=True)
    with st.expander("Afficher le contenu du rapport", expanded=False):
        st.markdown(markdown_report)
    st.caption("Le rapport représente les résultats disponibles dans cette session. ASVS demeure une piste à vérifier, pas une certification.")


main()
