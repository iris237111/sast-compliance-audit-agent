"""File de triage et détails des verdicts."""
from __future__ import annotations

from html import escape
import os

import streamlit as st

from sast_audit.ai_agent import AIReviewError, load_project_env, review_finding
from sast_audit.ui.components import empty_state, get_verdicts, header, masthead, pipeline
from sast_audit.webapp import _review_key

COLORS = {"CRITICAL": "#FF3B30", "HIGH": "#FF5A1F", "MEDIUM": "#FFB020", "LOW": "#3DDC97", "INFO": "#8B9399", "UNKNOWN": "#5F676D"}


def _finding_detail(verdict) -> None:
    finding = verdict.finding
    color = COLORS.get(verdict.severity, COLORS["UNKNOWN"])
    refs = "<br>".join(escape(ref) for ref in finding.asvs_candidates) or "Aucune piste automatique · vérification manuelle recommandée"
    st.markdown(
        f"<div class='detail-panel'><div class='detail-kicker'>Verdict consolidé · {escape(verdict.decision)}</div>"
        f"<p><span class='detail-severity' style='color:{color}'>{escape(verdict.severity)}</span></p>"
        f"<div class='detail-rule'>{escape(finding.rule_id)}</div>"
        f"<div class='detail-location'>{escape(finding.path)}:{finding.line}</div>"
        f"<div class='detail-message'>{escape(finding.message)}</div><div class='detail-divider'></div>"
        f"<div class='detail-field'>Détecté par</div><div class='detail-value'>{escape(' + '.join(verdict.sources))}</div>"
        f"<div class='detail-field'>Faiblesse · CWE</div><div class='detail-value'>{escape(', '.join(finding.cwes) or 'Non fourni')}</div>"
        f"<div class='detail-field'>Piste ASVS 5.0.0</div><div class='detail-value'>{refs}</div>"
        f"<div class='detail-field'>Confiance</div><div class='detail-value'>{escape(verdict.confidence)} · indicative, non probabiliste</div></div>",
        unsafe_allow_html=True,
    )
    notes = st.columns(3, gap="medium")
    for col, title, body in (
        (notes[0], "Arbitrage", verdict.rationale),
        (notes[1], "Confiance & preuves", verdict.confidence_rationale),
        (notes[2], "Déduplication", verdict.dedup_reason),
    ):
        with col:
            st.markdown(f"<div class='rationale-card'><strong>{title}</strong><br>{escape(body)}</div>", unsafe_allow_html=True)
    if verdict.unresolved_disagreement:
        st.warning(f"Désaccord de sévérité à examiner : {verdict.original_severities}. La sévérité maximale est conservée.")
    with st.expander("Examiner les preuves d’origine", expanded=False):
        if not verdict.evidence:
            st.caption("Aucun objet de preuve détaillé n’a été fourni par les analyseurs.")
        for evidence in verdict.evidence:
            st.markdown(f"**{escape(evidence.tool)} · {escape(evidence.rule_id)} · {escape(evidence.severity)}**")
            st.markdown(f"<div class='evidence-code'>{escape(evidence.path)}:{evidence.line}</div>", unsafe_allow_html=True)
            st.write(evidence.message)
            if evidence.raw_evidence:
                st.json(evidence.raw_evidence)
    _ai_review(verdict)


def _ai_review(verdict) -> None:
    store = st.session_state.setdefault("sast_ai_reviews", {})
    identity = _review_key(verdict)
    with st.expander("Avis consultatif · Groq (facultatif)", expanded=identity in store):
        st.caption("Sur demande, des métadonnées limitées sont envoyées. L’avis IA ne modifie jamais le verdict déterministe.")
        if st.button("Générer une note de triage  +", key=f"ai-review-{identity}"):
            if not os.environ.get("GROQ_API_KEY", "").strip():
                st.warning("Clé absente. Ajoute GROQ_API_KEY dans le fichier .env à la racine, puis redémarre Streamlit.")
            else:
                try:
                    with st.spinner("Analyse des métadonnées du constat…"):
                        store[identity] = review_finding(verdict)
                except AIReviewError as exc:
                    st.error(str(exc))
        if identity in store:
            review = store[identity]
            st.markdown(f"**Avis :** {escape(review['summary'])}")
            st.caption(f"Preuve déclarée : {review['evidence_level']} · modèle : {review['model']}")
            st.markdown(f"**Note ASVS :** {escape(review['asvs_note'])}")
            st.markdown(f"**Piste de correction :** {escape(review.get('remediation', 'À confirmer manuellement.'))}")
            st.markdown("**Vérifications suggérées**")
            for step in review["review_steps"]:
                st.markdown(f"- {escape(step)}")


def main() -> None:
    load_project_env()
    masthead(st)
    header(st, "Sécurité / triage", "Constats SAST", "La file regroupe les alertes normalisées. Ouvre un constat pour comprendre ses sources, sa sévérité retenue et les éléments qui restent à vérifier.")
    pipeline(st)
    verdicts = get_verdicts(st)
    if not verdicts:
        empty_state(st, "La file est encore vide", "Lance une démo, importe les rapports Semgrep / CodeQL ou exécute un scan local pour commencer le triage.")
        return

    stats = st.columns(4)
    stats[0].metric("Constats consolidés", len(verdicts))
    stats[1].metric("Critiques", sum(v.severity == "CRITICAL" for v in verdicts))
    stats[2].metric("Élevés", sum(v.severity == "HIGH" for v in verdicts))
    stats[3].metric("Confirmés par plusieurs outils", sum(len(v.sources) > 1 for v in verdicts))

    levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
    maximum = max((sum(v.severity == level for v in verdicts) for level in levels), default=0)
    bars = "".join(
        f"<div class='bar-row'><span class='bar-label'>{level}</span><div class='bar-track'><div class='bar-fill' style='width:{(sum(v.severity == level for v in verdicts)/maximum*100 if maximum else 0):.0f}%;background:{COLORS[level]}'></div></div><span class='bar-value'>{sum(v.severity == level for v in verdicts)}</span></div>"
        for level in levels
    )
    st.markdown("<div class='section-title'>Lecture des sévérités</div><div class='section-copy'>La sévérité maximale signalée est conservée; la couleur est toujours accompagnée de son libellé.</div>", unsafe_allow_html=True)
    st.markdown(f"<div class='chart-panel'>{bars}</div>", unsafe_allow_html=True)
    st.markdown("<div class='section-title'>File de triage</div><div class='section-copy'>Filtre, compare les outils et sélectionne une ligne. Le détail s’ouvre ensuite sous la file pour garder l’espace de lecture équilibré.</div>", unsafe_allow_html=True)

    filters = st.columns([1, 1.1, 1, 2], gap="medium")
    severity = filters[0].selectbox("Sévérité", ["Toutes", *levels], key="triage-severity")
    tool = filters[1].selectbox("Analyseur", ["Tous", "Semgrep", "CodeQL", "Plusieurs outils"], key="triage-tool")
    cwes = sorted({cwe for v in verdicts for cwe in v.finding.cwes})
    cwe = filters[2].selectbox("CWE", ["Toutes", *cwes], key="triage-cwe")
    query = filters[3].text_input("Rechercher", placeholder="Fichier, règle, CWE ou message", key="triage-search")

    filtered = []
    for verdict in verdicts:
        finding = verdict.finding
        if severity != "Toutes" and verdict.severity != severity:
            continue
        if tool == "Semgrep" and "Semgrep" not in verdict.sources:
            continue
        if tool == "CodeQL" and not any("codeql" in source.lower() for source in verdict.sources):
            continue
        if tool == "Plusieurs outils" and len(verdict.sources) < 2:
            continue
        if cwe != "Toutes" and cwe not in finding.cwes:
            continue
        if query.strip().lower() not in " ".join((finding.path, finding.rule_id, finding.message, *finding.cwes)).lower():
            continue
        filtered.append(verdict)

    st.caption(f"{len(filtered)} résultat(s) dans la vue · {len(verdicts)} au total")
    selected_index = 0
    rows = [{"Sévérité":v.severity,"Règle":v.finding.rule_id,"Fichier : ligne":f"{v.finding.path}:{v.finding.line}","CWE":", ".join(v.finding.cwes) or "—","Analyseurs":" + ".join(v.sources)} for v in filtered]
    if rows:
        event = st.dataframe(rows, width="stretch", hide_index=True, height=min(330, 54 + 42 * len(rows)), on_select="rerun", selection_mode="single-row", key="triage-table", alt="File de constats SAST filtrable et sélectionnable")
        selected_rows = event.selection.rows
        if selected_rows and selected_rows[0] < len(filtered):
            selected_index = selected_rows[0]
        st.markdown("<div class='section-copy'>Sélection actuelle</div>", unsafe_allow_html=True)
        _finding_detail(filtered[selected_index])
    else:
        st.info("Aucun constat ne correspond à ces filtres.")
    st.caption("Une alerte SAST reste à confirmer manuellement. Les pistes ASVS sont des correspondances candidates, pas une certification.")


main()
