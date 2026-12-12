"""File de triage, verdicts d’origine et pistes ASVS."""
from __future__ import annotations

from html import escape
import os

import streamlit as st

from sast_audit.ai_agent import AIReviewError, load_project_env, review_finding
from sast_audit.ui.components import empty_state, get_audit, get_verdicts, header, masthead, pipeline
from sast_audit.webapp import _review_key

COLORS = {"CRITICAL": "#FF3B30", "HIGH": "#FF5A1F", "MEDIUM": "#FFB020", "LOW": "#3DDC97", "INFO": "#8B9399", "UNKNOWN": "#5F676D"}


def _asvs_details(verdict) -> None:
    with st.expander("Pistes de conformité ASVS", expanded=False):
        if verdict.asvs_mappings:
            for mapping in verdict.asvs_mappings:
                mapping_type = "Candidat contextuel" if mapping.get("mapping_type") == "contextual_candidate" else "Candidat direct"
                st.markdown(f"### {escape(mapping.get('reference', 'Référence absente'))} · {escape(mapping.get('title', 'Titre indisponible'))}")
                st.markdown(f"**Version :** ASVS {escape(mapping.get('version', 'Non disponible'))} · **Exigence :** {escape(mapping.get('requirement', 'Non disponible'))} · **Type :** {mapping_type} · **CWE :** {escape(mapping.get('cwe', 'Non disponible'))}")
                st.write(mapping.get("official_description", "Description officielle non disponible."))
                st.markdown("**Rationnel de la correspondance**")
                st.write(mapping.get("explanation", "Rationnel non disponible."))
                st.markdown("**Recommandation de correction**")
                st.write(mapping.get("remediation", "À déterminer pendant la revue."))
                if mapping.get("source"):
                    st.link_button("Consulter la référence OWASP ASVS", mapping["source"])
        else:
            st.info("Aucune correspondance CWE–ASVS candidate n’a été produite pour ce constat.")
        st.warning("Une association CWE–ASVS est une piste à vérifier selon le contexte. L’analyse statique seule ne démontre pas la conformité; ce rapport n’est pas une certification ASVS.")


def _original_evidence(verdict) -> None:
    evidence = verdict.evidence
    with st.expander("Verdicts d’origine · comparaison des analyseurs", expanded=len(evidence) > 1):
        if not evidence:
            st.caption("Aucun objet de preuve détaillé n’a été fourni par les analyseurs.")
            return
        evidence_cols = st.columns(min(2, len(evidence)), gap="medium")
        for index, item in enumerate(evidence):
            with evidence_cols[index % len(evidence_cols)]:
                st.markdown(
                    f"<div class='surface-card'><div class='eyebrow'>{escape(item.tool)} · Verdict source</div>"
                    f"<h4>{escape(item.severity)} · confiance {escape(item.confidence)}</h4>"
                    f"<div class='detail-rule'>{escape(item.rule_id)}</div>"
                    f"<div class='detail-location'>{escape(item.path)}:{item.line}</div>"
                    f"<div class='detail-value'>CWE : {escape(', '.join(item.cwes) or 'Non fourni')}</div>"
                    f"<p>{escape(item.message)}</p></div>", unsafe_allow_html=True,
                )
                if item.source_locations:
                    st.markdown("**Sources de données**")
                    st.json(item.source_locations)
                if item.sink_locations:
                    st.markdown("**Puits / destinations**")
                    st.json(item.sink_locations)
                if item.raw_evidence:
                    with st.expander(f"Preuve brute · {item.tool}"):
                        st.json(item.raw_evidence)


def _ai_review(st, verdict) -> None:
    audit = get_audit(st)
    if not audit:
        return
    store = audit.setdefault("ai_reviews", {})
    identity = f"{audit['audit_id']}-{_review_key(verdict)}"
    with st.expander("Assistant IA — Avis consultatif (Groq · facultatif)", expanded=identity in store):
        st.caption("Aucun code source ni preuve brute n’est envoyé. Avec ton accord, Groq reçoit le nom de règle, sévérité, CWE, nom du fichier, ligne, analyseurs et justification d’arbitrage. Ces métadonnées peuvent révéler des informations sur le projet; l’appel exige ton accord.")
        consent = st.checkbox("J’accepte d’envoyer ces métadonnées à Groq pour cette revue.", key=f"ai-consent-{identity}")
        if st.button("Demander un avis de triage  +", key=f"ai-review-{identity}", disabled=not consent):
            if not os.environ.get("GROQ_API_KEY", "").strip():
                st.warning("Clé absente. Ajoute GROQ_API_KEY dans le fichier .env à la racine, puis redémarre Streamlit.")
            else:
                try:
                    with st.spinner("Analyse consultative des métadonnées…"):
                        store[identity] = {"rule_id": verdict.finding.rule_id, "path": verdict.finding.path, "line": verdict.finding.line, **review_finding(verdict)}
                except AIReviewError as exc:
                    st.error(str(exc))
        if identity in store:
            review = store[identity]
            st.markdown(f"**Avis :** {escape(review['summary'])}")
            st.caption(f"Preuve déclarée : {review['evidence_level']} · modèle : {review['model']}")
            st.markdown(f"**Note ASVS :** {escape(review['asvs_note'])}")
            st.markdown(f"**Piste de correction :** {escape(review.get('remediation', 'À confirmer manuellement.'))}")
            for step in review["review_steps"]:
                st.markdown(f"- {escape(step)}")


def _finding_detail(st, verdict) -> None:
    finding = verdict.finding
    color = COLORS.get(verdict.severity, COLORS["UNKNOWN"])
    st.markdown(
        f"<div class='detail-panel'><div class='detail-kicker'>Verdict consolidé · {escape(verdict.decision)}</div>"
        f"<p><span class='detail-severity' style='color:{color}'>{escape(verdict.severity)}</span></p>"
        f"<div class='detail-rule'>{escape(finding.rule_id)}</div>"
        f"<div class='detail-location'>{escape(finding.path)}:{finding.line}</div>"
        f"<div class='detail-message'>{escape(finding.message)}</div><div class='detail-divider'></div>"
        f"<div class='detail-field'>Détecté par</div><div class='detail-value'>{escape(' + '.join(verdict.sources))}</div>"
        f"<div class='detail-field'>CWE consolidées</div><div class='detail-value'>{escape(', '.join(finding.cwes) or 'Non fourni')}</div>"
        f"<div class='detail-field'>Accord scanner</div><div class='detail-value'>Sévérité : {escape(verdict.scanner_agreement.get('severity', 'Non disponible'))} · CWE : {escape(verdict.scanner_agreement.get('cwe', 'Non disponible'))}</div>"
        f"<div class='detail-field'>Qualité des preuves</div><div class='detail-value'>{escape(verdict.evidence_quality)} · {escape(verdict.evidence_quality_explanation)}</div>"
        f"<div class='detail-field'>Confiance consolidée</div><div class='detail-value'>{escape(verdict.confidence)} · indicative, non probabiliste</div></div>",
        unsafe_allow_html=True,
    )
    st.markdown("<div class='detail-section-label'>Décision d’arbitrage</div>", unsafe_allow_html=True)
    for title, body in (
        ("Sévérité retenue", verdict.rationale),
        ("Confiance & preuves", verdict.confidence_rationale),
        ("Déduplication", verdict.dedup_reason),
    ):
        st.markdown(f"<div class='rationale-card'><strong>{escape(title)}</strong><br>{escape(body)}</div>", unsafe_allow_html=True)
    if verdict.manual_review_recommended:
        reasons = [reason for reason in verdict.manual_review_reasons
                   if "Une alerte SAST n'est pas une preuve d'exploitabilité" not in reason]
        review = " · ".join(reasons) or "Vérifier le contexte et les preuves avant toute conclusion."
        st.markdown(
            "<div class='review-note'><span class='review-note-title'>Revue humaine recommandée</span>"
            f"<div>{escape(review)}</div></div>", unsafe_allow_html=True,
        )
    _original_evidence(verdict)
    _asvs_details(verdict)
    _ai_review(st, verdict)


def main() -> None:
    load_project_env()
    masthead(st)
    header(st, "Sécurité / triage", "Constats SAST", "Les alertes consolidées gardent leurs verdicts sources. Examine les écarts, les preuves et les correspondances candidates avant toute conclusion.")
    pipeline(st)
    verdicts = get_verdicts(st)
    if not verdicts:
        audit = get_audit(st)
        if audit and audit["status"] == "completed_no_findings":
            st.success("L’analyse s’est terminée sans constat détecté. Cela ne démontre pas que le dépôt est exempt de vulnérabilités.")
        elif audit and audit["status"] == "partial":
            st.warning("Audit partiel : aucun constat consolidé n’est disponible; examine les statuts et erreurs des analyseurs dans Atelier ou Rapports.")
        elif audit and audit["status"] == "failed":
            st.error("Échec de l’analyse. Aucun verdict de sécurité ne peut être formulé.")
        else:
            empty_state(st, "La file est encore vide", "Lance une démo, importe les rapports Semgrep / CodeQL ou exécute un scan local pour commencer le triage.")
        return

    stats = st.columns(4)
    stats[0].metric("Constats consolidés", len(verdicts))
    stats[1].metric("Critiques", sum(v.severity == "CRITICAL" for v in verdicts))
    stats[2].metric("Élevés", sum(v.severity == "HIGH" for v in verdicts))
    stats[3].metric("Détectés par plusieurs analyseurs", sum(len(v.sources) > 1 for v in verdicts), help="La corroboration ne prouve pas l’exploitabilité.")
    levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
    maximum = max((sum(v.severity == level for v in verdicts) for level in levels), default=0)
    bars = "".join(f"<div class='bar-row'><span class='bar-label'>{level}</span><div class='bar-track'><div class='bar-fill' style='width:{(sum(v.severity == level for v in verdicts)/maximum*100 if maximum else 0):.0f}%;background:{COLORS[level]}'></div></div><span class='bar-value'>{sum(v.severity == level for v in verdicts)}</span></div>" for level in levels)
    st.markdown("<div class='section-title'>Sévérités retenues</div><div class='section-copy'>La sévérité maximale signalée est conservée; la couleur est accompagnée d’un libellé.</div>", unsafe_allow_html=True)
    st.markdown(f"<div class='chart-panel'>{bars}</div>", unsafe_allow_html=True)
    st.markdown("<div class='section-title'>Espace de triage</div><div class='section-copy'>Recherche et filtres à gauche; sélectionne une ligne pour examiner son verdict et ses preuves.</div>", unsafe_allow_html=True)
    if st.button("Réinitialiser les filtres", key="triage-reset", help="Efface la recherche et les filtres actifs."):
        for key, value in (("triage-severity", "Toutes"), ("triage-tool", "Tous"), ("triage-cwe", "Toutes"), ("triage-search", "")):
            st.session_state[key] = value
        st.rerun()
    filters = st.columns([1, 1.1, 1, 2], gap="small")
    severity = filters[0].selectbox("Sévérité", ["Toutes", *levels], key="triage-severity")
    tool = filters[1].selectbox("Analyseur", ["Tous", "Semgrep", "CodeQL", "Plusieurs analyseurs"], key="triage-tool")
    cwes = sorted({cwe for v in verdicts for cwe in v.finding.cwes})
    cwe = filters[2].selectbox("CWE", ["Toutes", *cwes], key="triage-cwe")
    query = filters[3].text_input("Rechercher", placeholder="Fichier, règle, CWE ou message", key="triage-search")
    filtered = []
    for verdict in verdicts:
        finding = verdict.finding
        if severity != "Toutes" and verdict.severity != severity: continue
        if tool == "Semgrep" and "Semgrep" not in verdict.sources: continue
        if tool == "CodeQL" and not any("codeql" in source.lower() for source in verdict.sources): continue
        if tool == "Plusieurs analyseurs" and len(verdict.sources) < 2: continue
        if cwe != "Toutes" and cwe not in finding.cwes: continue
        if query.strip().lower() not in " ".join((finding.path, finding.rule_id, finding.message, *finding.cwes)).lower(): continue
        filtered.append(verdict)
    st.caption(f"{len(filtered)} résultat(s) dans la vue · {len(verdicts)} au total")
    rows = [{"Constat":v.finding.rule_id,"CWE":", ".join(v.finding.cwes) or "—","Fichier : ligne":f"{v.finding.path}:{v.finding.line}","Sévérité":v.severity,"Analyseurs":" + ".join(v.sources)} for v in filtered]
    if rows:
        list_col, detail_col = st.columns([1.1, .9], gap="large")
        with list_col:
            event = st.dataframe(rows, width="stretch", hide_index=True, height=min(520, 54 + 42 * len(rows)), on_select="rerun", selection_mode="single-row", key="triage-table", alt="Table de constats SAST filtrable et sélectionnable")
        selected_rows = event.selection.rows
        selected_index = selected_rows[0] if selected_rows and selected_rows[0] < len(filtered) else 0
        with detail_col:
            st.markdown("<div class='section-copy'>Inspection du constat sélectionné</div>", unsafe_allow_html=True)
            _finding_detail(st, filtered[selected_index])
    else:
        st.info("Aucun constat ne correspond à ces filtres.")
    st.caption("Une alerte SAST reste à confirmer manuellement. Les pistes ASVS ne sont pas une certification de conformité.")


main()
