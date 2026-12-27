"""File de triage, verdicts d’origine et pistes ASVS."""
from __future__ import annotations

from html import escape

import streamlit as st

from sast_audit.ai_agent import AIReviewError, review_finding
from sast_audit.ui.access import groq_available
from sast_audit.ui.components import (
    LEVELS, badge, display_status, empty_state, fact_list, finding_name, get_audit, header,
    html, icon, masthead, ordered, scanner_details, section, switch_to, totals,
)
from sast_audit.webapp import _review_key


def _asvs_details(verdict) -> None:
    with st.expander("Pistes de conformité ASVS", expanded=False):
        if verdict.asvs_mappings:
            for mapping in verdict.asvs_mappings:
                mapping_type = "Candidat contextuel" if mapping.get("mapping_type") == "contextual_candidate" else "Candidat direct"
                st.markdown(f"### {escape(mapping.get('reference', 'Référence absente'))} · {escape(mapping.get('title', 'Titre indisponible'))}")
                st.markdown(f"**Version :** ASVS {escape(mapping.get('version', 'Non disponible'))} · **Exigence :** {escape(mapping.get('requirement', 'Non disponible'))} · **Type :** {mapping_type} · **CWE :** {escape(mapping.get('cwe', 'Non disponible'))}")
                st.write(mapping.get("official_description", "Description officielle non disponible."))
                st.markdown("**Pourquoi cette référence ?**")
                st.write(mapping.get("explanation", "Rationnel non disponible."))
                st.markdown("**Recommandation de correction**")
                st.write(mapping.get("remediation", "À déterminer pendant la revue."))
                if mapping.get("source"):
                    st.link_button("Consulter la référence OWASP ASVS", mapping["source"])
        else:
            st.info("Aucune correspondance CWE–ASVS candidate n’a été produite pour ce constat.")
        st.warning("Une personne doit vérifier cette correspondance dans le contexte du projet avant de conclure à la conformité.")


def _original_evidence(verdict) -> None:
    evidence = verdict.evidence
    with st.expander("Alertes d’origine et preuves", expanded=False):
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
    with st.expander("Avis IA facultatif · Groq", expanded=identity in store):
        st.caption("Groq reçoit la règle, la sévérité, la CWE, le nom du fichier, la ligne, les outils et la justification. Le code et les preuves brutes ne sont pas transmis à Groq. Cet avis ne modifie pas le verdict.")
        if st.session_state["prisme_hosted"] and not groq_available():
            st.info("Groq est indisponible pour cette session. La revue des agents reste disponible.")
            return
        consent = st.checkbox("J’accepte d’envoyer ces métadonnées à Groq pour cette revue.", key=f"ai-consent-{identity}")
        if st.button("Demander un avis", key=f"ai-review-{identity}", disabled=not consent):
            if not groq_available():
                st.warning("Clé absente. Ajoute GROQ_API_KEY dans le fichier .env à la racine, puis redémarre Streamlit.")
            else:
                try:
                    with st.spinner("Analyse consultative des métadonnées…"):
                        store[identity] = {"rule_id": verdict.finding.rule_id, "path": verdict.finding.path, "line": verdict.finding.line, **review_finding(verdict)}
                except AIReviewError as exc:
                    st.error(str(exc))
        if identity in store:
            review = store[identity]
            st.markdown('**Avis**')
            st.text(review['summary'])
            st.caption(f"Preuve déclarée : {review['evidence_level']} · modèle : {review['model']}")
            st.markdown("**Note ASVS**")
            st.text(review["asvs_note"])
            st.markdown("**Piste de correction**")
            st.text(review.get("remediation", "À confirmer manuellement."))
            for step in review["review_steps"]:
                st.text("• " + step)


def _confidence_summary(verdict) -> str:
    """Résumer les indices pour la lecture, sans recalculer le niveau de confiance."""
    details = []
    if verdict.scanner_agreement.get("severity") == "disagreement":
        details.append("Les outils ne donnent pas la même sévérité.")
    if verdict.scanner_agreement.get("cwe") == "disagreement":
        details.append("Les catégories de faiblesse diffèrent.")
    if verdict.evidence_quality == "incomplete":
        details.append("Les preuves sont incomplètes.")
    if any(level in {"LOW", "UNKNOWN"} for levels in verdict.original_confidences.values() for level in levels):
        details.append("Au moins une alerte indique une confiance faible ou ne précise pas sa confiance.")
    if details:
        return " ".join(details)
    if verdict.confidence == "HIGH":
        return "Les outils concordent sur la gravité et la faiblesse. Ils partagent une empreinte et documentent le trajet des données."
    if len(verdict.sources) == 1:
        return "Un seul outil signale ce problème. Un second avis indépendant manque."
    return "Plusieurs outils signalent ce problème. Les éléments disponibles ne suffisent pas à établir une confiance élevée."


def _finding_detail(verdict) -> None:
    finding = verdict.finding
    if st.button("Tous les constats", icon=":material/arrow_back:", type="tertiary", key="back-list"):
        st.session_state.pop("selected_finding", None)
        st.rerun()
    html(st, f'<div class="page-heading inspect"><div class="overline">{escape(verdict.decision)}</div>'
             f'<h1>{escape(finding_name(verdict))}</h1><p>{escape(finding.message)}</p>'
             f'<div class="location">{icon("code", 17)} {escape(finding.path)} · ligne {finding.line} '
             f' &nbsp; / &nbsp; {escape(", ".join(finding.cwes) or "CWE non fournie")}</div></div>')
    records = []
    # Garder le même ordre de lecture que dans la synthèse.
    for tool in sorted(verdict.original_severities, key=lambda name: (name != "Semgrep", name)):
        levels = verdict.original_severities[tool]
        flags = " ".join(badge(level) for level in levels)
        records.append(f'<div class="vote"><span>{escape(tool)}</span><div>{flags}</div></div>')
    html(st, '<div class="verdict-flow">' + "".join(records) +
             f'<div class="merge-arrow">{icon("merge", 22)}</div><div class="vote winner">'
             f'<span>Sévérité retenue</span><div>{badge(verdict.severity)}</div></div>'
             f'<div class="vote"><span>Confiance</span><strong>{LEVELS.get(verdict.confidence, LEVELS["UNKNOWN"])[0]}</strong></div></div>')
    section(st, "Comment lire ce verdict ?")
    names = {"agreement": "Accord", "disagreement": "Désaccord", "partial_agreement": "Accord partiel",
             "single_source": "Une seule source", "incomplete": "Données incomplètes"}
    severity = names.get(verdict.scanner_agreement.get("severity"), "Indéterminé")
    cwe = names.get(verdict.scanner_agreement.get("cwe"), "Indéterminé")
    quality = {
        "strong": "Les analyseurs indiquent l’origine des données et leur destination.",
        "adequate": "La règle, la ligne et la faiblesse sont connues. Il reste à vérifier le trajet des données.",
        "limited": "La règle et la ligne sont connues. Le type de faiblesse ou le trajet des données reste à préciser.",
        "incomplete": "Des informations essentielles manquent. Consultez les alertes d’origine.",
    }
    reason = "Le niveau signalé par cet analyseur est conservé."
    if len(verdict.evidence) > 1:
        reason = "Le niveau le plus élevé est conservé par prudence."
        if len(verdict.sources) > 1:
            reason += f" {severity} sur la sévérité · {cwe} sur le type de faiblesse."
    grouping = verdict.dedup_reason if len(verdict.evidence) > 1 else "Aucune autre alerte n’a été regroupée avec celle-ci."
    if grouping == "Même fichier, emplacement et CWE":
        grouping = "Les alertes concernent le même emplacement dans le même fichier et le même type de faiblesse (CWE)."
    fact_list(st, [
        ("Regroupement", grouping),
        ("Sévérité", reason),
        ("Confiance", _confidence_summary(verdict)),
        ("Preuves", quality.get(verdict.evidence_quality, verdict.evidence_quality_explanation)),
    ])
    if verdict.manual_review_recommended:
        html(st, f'<div class="notice">{icon("alert", 20)}<div><strong>Vérification humaine recommandée</strong>'
                 '<small>Examinez le code et les données entrantes avant de confirmer la faille.</small></div></div>')
    with st.expander("Justification technique complète"):
        st.text(verdict.rationale)
        st.text(verdict.confidence_rationale)
        st.text("Règle retenue — " + finding.rule_id)
        for reason in verdict.manual_review_reasons:
            st.text(reason)
    audit = get_audit(st)
    if audit and verdict.dedup_id in audit.get("agent_reviews", {}):
        team = audit.get("assisted_review")
        review = (team if team and team["case_id"] == verdict.dedup_id
                  else audit["agent_reviews"][verdict.dedup_id])
        section(st, "Revue des quatre agents", review["checks"][0])
        if st.button("Voir le journal des agents", key="case-to-team", icon=":material/account_tree:"):
            st.session_state["focus_case"] = verdict.dedup_id
            switch_to(st, "method.py")
    _original_evidence(verdict)
    _asvs_details(verdict)
    _ai_review(st, verdict)


def _reset_filters() -> None:
    for key in ("triage-severity", "triage-tool", "triage-cwe", "triage-search", "triage-page"):
        st.session_state.pop(key, None)


def _matching(verdicts):
    with st.container(horizontal=True, vertical_alignment="center", key="filter-line"):
        section(st, "Rechercher un constat")
        st.button("Réinitialiser", icon=":material/restart_alt:", type="tertiary", key="triage-reset", on_click=_reset_filters)
    with st.container(key="triage-controls", gap=None):
        filters = st.columns([2.1, 1, 1.15, 1], gap="small")
    query = filters[0].text_input("Recherche", placeholder="Fichier, règle…", key="triage-search").strip().casefold()
    severity = filters[1].selectbox("Sévérité", ["Toutes", *LEVELS], key="triage-severity",
                                    format_func=lambda v: LEVELS[v][0] if v in LEVELS else v)
    tool = filters[2].selectbox("Analyseur", ["Tous", "Semgrep", "CodeQL", "Plusieurs analyseurs"], key="triage-tool")
    cwes = sorted({cwe for v in verdicts for cwe in v.finding.cwes})
    cwe = filters[3].selectbox("Faiblesse (CWE)", ["Toutes", *cwes], key="triage-cwe")
    results = []
    for v in verdicts:
        if severity != "Toutes" and v.severity != severity:
            continue
        if tool == "Plusieurs analyseurs" and len(v.sources) < 2:
            continue
        if tool in {"CodeQL", "Semgrep"} and not any(tool.casefold() in src.casefold() for src in v.sources):
            continue
        f = v.finding
        if cwe != "Toutes" and cwe not in f.cwes:
            continue
        if query not in " ".join((finding_name(v), f.path, f.rule_id, f.message, *f.cwes)).casefold():
            continue
        results.append(v)
    return results


def _list(verdicts) -> None:
    choices = _matching(verdicts)
    if not choices:
        st.info("Aucun résultat pour ces filtres. Essayez une autre recherche ou réinitialisez les filtres.")
        return
    size = 8
    pages = (len(choices) + size - 1) // size
    if st.session_state.get("triage-page", 1) > pages:
        st.session_state["triage-page"] = 1
    start = (st.session_state.get("triage-page", 1) - 1) * size
    st.caption(f"{len(choices)} sur {len(verdicts)} · Par sévérité décroissante")
    with st.container(key="finding-list", gap=None):
        for index, verdict in enumerate(choices[start:start + size], start):
            f = verdict.finding
            with st.container(key=f"priority-{index}", horizontal=True, vertical_alignment="center", gap="small"):
                html(st, f'<div class="finding-summary full"><span class="square">{icon("sql" if "CWE-89" in f.cwes else "code")}</span>'
                         f'<div><strong>{escape(finding_name(verdict))}</strong><small>{escape(f.path)} · ligne {f.line}</small></div>'
                         f'<div class="origin">{escape(" + ".join(verdict.sources))}<small>{escape(", ".join(f.cwes) or "CWE inconnue")}</small></div>'
                         f'{badge(verdict.severity)}</div>')
                if st.button("Examiner", key=f"inspect-{index}", type="tertiary", icon=":material/chevron_right:"):
                    st.session_state["selected_finding"] = verdict.dedup_id
                    st.rerun()
    if pages > 1:
        st.number_input(f"Page sur {pages}", min_value=1, max_value=pages, step=1, key="triage-page", width=155)


def main() -> None:
    masthead(st)
    audit = get_audit(st)
    if not audit:
        empty_state(st, "Aucun constat", "Commencez par un scan, un import ou une démonstration.")
        return
    verdicts = ordered(audit["verdicts"])
    if audit["status"] in {"failed", "partial", "completed_no_findings"}:
        display_status(st, audit)
    if not verdicts:
        if audit["status"] in {"failed", "partial"}:
            scanner_details(st, audit)
        if st.button("Voir le rapport", icon=":material/description:"):
            switch_to(st, "reports.py")
        return
    selected = st.session_state.get("selected_finding")
    verdict = next((v for v in verdicts if v.dedup_id == selected), None)
    if verdict:
        # Garder les filtres et la page de la liste pendant l’inspection.
        for key in ("triage-severity", "triage-tool", "triage-cwe", "triage-search", "triage-page"):
            if key in st.session_state:
                st.session_state[key] = st.session_state[key]
        _finding_detail(verdict)
        return
    header(st, "Constats", "Ouvrez un constat pour comparer les alertes d’origine et comprendre la priorité retenue.")
    totals(st, [("Constats uniques", len(verdicts), "layers"),
                ("Plusieurs outils", sum(len(v.sources) > 1 for v in verdicts), "merge"),
                ("Sévérité élevée", sum(v.severity == "HIGH" for v in verdicts), "shield"),
                ("Critiques", sum(v.severity == "CRITICAL" for v in verdicts), "alert")])
    _list(verdicts)
    st.caption("Chaque constat reste à vérifier dans le code. Les pistes ASVS ne constituent pas une certification.")


main()
