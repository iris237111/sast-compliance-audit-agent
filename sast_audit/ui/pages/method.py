"""Parcours pédagogique des quatre agents et trace du dernier audit."""
from __future__ import annotations

from html import escape

import streamlit as st

from sast_audit.ui.components import (
    PIPELINE, display_status, get_audit, header, html, icon, masthead,
    render_agent_execution, section, switch_to,
)
from sast_audit.ui.team import show_review


STEPS = [
    ("scan", "Collecter les alertes", "Le lanceur lit les rapports importés ou démarre Semgrep et CodeQL en parallèle. Il traduit chaque alerte dans un format commun."),
    ("merge", "Regrouper les doublons", "Le déduplicateur compare les fichiers, les lignes, les empreintes et la catégorie de faiblesse (CWE). En cas de doute, il garde les alertes séparées."),
    ("shield", "Déterminer la priorité", "L’évaluateur conserve la sévérité la plus élevée. Il évalue la confiance séparément, selon les preuves et les désaccords entre outils."),
    ("file", "Préparer le rapport", "Le rédacteur associe les faiblesses connues aux exigences OWASP ASVS 5.0.0 à vérifier et propose des corrections."),
]


def main() -> None:
    masthead(st)
    header(st, "Les quatre agents", "Suivez les décisions, les demandes de réexamen et les contrôles proposés pour chaque constat.")
    audit = get_audit(st)
    if audit:
        display_status(st, audit)
        assisted = audit.get("assisted_review")
        if assisted and assisted.get("provider") == "Groq":
            model = assisted.get("model") or "modèle configuré"
            accepted = assisted.get("accepted", 0)
            st.success(f"Revue agentique Groq active · {accepted} décision(s) acceptée(s) · {model}. "
                       "Les verdicts Semgrep/CodeQL restent déterministes.")
        elif assisted and assisted.get("fallback"):
            st.warning("La revue Groq a été relayée localement : " + assisted["fallback"])
    if audit and audit.get("agent_reviews"):
        journal, roles = st.tabs(["Journal de l’audit", "Rôle des agents"])
        with journal:
            show_review(st, audit)
        with roles:
            _roles(audit)
    else:
        _roles(audit)
    with st.container(horizontal=True):
        if audit and audit["verdicts"] and st.button("Examiner les constats", type="primary", icon=":material/policy:"):
            st.session_state.pop("selected_finding", None)
            switch_to(st, "findings.py")
        if audit and st.button("Ouvrir le rapport", icon=":material/description:"):
            switch_to(st, "reports.py")
    _details(audit)


def _roles(audit) -> None:
    outputs = []
    if audit and audit["status"] != "failed":
        stages = {item["agent"]: item for item in audit["stages"]}
        outputs = [
            ("Alertes", stages[PIPELINE[0]]["item_count"]),
            ("Constats uniques", stages[PIPELINE[1]]["unique_findings"]),
            ("Désaccord de sévérité" if stages[PIPELINE[2]]["severity_disagreements"] == 1
             else "Désaccords de sévérité", stages[PIPELINE[2]]["severity_disagreements"]),
            ("Constats avec piste ASVS", stages[PIPELINE[3]]["mapped_findings"]),
        ]
    rows = []
    for i, (symbol, name, text) in enumerate(STEPS):
        result = f'<div class="step-output"><strong>{outputs[i][1]}</strong>{outputs[i][0]}</div>' if outputs else ""
        rows.append(f'<div class="step"><div class="square">{icon(symbol, 23)}</div>'
                    f'<div><div class="step-id">{escape(PIPELINE[i])}</div>'
                    f'<h2>{escape(name)}</h2><p>{escape(text)}</p></div>{result}</div>')
    html(st, '<div class="step-list">' + "".join(rows) + '</div>')


def _details(audit) -> None:
    section(st, "Pour aller plus loin")
    if audit:
        with st.expander("Détail des quatre étapes pour cet audit"):
            render_agent_execution(st)
    with st.expander("Quand deux alertes sont-elles regroupées ?"):
        st.write("Le chemin normalisé doit être identique. Les agents recherchent une empreinte commune, une même ligne avec un CWE commun ou des lignes proches avec un CWE partagé et des messages suffisamment similaires.")
        st.write("La tolérance est de deux lignes. Chaque paire du groupe doit être compatible. Les rapprochements incertains restent séparés et sont signalés.")
    with st.expander("Pourquoi la confiance peut-elle être faible si la sévérité est élevée ?"):
        st.write("La sévérité décrit la gravité potentielle. La confiance reflète l’accord et la qualité des preuves. Deux outils peuvent signaler le même problème et proposer des niveaux différents.")
        st.write("Un désaccord sur la sévérité limite la confiance à MEDIUM. Des CWE incompatibles, des preuves incomplètes ou une confiance source faible ou inconnue la ramènent à LOW.")
        st.write("HIGH nécessite des outils distincts, des sévérités et CWE concordants, une empreinte commune et des traces de flux complètes. La revue humaine reste nécessaire.")
    with st.expander("Où intervient l’intelligence artificielle ?"):
        st.write("En local, les rôles appliquent des règles. Avec votre accord, chaque rôle consulte Groq pour choisir parmi des actions autorisées. Prisme exécute ces contrôles sur les preuves de l’audit.")
        st.write("S’il y a un doute, l’évaluateur demande un autre contrôle, lit sa réponse et transmet le dossier au rédacteur. Une seule boucle est autorisée par revue. Aucun nouveau scan n’est déclenché.")
        st.write("L’avis textuel de la fiche reste indépendant. La sévérité et la confiance suivent toujours les règles locales.")
    with st.expander("Que prouvent les mesures et les références ASVS ?"):
        st.write("Les benchmarks mesurent la détection sur les seuls cas évalués. Sur Juliet, la sélection couvre 766 fichiers. Le mini-exemple distingue les données simulées et une exécution réelle sur deux fichiers.")
        st.write("Une alerte est une piste à vérifier dans le code. Les exigences ASVS associées ne certifient pas la conformité de l’application.")


main()
