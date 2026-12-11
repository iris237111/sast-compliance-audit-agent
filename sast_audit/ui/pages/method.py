"""Architecture réelle des agents SAST et état du dernier audit."""
from __future__ import annotations

from html import escape

import streamlit as st

from sast_audit.ui.components import (
    get_audit, header, masthead, pipeline, render_agent_execution,
)


AGENTS = [
    ("01", "Lanceur-Analyseurs", "Entrées : dossier source/configuration, ou rapports Semgrep JSON et CodeQL SARIF.",
     "Sorties : statuts, versions, durées, erreurs, rapports bruts et constats normalisés. Les deux scanners sont lancés en parallèle lorsqu’un scan est choisi."),
    ("02", "Déduplicateur", "Entrée : constats normalisés des scanners.",
     "Sortie : groupes conservateurs et raisons vérifiables. Le rapprochement exige le même chemin normalisé et, selon le cas, empreinte identique, même ligne avec CWE commun, ou lignes à deux unités d’écart au plus avec CWE commun et messages suffisamment similaires. Les groupes utilisent une règle complete-link : chaque membre doit correspondre."),
    ("03", "Évaluateur-Sévérité", "Entrée : groupes issus de la déduplication.",
     "Sortie : sévérité maximale conservée, verdicts sources, comparaison séparée des CWE et des sévérités, évaluation qualitative de la preuve, confiance indicative et motifs de revue humaine. Un désaccord ne réduit jamais la sévérité conservatrice."),
    ("04", "Rédacteur-ASVS", "Entrée : CWE du constat arbitré.",
     "Sortie : exigences OWASP ASVS 5.0.0 candidates lorsqu’une correspondance versionnée existe, son type et son rationnel, ainsi que des pistes de correction. Une CWE inconnue reste à examiner manuellement."),
]


def main() -> None:
    masthead(st)
    header(st, "Méthode / agents", "La chambre d’arbitrage", "Quatre étapes déterministes transmettent leurs résultats structurés. Groq fournit uniquement un avis consultatif facultatif.")
    pipeline(st)
    for index, (number, name, incoming, outgoing) in enumerate(AGENTS):
        if index % 2 == 0:
            cols = st.columns(2, gap="large")
        with cols[index % 2]:
            st.markdown(
                f"<div class='agent-step'><div class='agent-index'>AGENT {number} · DÉTERMINISTE</div>"
                f"<div class='agent-title'>{escape(name)}</div>"
                f"<div class='agent-role'>{escape(incoming)}</div>"
                f"<div class='agent-detail'>{escape(outgoing)}</div></div>", unsafe_allow_html=True,
            )

    audit = get_audit(st)
    if audit:
        st.caption("Exécution des agents · valeurs lues dans l’audit de cette session, sans chronométrage ni progrès simulé.")
        render_agent_execution(st)
    else:
        st.info("Aucun audit n’a encore été effectué dans cette session; l’exécution réelle apparaîtra ici après un scan ou un import.")

    st.markdown("<div class='section-title'>Transmission et règles d’arbitrage</div>", unsafe_allow_html=True)
    st.markdown("""
    Le lanceur normalise les rapports avant de les remettre au déduplicateur. Les groupes conservés passent à l’évaluateur de sévérité, puis le rédacteur ajoute les pistes ASVS. Chaque étape expose un résultat structuré; le rapport est produit depuis le même objet d’orchestration que les pages Constats et Rapports.

    - Les preuves de chaque scanner restent consultables après fusion.
    - L’arbitre conserve la sévérité la plus élevée et affiche séparément les divergences de sévérité et de CWE.
    - La confiance est distincte de la sévérité : un désaccord de sévérité réduit la confiance au plus à MEDIUM; un CWE contradictoire, une preuve incomplète ou une confiance source LOW/UNKNOWN la réduisent à LOW. HIGH exige des outils distincts, accord sur sévérité et CWE, preuves fortes et empreinte partagée. Elle n’est jamais une probabilité d’exploitabilité.
    - Les alertes proches mais non suffisamment similaires, les conflits de flux et les désaccords CWE au même emplacement restent séparés et sont signalés.
    - Une exécution partielle garde les résultats du scanner réussi tout en affichant les échecs de l’autre.
    """)

    st.markdown("<div class='section-title'>Évaluation des jeux</div>", unsafe_allow_html=True)
    st.markdown("Les métriques de la page **Évaluation & Benchmarks** sont chargées des fichiers d’évaluation existants. OWASP Benchmark et le sous-ensemble Juliet sont des mesures historiques documentées; la mini-évaluation sépare les fixtures simulées d’une exécution réelle archivée sur deux cas. Aucun score miniature n’est extrapolé à un corpus complet.")

    st.markdown("<div class='section-title'>Assistant IA — Avis consultatif</div>", unsafe_allow_html=True)
    st.markdown("L’appel Groq est facultatif et déclenché par action explicite après consentement. Le projet envoie uniquement des métadonnées limitées, sans code source ni preuve brute. La réponse est liée à l’identifiant de l’audit, traitée comme non fiable et ne peut modifier ni la sévérité, ni la confiance, ni le verdict consolidé. L’IA n’est pas l’un des quatre agents déterministes.")

    st.markdown("<div class='section-title'>Périmètre et limites</div>", unsafe_allow_html=True)
    left, right = st.columns(2, gap="large")
    with left:
        st.markdown("<div class='rationale-card'><strong>Une alerte statique reste à confirmer.</strong><br>Le scan ne prouve ni le chemin d’exploitation ni l’absence de faux positif. Consulte les sources, puits et contexte du programme.</div>", unsafe_allow_html=True)
    with right:
        st.markdown("<div class='rationale-card'><strong>Une piste ASVS n’est pas une certification.</strong><br>Une correspondance CWE–ASVS est une candidate à valider dans le contexte de l’application; un scan statique seul n’établit pas la conformité complète.</div>", unsafe_allow_html=True)


main()
