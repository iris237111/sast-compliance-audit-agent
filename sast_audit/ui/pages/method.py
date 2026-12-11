"""Présentation fidèle des agents et de leurs limites."""
from __future__ import annotations

import streamlit as st

from sast_audit.ui.components import header, masthead, pipeline


def main() -> None:
    masthead(st)
    header(st, "Méthode / agents", "La chambre d’arbitrage", "Quatre agents spécialisés déterministes produisent une décision traçable; Groq peut ajouter un avis séparé et facultatif.")
    pipeline(st)
    agents = [
        ("01", "Lanceur-Analyseurs", "Lance ou importe les rapports Semgrep et CodeQL. Conserve les statuts et les éléments produits par les outils."),
        ("02", "Déduplicateur", "Regroupe les alertes selon leurs caractéristiques et conserve les éléments d’origine pour les examiner."),
        ("03", "Évaluateur-Sévérité", "Arbitre les sévérités de façon conservatrice. En cas de désaccord, la valeur maximale est conservée et le désaccord reste signalé."),
        ("04", "Rédacteur-ASVS", "Associe des pistes OWASP ASVS candidates à certaines CWE et indique quand une revue humaine reste nécessaire."),
    ]
    cols = st.columns(2, gap="large")
    for i, (number, name, text) in enumerate(agents):
        with cols[i % 2]:
            st.markdown(f"<div class='surface-card'><div class='eyebrow'>Agent déterministe · {number}</div><h3>{name}</h3><p>{text}</p></div>", unsafe_allow_html=True)
    st.markdown("<div class='section-title'>Politique d’arbitrage</div>", unsafe_allow_html=True)
    st.markdown("""
    - Les preuves et verdicts des analyseurs sont affichés séparément.
    - Les doublons sont rapprochés sur des critères de code et de contexte; la déduplication n’efface pas les sources.
    - La sévérité finale ne descend pas en dessous de la plus élevée déclarée par les analyseurs.
    - Un désaccord de sévérité ou de CWE réduit la confiance et appelle une vérification.
    - La confiance est indicative; elle n’est pas une probabilité d’exploitabilité.
    """)
    st.markdown("<div class='section-title'>Périmètre et limites</div>", unsafe_allow_html=True)
    a, b = st.columns(2, gap="large")
    with a:
        st.markdown("<div class='rationale-card'><strong>Un constat SAST n’est pas une vulnérabilité confirmée.</strong><br>Les alertes statiques peuvent être des faux positifs. Examine le contexte et la preuve source avant toute conclusion.</div>", unsafe_allow_html=True)
    with b:
        st.markdown("<div class='rationale-card'><strong>ASVS n’est pas une certification.</strong><br>Les associations sont des pistes de correspondance à vérifier dans OWASP ASVS 5.0.0; une correspondance CWE ne démontre pas la conformité.</div>", unsafe_allow_html=True)
    st.markdown("<div class='section-title'>Avis IA facultatif</div><p>Le réviseur Groq n’est appelé que sur action explicite. Il reçoit des métadonnées limitées du constat, et sa réponse ne peut ni modifier la sévérité ni la confiance calculées par les règles déterministes.</p>", unsafe_allow_html=True)


main()
