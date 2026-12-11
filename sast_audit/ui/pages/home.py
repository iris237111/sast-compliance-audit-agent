"""Accueil et présentation du pipeline SAST."""
from __future__ import annotations

import streamlit as st

from sast_audit.asvs import ASVS_MAPPINGS
from sast_audit.cli import _demo
from sast_audit.ui.components import masthead, pipeline, set_run, switch_to


def main() -> None:
    masthead(st)
    left, right = st.columns([1.05, 1], gap="large", vertical_alignment="center")
    with left:
        st.markdown("<div class='eyebrow'>Projet 24 · Chambre d’arbitrage SAST</div><h1 class='hero-title'>Deux analyseurs.<br><span class='hero-fade'>Un seul verdict.</span></h1><p class='hero-copy'>Chaque outil apporte ses propres alertes. Le pipeline les rassemble, rend les désaccords lisibles et conserve les preuves pour la revue.</p><div class='hero-meta'>SEMGREP <span>×</span> CODEQL <span>·</span> ARBITRAGE TRAÇABLE</div>", unsafe_allow_html=True)
        if st.button("Explorer la démo  +", type="primary", key="hero-start", width="content"):
            set_run(st, "DÉMO · EXEMPLE", _demo())
            switch_to(st, "analysis.py")
    with right:
        choices = [
            ("01 · Démo\nVoir un exemple", "home-demo", "DÉMO · EXEMPLE"),
            ("02 · Import\nJSON / SARIF", "home-import", "IMPORT · JSON / SARIF"),
            ("03 · Scanner\nUn dépôt local", "home-scan", "SCAN · LOCAL"),
            ("04 · ASVS\nPistes candidates", "home-asvs", "MÉTHODE · ASVS 5.0"),
            ("05 · Sévérité\nConserver le max.", "home-severity", "POLITIQUE · CONSERVATRICE"),
            ("06 · Revue IA\nAvis facultatif", "home-ai", "IA · CONSULTATIVE"),
        ]
        for row in range(2):
            cols = st.columns(3, gap="small")
            for col, (label, key, target) in zip(cols, choices[row * 3:(row + 1) * 3]):
                if col.button(label, key=key, width="stretch"):
                    if target == "DÉMO · EXEMPLE":
                        set_run(st, target, _demo())
                        switch_to(st, "analysis.py")
                    elif target.startswith("IMPORT") or target.startswith("SCAN"):
                        st.session_state["analysis_mode"] = "Importer des rapports" if target.startswith("IMPORT") else "Analyser un dépôt"
                        switch_to(st, "analysis.py")
                    elif target.startswith("MÉTHODE") or target.startswith("POLITIQUE") or target.startswith("IA"):
                        switch_to(st, "method.py")

    findings = st.session_state.get("sast_scan_findings", [])
    stats = st.columns(4)
    stats[0].metric("Constats uniques", len(__import__("sast_audit.core", fromlist=["arbitrate"]).arbitrate(findings)) if findings else "—", help="Renseigné après une démo, un import ou un scan réel.")
    stats[1].metric("Analyseurs", "02", help="Semgrep et CodeQL.")
    stats[2].metric("Pistes CWE", str(len(ASVS_MAPPINGS)), help="Mappages candidats référencés dans le catalogue du projet; à confirmer selon le contexte.")
    stats[3].metric("Agents déterministes", "04", help="Lanceur, déduplication, arbitrage de sévérité et pistes ASVS.")
    st.markdown("<div class='section-title'>De l’alerte au verdict, sans perdre la trace</div><div class='section-copy'>Quatre étapes déterministes organisent les résultats; l’avis IA reste une option à part.</div>", unsafe_allow_html=True)
    pipeline(st)
    columns = st.columns(3, gap="large")
    principles = [
        ("01", "Conserver le signal", "La sévérité la plus élevée reste visible. Un désaccord entre analyseurs est expliqué, pas effacé."),
        ("02", "Suivre les preuves", "Outil, règle, fichier, CWE et éléments d’origine restent associés au constat consolidé."),
        ("03", "Préparer la revue", "Le pipeline facilite le triage. Une personne confirme le contexte et les pistes ASVS."),
    ]
    for col, (number, title, body) in zip(columns, principles):
        with col:
            st.markdown(f"<div class='principle'><span class='principle-no'>{number}</span><strong>{title}</strong><p>{body}</p></div>", unsafe_allow_html=True)
    st.markdown("<div class='footer'><span>Université Hassan II de Casablanca · FSBM</span><span>Projet 24 · Audit SAST orchestré</span></div>", unsafe_allow_html=True)


main()
