"""Configuration de la navigation multipage Streamlit."""
from __future__ import annotations

from pathlib import Path

import streamlit as st

from ..ai_agent import load_project_env
from .theme import apply_theme


def run() -> None:
    load_project_env()
    st.set_page_config(page_title="Code Audit · SAST", page_icon=":material/security:", layout="wide", initial_sidebar_state="collapsed")
    apply_theme(st)
    pages = Path(__file__).with_name("pages")
    accueil = st.Page(str(pages / "home.py"), title="Accueil", icon=":material/home:", default=True)
    atelier = st.Page(str(pages / "analysis.py"), title="Atelier d’analyse", icon=":material/terminal:")
    constats = st.Page(str(pages / "findings.py"), title="Constats", icon=":material/rule:")
    methode = st.Page(str(pages / "method.py"), title="Agents & méthode", icon=":material/hub:")
    rapports = st.Page(str(pages / "reports.py"), title="Rapports", icon=":material/description:")
    evaluation = st.Page(str(pages / "evaluation.py"), title="Évaluation & Benchmarks", icon=":material/monitoring:")
    page = st.navigation([accueil, atelier, constats, evaluation, methode, rapports], position="top", expanded=False)
    page.run()
