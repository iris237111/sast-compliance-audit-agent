"""Navigation de Prisme et contexte partagé des six pages."""
from __future__ import annotations

from pathlib import Path

import streamlit as st

from ..ai_agent import load_project_env
from ..cli import _demo
from .access import logout_button, require_login
from .components import get_audit, html, set_run, switch_to
from .theme import apply_theme


def _guide() -> None:
    with st.popover("Guide de démo", icon=":material/play_circle:", width="stretch"):
        st.markdown("**Présenter un arbitrage en trois étapes**")
        st.write("1. Chargez l’exemple. Les trois alertes sont simulées. Deux concernent le même problème.")
        st.write("2. Ouvrez **Injection SQL**. Semgrep indique une sévérité moyenne et CodeQL une sévérité élevée.")
        st.write("3. Montrez pourquoi l’agent retient le niveau le plus élevé. Ouvrez **Pistes de conformité ASVS** pour expliquer ce qui reste à vérifier dans le code.")
        st.write("Dans **Les quatre agents**, comparez le réexamen du SQL avec la transmission directe de la commande système. Le journal local fonctionne hors ligne.")
        if (get_audit(st) or {}).get("mode") in {"scan", "import"}:
            st.warning("Charger l’exemple remplacera votre audit actuel. Téléchargez d’abord son rapport si vous souhaitez le conserver.")
        if st.button("Charger l’exemple", key="guided-demo", icon=":material/play_arrow:", type="primary"):
            set_run(st, "DÉMO · EXEMPLE", _demo())
            switch_to(st, "findings.py")


def _sidebar(pages, current) -> None:
    with st.sidebar:
        html(st, '<div class="wordmark"><i></i>Prisme<span>SAST</span></div>')
        for section, names in (("Espace de travail", ("home", "analysis", "findings", "reports")),
                               ("Comprendre", ("method", "evaluation"))):
            html(st, f'<div class="nav-section">{section}</div>')
            for name in names:
                page = pages[name]
                active = page.url_path == current.url_path
                with st.container(key="nav-active" if active else f"nav-{name}", gap=None):
                    st.page_link(page, width="stretch")
        with st.container(key="nav-foot", gap="small"):
            _guide()
            if st.session_state["prisme_hosted"]:
                logout_button()
            session = "Session en ligne" if st.session_state["prisme_hosted"] else "Session locale"
            html(st, f'<div class="local"><i></i><div>{session}<small>OWASP ASVS 5.0.0</small></div></div>')


def run(*, hosted: bool = False) -> None:
    st.set_page_config(page_title="Prisme · Audit SAST", page_icon=":material/shield:",
                       layout="wide", initial_sidebar_state="auto")
    st.session_state["prisme_hosted"] = hosted
    apply_theme(st)
    if hosted:
        require_login()
    else:
        load_project_env()
    folder = Path(__file__).with_name("pages")
    pages = {
        name: st.Page(str(folder / f"{name}.py"), title=title, icon=f":material/{icon}:", default=name == "home")
        for name, title, icon in (
            ("home", "Vue d’ensemble", "space_dashboard"),
            ("analysis", "Nouvelle analyse", "add_circle"),
            ("findings", "Constats", "policy"),
            ("reports", "Rapports", "description"),
            ("method", "Les quatre agents", "account_tree"),
            ("evaluation", "Benchmarks", "bar_chart"),
        )
    }
    page = st.navigation(list(pages.values()), position="hidden")
    # Une seule initialisation. Ne jamais remplacer un résultat réel, même vide ou en échec.
    if "prisme_initialized" not in st.session_state:
        if get_audit(st) is None:
            set_run(st, "DÉMO · EXEMPLE", _demo())
        st.session_state["prisme_initialized"] = True
    _sidebar(pages, page)
    st.session_state["prisme_title"] = page.title
    page.run()
