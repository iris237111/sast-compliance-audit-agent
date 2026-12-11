"""Composants partagés de navigation et de résultats."""
from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from ..core import Finding, Verdict, arbitrate
from .theme import apply_theme


PIPELINE = ("Lanceur-Analyseurs", "Déduplicateur", "Évaluateur-Sévérité", "Rédacteur-ASVS")


def masthead(st) -> None:
    apply_theme(st)
    st.markdown("<div class='masthead'><div class='brand'>CODE AUDIT<sup>®</sup></div><div class='brand-sub'>Sécurité applicative · SAST</div><div class='mast-right'><span class='live-dot'>●</span>Session locale</div></div>", unsafe_allow_html=True)


def header(st, kicker: str, title: str, description: str, tag: str = "") -> None:
    st.markdown(f"<div class='page-head'><div><div class='eyebrow'>{escape(kicker)}</div><h1 class='page-title'>{escape(title)}</h1><div class='page-desc'>{escape(description)}</div></div><div class='run-tag'>{escape(tag or run_label(st))}</div></div>", unsafe_allow_html=True)


def run_label(st) -> str:
    return st.session_state.get("sast_run_label", "ESPACE DE TRAVAIL")


def set_run(st, label: str, findings: list[Finding], execution: dict[str, Any] | None = None) -> None:
    st.session_state["sast_run_label"] = label
    st.session_state["sast_scan_findings"] = findings
    st.session_state["sast_scan_execution"] = execution or {}


def get_verdicts(st) -> list[Verdict]:
    return arbitrate(st.session_state.get("sast_scan_findings", []))


def pipeline(st) -> None:
    nodes = "<span class='pipeline-label'>Chaîne d’arbitrage</span>"
    for index, label in enumerate(PIPELINE, 1):
        nodes += f"<span class='pipeline-node'><i>{index:02}</i>{escape(label)}</span>"
        if index < len(PIPELINE):
            nodes += "<span class='pipeline-link'></span>"
    st.markdown(f"<div class='pipeline'>{nodes}</div>", unsafe_allow_html=True)


def empty_state(st, title: str, copy: str, page: str = "Atelier d’analyse") -> None:
    st.markdown(f"<div class='empty-state'><div class='empty-state-mark'>◌</div><div class='empty-state-title'>{escape(title)}</div><div class='empty-state-copy'>{escape(copy)}</div></div>", unsafe_allow_html=True)
    st.page_link(str(Path(__file__).with_name("pages") / "analysis.py"), label=f"Ouvrir {page}  →", icon=":material/arrow_forward:")


def switch_to(st, page: str) -> None:
    """Navigue vers une page déjà enregistrée dans st.navigation."""
    st.switch_page(str(Path(__file__).with_name("pages") / page))

