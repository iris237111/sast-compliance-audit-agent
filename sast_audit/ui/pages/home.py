"""Vue d’ensemble de l’audit de session et confrontation des verdicts."""
from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import PurePosixPath

import streamlit as st

from sast_audit.ui.artwork import streams
from sast_audit.ui.components import (
    LEVELS, audit_time, badge, display_status, finding_name, get_audit, html, icon,
    masthead, ordered, section, switch_to,
)


def _heading(audit) -> None:
    if not audit:
        context = "Choisissez la source des alertes à examiner."
    elif audit["mode"] == "demo":
        context = "Données simulées · Aucun analyseur exécuté"
    else:
        context = ("Import du " if audit["mode"] == "import" else "Analyse du ") + audit_time(audit)
    with st.container(horizontal=True, vertical_alignment="center", key="overview-head", gap="small"):
        html(st, '<div class="page-heading"><h1>Synthèse de l’audit</h1>'
                 f'<p>{context}</p></div>')
        if st.button("Importer", icon=":material/upload:", key="home-import-reports"):
            st.session_state["analysis_mode"] = "Importer"
            switch_to(st, "analysis.py")
        if st.button("Nouvelle analyse", icon=":material/add:", type="primary", key="home-new-analysis"):
            st.session_state["analysis_mode"] = "Démonstration" if st.session_state["prisme_hosted"] else "Scanner un dépôt"
            switch_to(st, "analysis.py")


def _quantity(n, singular, plural):
    return f"{n} {singular if n == 1 else plural}"


def _flow(audit) -> None:
    verdicts = audit["verdicts"]
    counts = Counter(f.tool.casefold() for f in audit["normalized_findings"])
    sources = []
    for name, glyph in (("Semgrep", "scan"), ("CodeQL", "code")):
        count = counts[name.casefold()]
        record = audit["execution"].get(name, {})
        if record.get("status") == "failed":
            info = "Échec"
        elif count or record.get("status") in {"success", "imported"}:
            info = _quantity(count, "alerte", "alertes")
        else:
            info = "Non fourni" if audit["mode"] == "import" else "Indisponible"
        state = "" if count else " muted"
        sources.append(f'<div class="source{state}"><span>{icon(glyph, 23)}</span><div>'
                       f'<strong>{name}</strong><small>{info}</small></div></div>')
    n = len(verdicts)
    rays = streams(bool(counts["semgrep"]), bool(counts["codeql"]), bool(n))
    merged = audit["deduplication"].get("merged_finding_count", 0)
    stats = [
        ("scan", _quantity(audit["raw_findings_count"], "alerte brute", "alertes brutes")),
        ("merge", _quantity(merged, "doublon fusionné", "doublons fusionnés")),
        ("alert", _quantity(sum(v.scanner_agreement.get("severity") == "disagreement" for v in verdicts),
                            "désaccord de sévérité", "désaccords de sévérité")),
    ]
    facts = ''.join(f'<span>{icon(symbol, 17)}{text}</span>' for symbol, text in stats)
    with st.container(key="fusion", gap=None):
        html(st, f'<div class="optics"><div class="sources">{"".join(sources)}</div>'
                 '<div class="beams" aria-hidden="true">'
                 f'<div class="filaments" style="background-image:{rays}"></div>'
                 '<div class="crystal"></div></div>'
                 f'<div class="outcome"><strong>{n}</strong><span>'
                 f'{"constat unique" if n == 1 else "constats uniques"}</span></div></div>')
        with st.container(key="flow-footer", horizontal=True, vertical_alignment="center", gap="small"):
            html(st, f'<div class="flow-facts">{facts}</div>')
            if st.button("Comprendre la fusion", type="tertiary", key="home-agents", icon=":material/account_tree:"):
                switch_to(st, "method.py")


def _levels(verdict, scanner) -> str:
    levels = verdict.original_severities.get(scanner, [])
    labels = " ".join(escape(LEVELS.get(level, LEVELS["UNKNOWN"])[0]) for level in levels)
    value = labels or '<span class="no-vote" title="Aucune alerte associée">—</span>'
    return f'<span class="rating"><small>{scanner}</small>{value}</span>'


def _priorities(verdicts) -> None:
    with st.container(key="priorities", gap=None):
        with st.container(horizontal=True, vertical_alignment="center", key="priorities-title"):
            html(st, "<h2>Constats prioritaires</h2>")
            if st.button("Tout voir", icon=":material/arrow_forward:", type="tertiary", key="see-findings"):
                st.session_state.pop("selected_finding", None)
                switch_to(st, "findings.py")
        html(st, '<div class="compare legend"><span>Constat</span><span>Semgrep</span>'
                 '<span>CodeQL</span><span>Sévérité retenue</span></div>')
        for index, verdict in enumerate(ordered(verdicts)[:3]):
            finding = verdict.finding
            name = finding_name(verdict)
            location = f"{PurePosixPath(finding.path.replace(chr(92), '/')).name}:{finding.line}"
            symbol = "sql" if "CWE-89" in finding.cwes else "terminal"
            weakness = ", ".join(finding.cwes)
            with st.container(key=f"priority-{index}", horizontal=True, vertical_alignment="center", gap=None):
                html(st, f'<div class="compare entry"><div class="issue"><span class="square">{icon(symbol, 20)}</span>'
                         f'<div><strong>{escape(name)}</strong><small>{escape(location)}'
                         f'{" · " + escape(weakness) if weakness else ""}</small></div></div>'
                         f'{_levels(verdict, "Semgrep")}{_levels(verdict, "CodeQL")}'
                         f'<div class="retained">{badge(verdict.severity)}</div></div>')
                if st.button("Ouvrir " + name, icon=":material/chevron_right:", key=f"open-{index}", type="tertiary"):
                    st.session_state["selected_finding"] = verdict.dedup_id
                    switch_to(st, "findings.py")


def _distribution(verdicts) -> None:
    counts = Counter(v.severity for v in verdicts)
    legend = ''.join(
        f'<span><i style="background:{color}"></i>{label} <b>{counts[level]}</b></span>'
        for level, (label, color) in LEVELS.items()
        if counts[level] or level not in {"INFO", "UNKNOWN"}
    )
    with st.container(horizontal=True, vertical_alignment="center", key="summary-footer"):
        html(st, f'<div class="distribution" aria-label="Répartition par sévérité">{legend}</div>')
        if st.button("Voir le rapport", icon=":material/description:", key="home-report"):
            switch_to(st, "reports.py")


def main() -> None:
    masthead(st)
    audit = get_audit(st)
    _heading(audit)
    if not audit:
        section(st, "Aucun audit en cours", "Lancez une analyse, importez un rapport ou ouvrez le guide de démo.")
        return
    if audit["mode"] != "demo":
        display_status(st, audit)
    if audit["status"] == "failed":
        if st.button("Examiner les erreurs", key="failed-report"):
            switch_to(st, "reports.py")
        return
    _flow(audit)
    if audit["verdicts"]:
        _priorities(audit["verdicts"])
    _distribution(audit["verdicts"])


main()
