"""Tableau de bord d’accueil construit depuis l’audit courant."""
from __future__ import annotations

from html import escape

import streamlit as st

from sast_audit.cli import _demo
from sast_audit.ui.components import get_audit, get_verdicts, masthead, set_run, switch_to


AGENT_ROLES = (
    ("01", "Lanceur-Analyseurs", "Exécution & collecte"),
    ("02", "Déduplicateur", "Normalisation & fusion"),
    ("03", "Évaluateur-Sévérité", "Arbitrage & confiance"),
    ("04", "Rédacteur-ASVS", "Conformité & rapports"),
)


def _metric(label: str, value: str | int, note: str, accent: str = "") -> str:
    extra = f" style='color:{accent}'" if accent else ""
    return ("<div class='kpi-card'><div class='kpi-label'>" + escape(label) +
            "</div><div class='kpi-value'" + extra + ">" + escape(str(value)) +
            "</div><div class='kpi-note'>" + escape(note) + "</div></div>")


def _status_label(audit: dict | None, stage: dict | None) -> str:
    if not audit:
        return "Prêt"
    if audit["mode"] == "demo":
        return "Exemple"
    status = (stage or {}).get("status", "inconnu")
    return {"success": "Terminé", "imported": "Importé", "partial": "Partiel",
            "failed": "Échec", "not_recorded": "Non lancé"}.get(status, "Non lancé")


def _agent_detail(index: int, audit: dict | None, stages: dict) -> str:
    if not audit:
        return "Disponible dans le pipeline d’analyse."
    stage = stages.get(AGENT_ROLES[index][1], {})
    if index == 0:
        analyzers = stage.get("analyzers", [])
        if not analyzers:
            return "Données de démonstration; aucun scanner exécuté."
        return " · ".join(f"{item.get('tool', 'Analyseur')} : {item.get('status', 'inconnu')}"
                          for item in analyzers)
    if index == 1:
        return (f"{stage.get('input_findings', 0)} entrées · {stage.get('unique_findings', 0)} uniques · "
                f"{stage.get('merged_finding_count', 0)} fusionnés")
    if index == 2:
        return (f"{stage.get('item_count', 0)} verdict(s) · "
                f"{stage.get('severity_disagreements', 0)} désaccord(s) de sévérité")
    return (f"{stage.get('mapped_findings', 0)} piste(s) · "
            f"{stage.get('unmapped_findings_require_manual_review', 0)} à revoir · rapport prêt")


def main() -> None:
    masthead(st)
    audit = get_audit(st)
    verdicts = get_verdicts(st)
    stages = {stage.get("agent"): stage for stage in (audit or {}).get("stages", [])}

    st.markdown(
        "<div class='eyebrow'>SÉCURITÉ APPLICATIVE · WORKSPACE</div>"
        "<h1 class='hero-title'>Deux analyseurs.<br><span class='hero-fade'>Un seul verdict.</span></h1>"
        "<p class='hero-copy'>Plateforme d’intelligence de sécurité et de conformité du code. "
        "Semgrep et CodeQL alimentent un arbitrage traçable, prêt pour la revue.</p>",
        unsafe_allow_html=True,
    )
    mode = (audit or {}).get("label", "Aucun audit dans cette session")
    status = (audit or {}).get("status", "workspace prêt")
    st.markdown(
        "<div class='badge-row'><span class='soft-badge'>Pipeline · 4 agents déterministes</span>"
        "<span class='soft-badge'>OWASP ASVS · 5.0.0</span>"
        f"<span class='soft-badge'>Audit · {escape(status)}</span>"
        f"<span class='soft-badge'>Espace · {escape(mode)}</span></div>",
        unsafe_allow_html=True,
    )
    actions = st.columns([1, 1, 1, 3])
    if actions[0].button("Nouvelle analyse", type="primary", key="home-new-analysis"):
        st.session_state["analysis_mode"] = "Analyser un dépôt"
        switch_to(st, "analysis.py")
    if actions[1].button("Importer des rapports", key="home-import-reports"):
        st.session_state["analysis_mode"] = "Importer des rapports"
        switch_to(st, "analysis.py")
    if actions[2].button("Voir une démo", key="home-load-demo"):
        set_run(st, "DÉMO · EXEMPLE", _demo())
        switch_to(st, "analysis.py")

    st.markdown("<div class='section-title'>Vue d’ensemble</div><div class='section-copy'>Les indicateurs suivent l’audit de cette session; aucun score fictif n’est affiché.</div>", unsafe_allow_html=True)
    if audit:
        high = sum(v.severity in {"CRITICAL", "HIGH"} for v in verdicts)
        values = [
            _metric("Alertes brutes", audit["raw_findings_count"], "Résultats importés ou émis par les outils"),
            _metric("Constats uniques", len(verdicts), "Après déduplication et arbitrage"),
            _metric("Sévérité élevée", high, "Critiques + élevés", "#FF9A73" if high else ""),
            _metric("Doublons fusionnés", audit["deduplication"].get("merged_finding_count", 0), "Sources conservées dans le détail"),
        ]
    else:
        values = [_metric(name, "—", "Aucune analyse dans cette session") for name in
                  ("Alertes brutes", "Constats uniques", "Sévérité élevée", "Doublons fusionnés")]
    cols = st.columns(4, gap="small")
    for col, value in zip(cols, values):
        with col:
            st.markdown(value, unsafe_allow_html=True)

    section_left, section_right = st.columns([1.05, .95], gap="large")
    with section_left:
        st.markdown("<div class='section-title'>Distribution de sévérité</div><div class='section-copy'>Les alertes restent à confirmer par une personne.</div>", unsafe_allow_html=True)
        palette = {"CRITICAL": "#FF655D", "HIGH": "#FF784D", "MEDIUM": "#E7A847", "LOW": "#68B994"}
        names = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne", "LOW": "Faible"}
        counts = {level: sum(v.severity == level for v in verdicts) for level in palette}
        maximum = max(counts.values(), default=0)
        if not audit:
            st.markdown("<div class='empty-state'><div class='empty-state-title'>Aucune mesure disponible</div><div class='empty-state-copy'>Lance une analyse ou importe des résultats pour afficher la répartition.</div></div>", unsafe_allow_html=True)
        else:
            rows = "".join(
                "<div class='severity-row'><span class='severity-name'>" + names[level] +
                "</span><div class='severity-track'><div class='severity-fill' style='width:" +
                (f"{counts[level] / maximum * 100:.0f}%" if maximum else "0%") +
                ";background:" + palette[level] + "'></div></div><span class='severity-count'>" +
                str(counts[level]) + "</span></div>" for level in palette
            )
            st.markdown(f"<div class='surface-card'>{rows}</div>", unsafe_allow_html=True)

    with section_right:
        st.markdown("<div class='section-title'>Résumé de l’audit</div><div class='section-copy'>Statut et identité de la session de travail.</div>", unsafe_allow_html=True)
        if audit:
            st.markdown(
                "<div class='surface-card'><div class='detail-field'>État</div><div class='detail-value'>" +
                escape(audit["status"]) + " · " + escape(audit["label"]) +
                "</div><div class='detail-field'>Identifiant</div><div class='detail-value evidence-code'>" +
                escape(audit["audit_id"]) + "</div><div class='detail-field'>Créé</div><div class='detail-value'>" +
                escape(audit["timestamp"]) + "</div><div class='detail-field'>Limite</div>"
                "<div class='detail-value'>Un résultat vide ou une analyse partielle ne garantit pas l’absence de vulnérabilités.</div></div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown("<div class='empty-state'><div class='empty-state-title'>Workspace prêt</div><div class='empty-state-copy'>Démarre une analyse, importe Semgrep JSON ou CodeQL SARIF, ou explore une démo.</div></div>", unsafe_allow_html=True)

    st.markdown("<div class='section-title'>Pipeline d’analyse</div><div class='section-copy'>Étapes, compteurs et états proviennent de l’objet d’orchestration courant.</div>", unsafe_allow_html=True)
    cards = st.columns(4, gap="small")
    for index, (number, name, role) in enumerate(AGENT_ROLES):
        stage = stages.get(name)
        count = (stage or {}).get("item_count")
        label = _status_label(audit, stage)
        detail = _agent_detail(index, audit, stages)
        count_suffix = f" · {count} élément(s) traité(s)" if count is not None and index in (1, 2, 3) else ""
        with cards[index]:
            st.markdown(
                f"<div class='agent-step'><div class='agent-index'>AGENT {number}</div>"
                f"<div class='agent-title'>{escape(name)}</div><div class='agent-role'>{escape(role)}</div>"
                f"<div class='agent-detail'>{escape(detail + count_suffix)}</div>"
                f"<span class='agent-status'>{escape(label)}</span></div>", unsafe_allow_html=True,
            )

    st.markdown(
        "<div class='footer'><span>SAST · Sécurité applicative</span>"
        "<span>OWASP Benchmark & Juliet · résultats historiques documentés</span></div>",
        unsafe_allow_html=True,
    )


main()
