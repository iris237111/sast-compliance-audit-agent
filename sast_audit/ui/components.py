"""Composants partagés de navigation et de résultats."""
from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from ..core import Finding, Verdict
from .theme import apply_theme
from .state import build_audit


PIPELINE = ("Lanceur-Analyseurs", "Déduplicateur", "Évaluateur-Sévérité", "Rédacteur-ASVS")


def masthead(st) -> None:
    apply_theme(st)
    st.markdown("<div class='masthead'><div class='brand'>CODE AUDIT<sup>®</sup></div><div class='brand-sub'>Sécurité applicative · SAST</div><div class='mast-right'><span class='live-dot'>●</span>Session locale</div></div>", unsafe_allow_html=True)


def header(st, kicker: str, title: str, description: str, tag: str = "") -> None:
    st.markdown(f"<div class='page-head'><div><div class='eyebrow'>{escape(kicker)}</div><h1 class='page-title'>{escape(title)}</h1><div class='page-desc'>{escape(description)}</div></div><div class='run-tag'>{escape(tag or run_label(st))}</div></div>", unsafe_allow_html=True)


def run_label(st) -> str:
    return st.session_state.get("sast_run_label", "ESPACE DE TRAVAIL")


def clear_audit(st) -> None:
    """Isole une nouvelle exécution des résultats et avis de la précédente."""
    st.session_state.pop("sast_audit", None)
    st.session_state.pop("sast_scan_findings", None)
    st.session_state.pop("sast_scan_execution", None)
    st.session_state.pop("sast_run_label", None)
    st.session_state.pop("sast_ai_reviews", None)


def store_result(st, result, *, mode: str, label: str, raw_reports: dict[str, Any] | None = None,
                 warnings: list[str] | None = None) -> dict[str, Any]:
    """Enregistre le résultat complet de l’orchestrateur comme état d’audit unique."""
    clear_audit(st)
    findings = [finding for group in result.groups for finding in group.findings]
    audit = build_audit(findings, mode=mode, label=label,
                        execution=result.report.get("execution", {}), raw_reports=raw_reports,
                        warnings=warnings, orchestration=result)
    st.session_state["sast_audit"] = audit
    st.session_state["sast_run_label"] = label
    st.session_state["sast_scan_findings"] = audit["normalized_findings"]
    st.session_state["sast_scan_execution"] = audit["execution"]
    return audit


def set_run(st, label: str, findings: list[Finding], execution: dict[str, Any] | None = None,
            *, mode: str = "demo", raw_reports: dict[str, Any] | None = None,
            warnings: list[str] | None = None) -> None:
    """Compatibilité UI : orchestre une liste normalisée et enregistre son audit complet."""
    from ..orchestrator import SASTOrchestrator
    result = SASTOrchestrator().run(findings, execution=execution)
    audit = build_audit(findings, mode=mode, label=label, execution=execution,
                        raw_reports=raw_reports, warnings=warnings, orchestration=result)
    clear_audit(st)
    st.session_state["sast_audit"] = audit
    st.session_state["sast_run_label"] = label
    st.session_state["sast_scan_findings"] = findings
    st.session_state["sast_scan_execution"] = execution or {}


def get_audit(st) -> dict[str, Any] | None:
    return st.session_state.get("sast_audit")


def get_verdicts(st) -> list[Verdict]:
    audit = get_audit(st)
    return list(audit["verdicts"]) if audit else []


def render_agent_execution(st) -> None:
    """Montre les compteurs réellement produits par les quatre agents."""
    audit = get_audit(st)
    if not audit:
        return
    stages = {stage["agent"]: stage for stage in audit["stages"]}
    st.markdown("<div class='section-title'>Exécution des agents</div><div class='section-copy'>Étapes terminées observées dans le résultat de l’orchestrateur; aucun temps intermédiaire n’est simulé.</div>", unsafe_allow_html=True)
    launcher = stages.get("Lanceur-Analyseurs", {})
    if audit["warnings"]:
        for warning in audit["warnings"]:
            st.error(f"État d’exécution : {warning}")
    launcher_cols = st.columns(2, gap="medium")
    analyzers = launcher.get("analyzers", [])
    for index, name in enumerate(("Semgrep", "CodeQL")):
        item = next((value for value in analyzers if value.get("tool") == name), None)
        if item:
            status = item.get("status", "inconnu")
            detail = f"{status} · version {item.get('version') or 'Non disponible'} · {item.get('duration_seconds') if item.get('duration_seconds') is not None else 'Non disponible'} s · {item.get('finding_count', 'Non disponible')} signalement(s) bruts"
            if item.get("error"):
                detail += f"\n\nErreur : {item['error']}"
        elif audit["mode"] == "demo":
            detail = "Non exécuté · données de démonstration · les constats ne proviennent pas d’un scan réel."
        else:
            detail = "Non fourni pour cet audit."
        with launcher_cols[index]:
            st.markdown(f"<div class='surface-card'><div class='eyebrow'>Agent 01 · {escape(name)}</div><div class='surface-card-title'>{escape(detail).replace(chr(10), '<br>')}</div><div class='detail-value'>Mode : {escape(audit['label'])}</div></div>", unsafe_allow_html=True)
    duplicate = stages.get("Déduplicateur", {})
    arbitration = stages.get("Évaluateur-Sévérité", {})
    asvs = stages.get("Rédacteur-ASVS", {})
    cards = st.columns(3, gap="medium")
    with cards[0]:
        st.markdown(f"<div class='surface-card'><div class='eyebrow'>Agent 02 · Déduplication</div><div class='detail-value'>Entrées : {duplicate.get('input_findings', 0)} · Uniques : {duplicate.get('unique_findings', 0)}<br>Fusionnés : {duplicate.get('merged_finding_count', 0)} · Candidats incertains : {duplicate.get('uncertain_match_count', 0)}</div></div>", unsafe_allow_html=True)
    with cards[1]:
        verdicts = audit["verdicts"]
        confidence = {level: sum(v.confidence == level for v in verdicts) for level in ("HIGH", "MEDIUM", "LOW", "UNKNOWN")}
        severity = {level: sum(v.severity == level for v in verdicts) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")}
        st.markdown(f"<div class='surface-card'><div class='eyebrow'>Agent 03 · Arbitrage</div><div class='detail-value'>Évalués : {arbitration.get('item_count', 0)} · Désaccords sévérité : {arbitration.get('severity_disagreements', 0)} · CWE : {arbitration.get('cwe_disagreements', 0)}<br>Revue manuelle : {arbitration.get('manual_review_recommended', 0)}<br>Confiance : {confidence}</div></div>", unsafe_allow_html=True)
        st.caption(f"Répartition des sévérités : {severity}")
    with cards[2]:
        mappings = [mapping for verdict in audit["verdicts"] for mapping in verdict.asvs_mappings]
        direct = sum(mapping.get("mapping_type") == "direct_candidate" for mapping in mappings)
        contextual = sum(mapping.get("mapping_type") == "contextual_candidate" for mapping in mappings)
        st.markdown(f"<div class='surface-card'><div class='eyebrow'>Agent 04 · Rédaction ASVS</div><div class='detail-value'>Avec piste : {asvs.get('mapped_findings', 0)} · Sans piste : {asvs.get('unmapped_findings_require_manual_review', 0)}<br>Candidates directes : {direct} · Contextuelles : {contextual}<br>Rapport généré : oui · ASVS {asvs.get('asvs_version', '5.0.0')}</div></div>", unsafe_allow_html=True)
    with st.expander("Détails des décisions de fusion"):
        groups = duplicate.get("groups", [])
        if not groups:
            st.caption("Aucun groupe de constats n’a été produit.")
        for group in groups:
            st.write(f"{group.get('dedup_id')} · {group.get('finding_count')} constat(s)")
            st.write("Raisons de fusion : " + ("; ".join(group.get("match_reasons", [])) or "Aucune fusion certaine"))
            for reason in group.get("uncertain_matches", []):
                st.caption(f"Rapprochement incertain conservé séparément : {reason}")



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

