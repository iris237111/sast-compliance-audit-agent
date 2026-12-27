"""Éléments partagés de présentation et gestion de la session d’audit."""
from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any

from ..core import Finding, Verdict
from .state import build_audit

PIPELINE = ("Lanceur-Analyseurs", "Déduplicateur", "Évaluateur-Sévérité", "Rédacteur-ASVS")
LEVELS = {
    "CRITICAL": ("Critique", "#ff6788"), "HIGH": ("Élevée", "#ff9576"),
    "MEDIUM": ("Moyenne", "#efc66a"), "LOW": ("Faible", "#70dec4"),
    "INFO": ("Information", "#83baff"), "UNKNOWN": ("Inconnue", "#99a6ba"),
}
STATUS = {
    "demonstration": "Démonstration", "completed": "Analyse terminée",
    "completed_no_findings": "Aucun constat", "partial": "Analyse partielle", "failed": "Analyse en échec",
}
WEAKNESSES = {
    "CWE-89": "Injection SQL", "CWE-78": "Injection de commandes", "CWE-79": "Injection de script (XSS)",
    "CWE-22": "Traversée de répertoires", "CWE-611": "Entités XML externes", "CWE-918": "Requête côté serveur (SSRF)",
    "CWE-502": "Désérialisation non sécurisée", "CWE-90": "Injection LDAP", "CWE-643": "Injection XPath",
    "CWE-307": "Tentatives de connexion excessives", "CWE-521": "Politique de mots de passe faible",
    "CWE-1336": "Injection de modèles",
}
ICONS = {
    "terminal": "M4 5h16v14H4zM7.5 9l3 3-3 3m5 0h4",
    "alert": "M12 3 2 20h20L12 3Zm0 6v4m0 3v.5",
    "layers": "M2 7l10-5 10 5-10 5L2 7Zm0 5 10 5 10-5M2 17l10 5 10-5",
    "merge": "M5 4v5q0 3 3 3h8q3 0 3 3v5m0-16v5q0 3-3 3M15 17l4 4 4-4",
    "shield": "M12 2c4 3 7 3 9 4v5q0 7-9 11-9-4-9-11V6c2-1 5-1 9-4Zm0 6v5m0 3v.1",
    "scan": "M3 8V4h5m8 0h5v4M3 16v4h5m8 0h5v-4M2 12h20",
    "sql": "M4 6a8 3 0 1 0 16 0a8 3 0 1 0-16 0m0 0v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0",
    "code": "M8 6l-6 6 6 6m8-12 6 6-6 6M14 3l-4 18",
    "file": "M5 3h9l5 5v13H5zM14 3v6h5m-10 4h6m-6 4h6",
    "chart": "M4 20V10m8 10V4m8 16v-7",
    "home": "M3 4h7v7H3zM14 4h7v7h-7zM3 15h7v5H3zM14 15h7v5h-7z",
    "play": "M20 12 6 4v16l14-8Z",
    "arrow": "m9 6 6 6-6 6",
    "check": "m4 12 5 5L20 6",
    "activity": "M2 12h5l3-8 4 16 3-8h5",
    "guide": "M12 6Q7 3 2 5v14q5-2 10 1 5-3 10-1V5q-5-2-10 1Zm0 0v14",
}


def icon(name: str, size: int = 19) -> str:
    # st.html assainit les SVG intégrés. Le masque CSS ne contient que des tracés internes.
    return f'<i class="glyph glyph-{name}" aria-hidden="true" style="width:{size}px;height:{size}px"></i>'


def html(st, fragment: str) -> None:
    st.html(fragment)


def finding_name(verdict: Verdict) -> str:
    cwes = verdict.finding.cwes
    return WEAKNESSES.get(cwes[0], verdict.finding.rule_id) if len(cwes) == 1 else verdict.finding.rule_id


def ordered(verdicts: list[Verdict]) -> list[Verdict]:
    ranking = {name: index for index, name in enumerate(LEVELS)}
    return sorted(verdicts, key=lambda v: (ranking.get(v.severity, 6), -len(v.sources), v.finding.path, v.finding.line))


def badge(level: str) -> str:
    label, color = LEVELS.get(level, LEVELS["UNKNOWN"])
    return f'<span class="severity" style="--tint:{color}"><i></i>{label}</span>'


def masthead(st) -> None:
    audit = get_audit(st)
    title = st.session_state.get("prisme_title", "Vue d’ensemble")
    label = STATUS.get((audit or {}).get("status"), "Aucun audit")
    scan = "Scan en ligne" if st.session_state.get("prisme_hosted") else "Scan local"
    source = {"import": "Import", "scan": scan}.get((audit or {}).get("mode"))
    context = f"{source} · {label}" if source else label
    tone = "demo" if not source else ("issue" if (audit or {}).get("status") in ("failed", "partial") else "valid")
    if title == "Benchmarks":
        context, tone = "Mesures sur corpus", "demo"
    elif title == "Nouvelle analyse":
        context = f"Audit actuel · {context}"
    html(st, f'<div class="topline"><div><span class="crumb">{icon("home", 16)} Espace de travail {icon("arrow", 15)}</span>'
             f'<strong>{escape(title)}</strong></div><span class="status {tone}"><i></i>{context}</span></div>')


def header(st, title: str, description: str) -> None:
    html(st, '<div class="page-heading">'
             f'<h1>{escape(title)}</h1><p>{escape(description)}</p></div>')


def section(st, title: str, description: str = "") -> None:
    note = f"<p>{escape(description)}</p>" if description else ""
    html(st, f'<div class="section"><h2>{escape(title)}</h2>{note}</div>')


def totals(st, items: list[tuple[str, int, str]]) -> None:
    cells = "".join(
        f'<div class="stat"><div class="stat-icon">{icon(symbol, 21)}</div>'
        f'<div><span>{escape(label)}</span><strong>{count:,}</strong></div></div>'.replace(",", " ")
        for label, count, symbol in items
    )
    html(st, f'<div class="totals">{cells}</div>')


def audit_time(audit: dict) -> str:
    return datetime.fromisoformat(audit["timestamp"]).astimezone().strftime("%d/%m/%Y à %H:%M")


def display_status(st, audit: dict) -> None:
    status = audit["status"]
    if status == "demonstration":
        st.caption("Données de démonstration · Aucun analyseur n’a été exécuté.")
    elif status == "partial":
        st.warning("Analyse partielle. Les résultats disponibles sont conservés. Vérifiez la couverture et les outils.")
    elif status == "failed":
        st.error("Analyse en échec. Aucun verdict de sécurité ne peut être établi.")
    elif status == "completed_no_findings":
        st.info("Aucun constat détecté. Des vulnérabilités peuvent subsister dans le code.")


def clear_audit(st) -> None:
    """Isole une nouvelle exécution des résultats et avis de la précédente."""
    st.session_state.pop("selected_finding", None)
    for key in ("triage-severity", "triage-tool", "triage-cwe", "triage-search", "triage-page"):
        st.session_state.pop(key, None)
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
            *, mode: str = "demo", raw_reports: dict[str, Any] | None = None, groq_agents: bool = False,
            warnings: list[str] | None = None) -> None:
    """Compatibilité UI : orchestre une liste normalisée et enregistre son audit complet."""
    from ..orchestrator import SASTOrchestrator
    result = SASTOrchestrator(groq_agents=groq_agents).run(findings, execution=execution)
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


def scanner_details(st, audit: dict) -> None:
    labels = {"success": "Terminé", "failed": "Échec", "imported": "Importé"}
    for warning in audit["warnings"]:
        st.error(warning)
    if audit["mode"] == "demo":
        st.caption("Les alertes de l’exemple sont simulées. Le regroupement et l’arbitrage utilisent les règles du projet.")
        return
    for name, item in audit["execution"].items():
        duration = item.get("duration_seconds")
        details = [item.get("source"), item.get("version"), f"{duration:.2f} s" if isinstance(duration, (int, float)) else None]
        count = item.get("finding_count")
        if isinstance(count, int):
            details.append(f"{count} alerte" + ("s" if count != 1 else ""))
        status = item.get("status", "")
        info = " · ".join(str(value) for value in details if value)
        html(st, f'<div class="scanner"><strong>{escape(name)}</strong><span>{escape(info)}</span>'
                 f'<b class="{"warn" if status == "failed" else ""}">{escape(labels.get(status, status))}</b></div>')
        if item.get("error"):
            st.error(item["error"])


def render_agent_execution(st) -> None:
    audit = get_audit(st)
    if not audit:
        return
    stages = {stage["agent"]: stage for stage in audit["stages"]}
    duplicate, arbitration, asvs = (stages[name] for name in PIPELINE[1:])
    mappings = [m for verdict in audit["verdicts"] for m in verdict.asvs_mappings]
    direct = sum(m.get("mapping_type") == "direct_candidate" for m in mappings)
    context = sum(m.get("mapping_type") == "contextual_candidate" for m in mappings)
    scanner_details(st, audit)
    rows = (
        ("Regroupement", f"{duplicate['input_findings']} alertes reçues · {duplicate['unique_findings']} constats uniques · "
         f"{duplicate['merged_finding_count']} doublons · {duplicate['uncertain_match_count']} rapprochements incertains"),
        ("Arbitrage", f"{arbitration['severity_disagreements']} désaccords de sévérité · "
         f"{arbitration['cwe_disagreements']} désaccords de CWE · {arbitration['manual_review_recommended']} revues conseillées"),
        ("Pistes ASVS", f"{asvs['mapped_findings']} constats associés · {asvs['unmapped_findings_require_manual_review']} sans piste · "
         f"{direct} références directes · {context} contextuelles"),
    )
    fact_list(st, rows)
    groups = duplicate.get("groups", [])
    if groups:
        with st.expander("Décisions de regroupement"):
            by_id = {v.dedup_id: v for v in audit["verdicts"]}
            group = st.selectbox("Groupe à examiner", groups, format_func=lambda g: (
                f"{finding_name(by_id[g['dedup_id']])} · {g['dedup_id']}"))
            st.write(f"Alertes dans le groupe — {group['finding_count']}")
            st.write(" · ".join(group.get("match_reasons", [])) or "Aucun regroupement certain.")
            for reason in group.get("uncertain_matches", []):
                st.caption(f"Rapprochement incertain conservé séparément — {reason}")


def fact_list(st, rows) -> None:
    items = "".join(f"<dt>{escape(str(label))}</dt><dd>{escape(str(value))}</dd>" for label, value in rows)
    html(st, f'<dl class="facts">{items}</dl>')


def empty_state(st, title: str, copy: str) -> None:
    section(st, title, copy)
    if st.button("Nouvelle analyse", icon=":material/add:", type="primary"):
        switch_to(st, "analysis.py")


def switch_to(st, page: str) -> None:
    """Navigue vers une page déjà enregistrée dans st.navigation."""
    st.switch_page(str(Path(__file__).with_name("pages") / page))
