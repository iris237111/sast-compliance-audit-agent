"""Rapports de la session et détails vérifiables de leur production."""
from __future__ import annotations

import json
import streamlit as st

from sast_audit.ui.components import (
    LEVELS, audit_time, display_status, empty_state, fact_list, finding_name, get_audit, header, html,
    icon, masthead, ordered, render_agent_execution, section, totals,
)
from sast_audit.ui.state import reports_for


def _export(kind, name, details, data, filename, mime, symbol):
    with st.container(key=f"export-{kind}", gap="medium"):
        html(st, f'<div class="route"><span class="square">{icon(symbol, 23)}</span>'
                 f'<div><strong>{name}</strong><small>{details}</small></div></div>')
        st.download_button(f"Télécharger le {name}", data, file_name=filename, mime=mime,
                           icon=":material/download:", width="stretch")


def main() -> None:
    masthead(st)
    header(st, "Rapports", "Téléchargez la synthèse à présenter ou les données détaillées du même audit.")
    audit = get_audit(st)
    if not audit:
        empty_state(st, "Aucun audit disponible", "Démarrez une analyse pour préparer le rapport.")
        return
    display_status(st, audit)
    report, markdown = reports_for(audit)
    left, right = st.columns(2, gap="medium")
    with left:
        _export("md", "rapport Markdown", "Un document à lire et à partager.", markdown,
                "rapport-audit-sast.md", "text/markdown", "file")
    with right:
        _export("json", "fichier JSON", "Les verdicts, les preuves et les états des outils.",
                json.dumps(report, indent=2, ensure_ascii=False), "rapport-audit-sast.json", "application/json", "code")
    verdicts = ordered(audit["verdicts"])
    section(st, "Contenu du rapport", f"Session du {audit_time(audit)} · {audit['label']}")
    totals(st, [("Alertes brutes", audit["raw_findings_count"], "scan"),
                ("Doublons fusionnés", audit["deduplication"].get("merged_finding_count", 0), "merge"),
                ("Constats uniques", len(verdicts), "layers"),
                ("Liens incertains", audit["deduplication"].get("uncertain_match_count", 0), "alert")])
    with st.expander("État des analyseurs et des agents", expanded=audit["status"] in ("failed", "partial")):
        st.caption(f"Audit {audit['audit_id']} · {audit['timestamp']}")
        render_agent_execution(st)
    if audit.get("agent_reviews"):
        reviews = audit["agent_reviews"].values()
        loops = sum(bool(r["feedback"]) for r in reviews)
        st.caption(f"Les deux exports incluent le journal des agents et les vérifications humaines. "
                   f"Réexamens locaux effectués — {loops} sur {len(reviews)} constats.")
        if audit.get("assisted_review"):
            team = audit["assisted_review"]
            st.caption(f"Revue collective incluse · {team['accepted']} décisions Groq acceptées sur {team['requests']} tentatives.")
    if verdicts:
        with st.expander("Sévérités et niveaux de confiance"):
            rows = []
            for label, attr in (("Sévérité", "severity"), ("Confiance", "confidence")):
                counts = {LEVELS[key][0]:sum(getattr(v, attr) == key for v in verdicts)
                          for key in LEVELS if attr == "severity" or key in ("HIGH", "MEDIUM", "LOW", "UNKNOWN")}
                rows.append((label, " · ".join(f"{key} ({n})" for key, n in counts.items())))
            fact_list(st, rows)
        with st.expander("Recommandations par constat"):
            v = st.selectbox("Constat à examiner", verdicts, format_func=lambda item:
                             f"{finding_name(item)} · {item.finding.path}:{item.finding.line} · {item.finding.rule_id}")
            fact_list(st, [("Déduplication", v.dedup_reason),
                           ("Sévérité", v.severity),
                           ("Confiance", v.confidence_rationale),
                           ("Pistes ASVS", ", ".join(m["reference"] for m in v.asvs_mappings) or "À vérifier manuellement"),
                           ("Correction", " ".join(v.remediation) or "À déterminer après vérification"),
                           ("Revue humaine", "Recommandée" if v.manual_review_recommended else "Non signalée")])
    with st.expander("Aperçu du rapport Markdown"):
        with st.container(height=440, border=False):
            st.markdown(markdown)
    st.caption("Chaque alerte demande une vérification humaine. Le rapport ne certifie pas la conformité ASVS.")


main()
