"""Interface graphique facultative, basée sur Streamlit."""
from __future__ import annotations

import json
import hashlib
from html import escape
import os
from pathlib import Path
import sys
import uuid
from typing import Any

from .core import Finding, Verdict, arbitrate, markdown_escape, parse_sarif, parse_semgrep, report_json, report_markdown
from .ai_agent import AIReviewError, load_project_env, review_finding


MAX_REPORT_UPLOAD_BYTES = 20 * 1024 * 1024


def _review_key(verdict: Verdict) -> str:
    finding = verdict.finding
    raw = json.dumps({
        "path": finding.path,
        "line": finding.line,
        "rule": finding.rule_id,
        "cwes": finding.cwes,
        "message": finding.message,
        "severity": verdict.severity,
        "sources": sorted(verdict.sources),
    }, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def _read_upload(upload: Any, kind: str) -> list[Finding]:
    if upload.size > MAX_REPORT_UPLOAD_BYTES:
        raise ValueError(f"Le fichier {upload.name} dépasse la limite de 20 Mio.")
    try:
        data = json.loads(upload.getvalue().decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Le fichier {upload.name} n'est pas un JSON valide : {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Le fichier {upload.name} doit contenir un objet JSON.")
    if kind == "semgrep":
        if not isinstance(data.get("results"), list):
            raise ValueError(f"{upload.name} ne ressemble pas à un rapport JSON Semgrep.")
        return parse_semgrep(data)
    if not isinstance(data.get("runs"), list):
        raise ValueError(f"{upload.name} ne ressemble pas à un rapport SARIF CodeQL.")
    return parse_sarif(data)


def _finding_rows(verdicts: list[Verdict]) -> list[dict[str, str]]:
    rows = []
    for verdict in verdicts:
        finding = verdict.finding
        rows.append({
            "Sévérité": verdict.severity,
            "Décision": verdict.decision,
            "Fichier et ligne": f"{finding.path}:{finding.line}",
            "CWE": ", ".join(finding.cwes) or "Non fourni",
            "Outils": ", ".join(verdict.sources),
            "Règle": finding.rule_id,
            "Constat": finding.message,
        })
    return rows


def _run_label(mode: str) -> str:
    labels = {
        "Démo": "DEMO · EXEMPLE",
        "Importer des rapports": "IMPORT · JSON / SARIF",
        "Analyser un dépôt": "SCAN · SEMGREP / CODEQL",
    }
    try:
        return labels[mode]
    except KeyError as exc:
        raise ValueError(f"Mode d'interface inconnu : {mode}") from exc


def _findings_from_scan(scan: Any) -> list[Finding]:
    """Flatten deduplicated groups for the existing UI arbitration/report view."""
    return [finding for group in scan.groups for finding in group.findings]


def main() -> None:
    try:
        import streamlit as st
    except ModuleNotFoundError as exc:
        raise SystemExit(
            "L'interface facultative nécessite Streamlit. Installe-le avec "
            "'.venv\\Scripts\\python.exe -m pip install streamlit', puis relance 'python -m streamlit run app.py'."
        ) from exc

    load_project_env()

    from .cli import _demo

    st.set_page_config(page_title="Code Audit · SAST", page_icon="S", layout="wide")
    st.markdown("""
    <style>
      :root { --ink:#172b3f; --muted:#63758a; --line:#dfe5eb; --blue:#315f91; --surface:#fff; --canvas:#f5f7f9; }
      .stApp { background:var(--canvas); color:var(--ink); font-family:Inter,"Segoe UI",Arial,sans-serif; }
      [data-testid="stHeader"] { background:transparent; }
      .block-container { max-width:1500px; padding-top:1.15rem; padding-bottom:2.4rem; }
      [data-testid="stSidebar"] { background:#fff; border-right:1px solid var(--line); }
      [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
      [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h3,
      [data-testid="stSidebar"] label { color:var(--ink)!important; }
      [data-testid="stSidebar"] [data-testid="stCaptionContainer"] { color:var(--muted)!important; }
      .masthead { display:flex; align-items:center; height:46px; gap:10px; border-bottom:1px solid var(--line); margin-bottom:26px; }
      .masthead-logo { display:grid; place-items:center; width:25px; height:25px; border:1px solid #284c70; color:#284c70; font-size:11px; font-weight:900; }
      .masthead-name { color:#203850; font-size:12px; font-weight:800; letter-spacing:.07em; text-transform:uppercase; }
      .masthead-context { color:#8996a4; font-size:11px; border-left:1px solid #cbd3db; margin-left:3px; padding-left:12px; }
      .masthead-status { margin-left:auto; color:#477255; font-size:10px; font-weight:750; letter-spacing:.08em; }
      .page-head { display:flex; align-items:flex-end; justify-content:space-between; gap:20px; margin:0 0 19px; }
      .breadcrumb { color:#778697; font-size:10px; font-weight:700; letter-spacing:.1em; text-transform:uppercase; }
      .page-title { color:#172b3f; font-size:29px; font-weight:730; letter-spacing:-.035em; margin:5px 0 3px; }
      .page-description { color:#68798c; font-size:12px; margin:0; }
      .run-tag { border:1px solid #d7e0e7; color:#52677c; background:#fff; padding:7px 10px; font-size:10px; font-weight:750; letter-spacing:.06em; }
      .workflow { display:flex; align-items:center; gap:0; background:#fff; border:1px solid var(--line); padding:0 12px; margin:0 0 18px; }
      .workflow-step { padding:10px 13px; color:#627487; font-size:10px; font-weight:700; white-space:nowrap; }
      .workflow-step b { color:#8796a6; margin-right:6px; font-variant-numeric:tabular-nums; }
      .workflow-step.active { color:#285d8c; border-bottom:2px solid #376d9e; }
      .workflow-arrow { color:#b5c0ca; font-size:11px; }
      .section-title { color:#1e344a; font-size:16px; font-weight:740; margin:21px 0 10px; }
      .section-subtitle { color:#748395; font-size:11px; margin:-6px 0 12px; }
      [data-testid="stMetric"] { background:#fff; border:1px solid var(--line); border-radius:3px; padding:12px 15px; min-height:86px; }
      [data-testid="stMetricLabel"] p { color:#68798c; font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:.07em; }
      [data-testid="stMetricValue"] { color:#1b334b; font-size:25px; font-weight:730; }
      .severity-line { display:flex; align-items:center; gap:6px; padding:10px 12px; background:#fff; border:1px solid var(--line); margin:0 0 20px; }
      .severity-label { color:#647588; font-size:10px; font-weight:700; margin-right:7px; }
      .severity-item { color:#6e7d8c; font-size:9px; font-weight:700; margin-right:10px; white-space:nowrap; }
      .severity-item b { color:#273b4f; font-size:11px; margin-left:3px; }
      .severity-mark { display:inline-block; width:6px; height:6px; margin-right:4px; vertical-align:1px; }
      [data-testid="stDataFrame"] { background:#fff; border:1px solid var(--line); border-radius:3px; }
      [data-testid="stSelectbox"] label p, [data-testid="stTextInput"] label p, [data-testid="stFileUploader"] label p { color:#5b6e82; font-size:10px; font-weight:750; }
      [data-testid="stSelectbox"] [data-baseweb="select"] > div, [data-testid="stTextInput"] input { border-radius:3px; border-color:#d4dce4; }
      [data-testid="stFileUploader"] section { border:1px dashed #b8c3ce; border-radius:3px; background:#fff; }
      [data-testid="stExpander"] { border:1px solid var(--line); border-radius:3px; background:#fff; }
      .detail-panel { background:#fff; border:1px solid var(--line); border-top:3px solid #416e97; padding:16px 17px; margin:0 0 12px; }
      .detail-kicker { color:#738397; font-size:9px; font-weight:800; text-transform:uppercase; letter-spacing:.1em; }
      .detail-rule { color:#1d344b; font-size:14px; font-weight:750; margin:7px 0 5px; overflow-wrap:anywhere; }
      .detail-location { color:#426282; font:11px Consolas,"Courier New",monospace; overflow-wrap:anywhere; }
      .detail-message { color:#42566b; font-size:12px; line-height:1.55; margin:14px 0; }
      .detail-severity { display:inline-block; padding:4px 7px; border:1px solid currentColor; font-size:9px; font-weight:800; letter-spacing:.08em; }
      .detail-divider { border-top:1px solid #e8edf1; margin:13px 0; }
      .detail-field { color:#687b8f; font-size:9px; font-weight:750; letter-spacing:.07em; text-transform:uppercase; margin:10px 0 3px; }
      .detail-value { color:#263d53; font-size:11px; line-height:1.5; overflow-wrap:anywhere; }
      .stDownloadButton > button { border-radius:3px; border:1px solid #bdcbd7; color:#254665; background:#fff; font-weight:700; }
      .stDownloadButton > button:hover { border-color:#315f91; color:#244e78; }
      [data-testid="stAlert"] { border-radius:3px; }
      hr { border-color:var(--line); }
      @media(max-width:800px) { .masthead-context { display:none; } .workflow { overflow-x:auto; } .page-head { align-items:flex-start; flex-direction:column; } }
    </style>
    """, unsafe_allow_html=True)

    with st.sidebar:
        st.markdown("<div class='masthead-logo'>CA</div><h3>Code Audit</h3>", unsafe_allow_html=True)
        st.caption("ESPACE D'ANALYSE STATIQUE")
        st.markdown("**Espace de travail**")
        mode = st.radio("Source", ["Démo", "Importer des rapports", "Analyser un dépôt"], label_visibility="collapsed", index=0)
        st.divider()
        st.markdown("**Analyseurs**")
        st.markdown("Semgrep  ·  CodeQL")
        st.markdown("**Arbitrage**")
        st.markdown("Déduplication par emplacement et CWE; sévérité maximale conservée.")
        st.divider()
        st.caption("Une alerte SAST reste à confirmer manuellement. Les pistes ASVS ne constituent pas une certification.")

    run_label = _run_label(mode)
    findings: list[Finding] = []
    reports_loaded = False
    analyzer_status: list[tuple[str, str, str]] = []
    if mode == "Démo":
        findings = _demo()

    st.markdown(f"""
    <div class="masthead"><span class="masthead-logo">CA</span><span class="masthead-name">Code Audit</span>
      <span class="masthead-context">Sécurité applicative · SAST</span><span class="masthead-status">● SESSION LOCALE</span></div>
    <div class="page-head"><div><div class="breadcrumb">Sécurité / Analyse de code</div>
      <div class="page-title">Constats SAST</div><p class="page-description">Résultats normalisés et arbitrés depuis plusieurs analyseurs statiques.</p></div>
      <div class="run-tag">{run_label}</div></div>
    <div class="workflow"><span class="workflow-step active"><b>01</b>Importer</span><span class="workflow-arrow">›</span>
      <span class="workflow-step"><b>02</b>Normaliser</span><span class="workflow-arrow">›</span>
      <span class="workflow-step"><b>03</b>Dédupliquer</span><span class="workflow-arrow">›</span>
      <span class="workflow-step"><b>04</b>Arbitrer</span><span class="workflow-arrow">›</span>
      <span class="workflow-step"><b>05</b>Rapport ASVS</span></div>
    """, unsafe_allow_html=True)

    if mode == "Démo":
        st.caption("DÉMO GUIDÉE  /  Semgrep et CodeQL signalent le même cas d'injection SQL; l'arbitrage les regroupe en un constat.")
    elif mode == "Importer des rapports":
        st.markdown("<div class='section-title'>Importer des résultats</div><div class='section-subtitle'>Ajoute un export Semgrep, un SARIF CodeQL, ou les deux.</div>", unsafe_allow_html=True)
        left, right = st.columns(2)
        semgrep_upload = left.file_uploader("Semgrep · JSON", type=["json"], key="semgrep")
        codeql_upload = right.file_uploader("CodeQL · SARIF", type=["sarif", "json"], key="codeql")
        if semgrep_upload is None and codeql_upload is None:
            st.info("Sélectionne les rapports générés par les analyseurs pour afficher la file de constats.")
        else:
            reports_loaded = True
            try:
                if semgrep_upload is not None:
                    findings.extend(_read_upload(semgrep_upload, "semgrep"))
                    analyzer_status.append(("Semgrep", "Importé", semgrep_upload.name))
                if codeql_upload is not None:
                    findings.extend(_read_upload(codeql_upload, "sarif"))
                    analyzer_status.append(("CodeQL", "Importé", codeql_upload.name))
            except ValueError as exc:
                st.error(str(exc))
                return
    else:
        st.markdown("<div class='section-title'>Lancer une analyse locale</div><div class='section-subtitle'>Saisis le dossier du projet. Les outils tourneront sur ta machine; le code source n'est pas envoyé au modèle IA pendant ce scan.</div>", unsafe_allow_html=True)
        source_path = st.text_input("Dossier du projet à analyser", placeholder=r"C:\chemin\vers\mon-projet", key="local-source-path")
        language = st.selectbox("Langage CodeQL", ["python", "java-kotlin", "javascript", "csharp", "cpp", "go", "ruby", "swift"], key="local-codeql-language")
        semgrep_config = st.text_input("Configuration Semgrep", value="semgrep_rules.yml", key="local-semgrep-config")
        if source_path != st.session_state.get("sast_scan_source"):
            st.session_state.pop("sast_scan_findings", None)
            st.session_state.pop("sast_scan_execution", None)
        if st.button("Lancer Semgrep + CodeQL", type="primary", key="run-local-sast"):
            from .orchestrator import SASTOrchestrator
            semgrep_candidate = Path(sys.executable).resolve().parent / "semgrep.exe"
            semgrep_executable = str(semgrep_candidate) if semgrep_candidate.is_file() else "semgrep"
            codeql_candidate = Path("data/codeql/codeql/codeql.exe")
            codeql_executable = str(codeql_candidate) if codeql_candidate.is_file() else "codeql"
            database = Path("build") / f"codeql-ui-{uuid.uuid4().hex[:8]}"
            try:
                with st.spinner("Les analyseurs travaillent sur le dépôt indiqué…"):
                    scan = SASTOrchestrator().run_source(
                        source_path, codeql_database=str(database), codeql_language=language,
                        semgrep_config=semgrep_config.strip() or "auto",
                        semgrep_executable=semgrep_executable, codeql_executable=codeql_executable,
                    )
                st.session_state["sast_scan_source"] = source_path
                st.session_state["sast_scan_findings"] = _findings_from_scan(scan)
                st.session_state["sast_scan_execution"] = scan.report.get("execution", {})
            except (OSError, ValueError, RuntimeError) as exc:
                st.error(f"Impossible d'orchestrer le scan : {exc}")
        findings = st.session_state.get("sast_scan_findings", [])
        reports_loaded = bool(st.session_state.get("sast_scan_execution"))
        analyzer_status.extend(
            (name, str(item.get("status", "inconnu")), f"version {item.get('version', 'inconnue')} · {item.get('finding_count', 0)} constat(s)")
            for name, item in st.session_state.get("sast_scan_execution", {}).items()
        )
        if reports_loaded:
            with st.expander("Statut détaillé du dernier scan", expanded=True):
                for name, item in st.session_state["sast_scan_execution"].items():
                    if item.get("status") == "failed":
                        st.error(f"{name} — {item.get('error', 'échec sans diagnostic')}")
                    else:
                        st.success(f"{name} — {item.get('status')}; {item.get('version')}; {item.get('finding_count')} constat(s); {item.get('duration_seconds')} s")

    if not findings:
        if reports_loaded and mode == "Analyser un dépôt":
            execution = st.session_state.get("sast_scan_execution", {})
            if any(item.get("status") == "failed" for item in execution.values()):
                st.warning("Aucun constat n'a été produit par ce scan. Consulte les statuts ci-dessus : au moins un analyseur a échoué.")
            else:
                st.success("Le scan s'est terminé sans constater de problème avec les analyseurs sélectionnés.")
        elif reports_loaded:
            st.success("Les rapports sont valides et ne contiennent aucun constat.")
        return

    verdicts = arbitrate(findings)
    execution = st.session_state.get("sast_scan_execution", {}) if mode == "Analyser un dépôt" else None
    result = report_json(verdicts, execution=execution)
    review_store = st.session_state.setdefault("sast_ai_reviews", {})
    st.markdown("<div class='section-title'>Synthèse de l'audit</div>", unsafe_allow_html=True)
    metrics = st.columns(4)
    metrics[0].metric("Constats uniques", len(verdicts))
    metrics[1].metric("Critiques", sum(v.severity == "CRITICAL" for v in verdicts))
    metrics[2].metric("Élevés", sum(v.severity == "HIGH" for v in verdicts))
    metrics[3].metric("Multi-outils", sum(len(v.sources) > 1 for v in verdicts))
    secondary_metrics = st.columns(3)
    secondary_metrics[0].metric("Moyens", sum(v.severity == "MEDIUM" for v in verdicts))
    secondary_metrics[1].metric("Faibles", sum(v.severity == "LOW" for v in verdicts))
    secondary_metrics[2].metric("Inconnus", sum(v.severity == "UNKNOWN" for v in verdicts))
    if analyzer_status:
        with st.expander("État des analyseurs importés", expanded=False):
            for tool, status, filename in analyzer_status:
                st.write(f"**{tool} :** {status} — `{filename}`")

    severity_colors = {"CRITICAL":"#b42332", "HIGH":"#cf5939", "MEDIUM":"#ad791d", "LOW":"#36816d", "INFO":"#697d91", "UNKNOWN":"#77808a"}
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
    severity_html = "<div class='severity-line'><span class='severity-label'>Sévérité</span>"
    for level in severity_order:
        count = sum(v.severity == level for v in verdicts)
        severity_html += f"<span class='severity-item'><i class='severity-mark' style='background:{severity_colors[level]}'></i>{level}<b>{count}</b></span>"
    st.markdown(severity_html + "</div>", unsafe_allow_html=True)

    st.markdown("<div class='section-title'>File de constats</div>", unsafe_allow_html=True)
    filters = st.columns([1, 1.15, 1.3, 2.4])
    selected_severity = filters[0].selectbox("Sévérité", ["Toutes", *severity_order], key="severity-filter")
    selected_tool = filters[1].selectbox("Analyseur", ["Tous", "Semgrep", "CodeQL", "Plusieurs outils"], key="tool-filter")
    cwe_options = sorted({cwe for verdict in verdicts for cwe in verdict.finding.cwes})
    selected_cwe = filters[2].selectbox("CWE", ["Tous", *cwe_options], key="cwe-filter")
    query = filters[3].text_input("Rechercher", placeholder="Fichier, règle, CWE ou message", key="finding-search")

    filtered: list[Verdict] = []
    for verdict in verdicts:
        finding = verdict.finding
        if selected_severity != "Toutes" and verdict.severity != selected_severity:
            continue
        if selected_tool == "Semgrep" and "Semgrep" not in verdict.sources:
            continue
        if selected_tool == "CodeQL" and not any("codeql" in source.lower() for source in verdict.sources):
            continue
        if selected_tool == "Plusieurs outils" and len(verdict.sources) < 2:
            continue
        if selected_cwe != "Tous" and selected_cwe not in finding.cwes:
            continue
        search_text = " ".join((finding.path, finding.rule_id, finding.message, *finding.cwes)).lower()
        if query.strip().lower() not in search_text:
            continue
        filtered.append(verdict)

    st.caption(f"{len(filtered)} constat(s) affiché(s) · {len(verdicts)} au total")
    table_column, detail_column = st.columns([1.75, 1], gap="large")
    selected_index = 0
    with table_column:
        table_rows = [{
            "Sévérité": v.severity,
            "Règle": v.finding.rule_id,
            "Fichier : ligne": f"{v.finding.path}:{v.finding.line}",
            "CWE": ", ".join(v.finding.cwes) or "—",
            "Détecté par": " + ".join(v.sources),
        } for v in filtered]
        if table_rows:
            st.caption("Sélectionne une ligne pour voir le détail de l'arbitrage.")
            table_event = st.dataframe(
                table_rows, width="stretch", hide_index=True, height=min(430, 54 + 42 * len(table_rows)),
                on_select="rerun", selection_mode="single-row", key="finding-queue",
            )
            if table_event.selection.rows:
                selected_index = table_event.selection.rows[0]
        else:
            st.info("Aucun constat ne correspond à ces filtres.")

    with detail_column:
        if filtered:
            selected_finding = filtered[selected_index]
            finding = selected_finding.finding
            severity_color = severity_colors.get(selected_finding.severity, "#697d91")
            asvs_html = "<br>".join(escape(ref) for ref in finding.asvs_candidates) or "Manual review required"
            st.markdown(f"""
            <div class="detail-panel">
              <div class="detail-kicker">Constat sélectionné · {escape(selected_finding.decision)}</div>
              <div style="margin-top:9px"><span class="detail-severity" style="color:{severity_color}">{selected_finding.severity}</span></div>
              <div class="detail-rule">{escape(finding.rule_id)}</div>
              <div class="detail-location">{escape(finding.path)}:{finding.line}</div>
              <div class="detail-message">{escape(finding.message)}</div>
              <div class="detail-divider"></div>
              <div class="detail-field">Détecté par</div><div class="detail-value">{escape(' + '.join(selected_finding.sources))}</div>
              <div class="detail-field">Faiblesse</div><div class="detail-value">{escape(', '.join(finding.cwes) or 'CWE non fourni')}</div>
              <div class="detail-field">Référence ASVS</div><div class="detail-value">{asvs_html}</div>
              <div class="detail-field">Confiance</div><div class="detail-value">{escape(selected_finding.confidence)} · indicative, non probabiliste</div>
            </div>
            """, unsafe_allow_html=True)
            st.caption(selected_finding.rationale)
            st.caption(f"Déduplication : {selected_finding.dedup_reason}")
            st.caption(f"Confiance : {selected_finding.confidence_rationale}")
            if selected_finding.unresolved_disagreement:
                st.warning(f"Désaccord de sévérité à résoudre : {selected_finding.original_severities}")
            with st.expander("Preuves d'origine des analyseurs"):
                for evidence in selected_finding.evidence:
                    st.markdown(f"**{evidence.tool} · {evidence.rule_id} · {evidence.severity}**")
                    st.write(f"{evidence.path}:{evidence.line} — {evidence.message}")
                    if evidence.raw_evidence:
                        st.json(evidence.raw_evidence)
            st.markdown("**Revue assistée par IA**")
            st.caption("Au clic, un seul constat (sans code source ni chemin absolu) est envoyé à l'API Groq. Une seule requête, limitée en sortie, est faite; l'agent fournit un avis et ne change ni le verdict ni sa sévérité.")
            identity = _review_key(selected_finding)
            if st.button("Demander l'avis de l'agent IA", key=f"ai-review-{identity}", width="stretch"):
                if not os.environ.get("GROQ_API_KEY", "").strip():
                    st.warning("Clé absente. Ajoute GROQ_API_KEY dans le fichier .env à la racine, puis redémarre Streamlit.")
                else:
                    try:
                        with st.spinner("L'agent IA examine les métadonnées du constat…"):
                            review_store[identity] = review_finding(selected_finding)
                    except AIReviewError as exc:
                        st.error(str(exc))
            if identity in review_store:
                ai_review = review_store[identity]
                st.markdown("**Avis de l'agent IA**")
                st.write(ai_review["summary"])
                st.caption(f"Niveau de preuve déclaré : {ai_review['evidence_level']} · modèle : {ai_review['model']}")
                st.write(f"**Note ASVS :** {ai_review['asvs_note']}")
                st.write(f"**Piste de correction :** {ai_review.get('remediation', 'Non fournie par la version précédente du modèle.')}")
                st.write("**Vérifications suggérées :**")
                for step in ai_review["review_steps"]:
                    st.markdown(f"- {step}")
        else:
            st.markdown("<div class='detail-panel'><div class='detail-kicker'>Détail du constat</div><p class='detail-message'>Aucun résultat à afficher.</p></div>", unsafe_allow_html=True)

    st.markdown("<div class='section-title'>Exporter les rapports</div>", unsafe_allow_html=True)
    export_columns = st.columns([1, 1, 3])
    current_ai_reviews = []
    for verdict in verdicts:
        identity = _review_key(verdict)
        if identity in review_store:
            current_ai_reviews.append({
                "rule_id": verdict.finding.rule_id,
                "path": verdict.finding.path,
                "line": verdict.finding.line,
                **review_store[identity],
            })
    markdown_report = report_markdown(verdicts, execution=execution)
    if current_ai_reviews:
        result["ai_reviews"] = current_ai_reviews
        markdown_report += "\n\n## Avis consultatifs de l'agent IA\n\n"
        for ai_review in current_ai_reviews:
            markdown_report += (
                f"### {markdown_escape(ai_review['rule_id'])} — {markdown_escape(ai_review['path'])}:{ai_review['line']}\n\n"
                f"{markdown_escape(ai_review['summary'])}\n\n**Niveau de preuve indicatif :** {markdown_escape(ai_review['evidence_level'])}\n\n"
                f"**Note ASVS :** {markdown_escape(ai_review['asvs_note'])}\n\n"
                f"**Piste de correction :** {markdown_escape(ai_review.get('remediation', 'À confirmer manuellement.'))}\n\n"
                + "\n".join(f"- {markdown_escape(step)}" for step in ai_review["review_steps"]) + "\n\n"
            )
    export_columns[0].download_button(
        "Télécharger Markdown", markdown_report, file_name="rapport-audit-sast.md",
        mime="text/markdown", width="stretch",
    )
    export_columns[1].download_button(
        "Télécharger JSON", json.dumps(result, indent=2, ensure_ascii=False), file_name="rapport-audit-sast.json",
        mime="application/json", width="stretch",
    )
    export_columns[2].caption("ASVS 5.0.0 · Les correspondances sont candidates et doivent être confirmées manuellement.")
