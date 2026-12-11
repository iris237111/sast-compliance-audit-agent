"""Comparaison documentée OWASP Benchmark, Juliet et mini-évaluation."""
from __future__ import annotations

from html import escape
import json
from pathlib import Path
import re

import pandas as pd
import streamlit as st

from sast_audit.ui.components import header, masthead, pipeline
from sast_audit.ui.evaluation_data import DATASETS, interpretation, load_dataset_comparison, mini_comparison, normalize_comparison


def _versions(document: str | None) -> str:
    if not document:
        return "Non disponible"
    lines = Path(document).read_text(encoding="utf-8", errors="replace").splitlines()
    return " · ".join(line.removeprefix("- ") for line in lines if re.search(r"Semgrep.*(?:Edition|CE|version)|CodeQL.*(?:CLI|version)", line, re.I)) or "Non disponible"


def _value(value, percent: bool = False) -> str:
    if not isinstance(value, (int, float)):
        return "Non disponible"
    return f"{value:.2%}" if percent else str(value)


def _comparison_table(configurations: dict) -> pd.DataFrame:
    rows = []
    for name, metrics in configurations.items():
        rows.append({
            "Configuration": name,
            "VP": _value(metrics.get("TP")),
            "FP": _value(metrics.get("FP")),
            "VN": _value(metrics.get("TN")),
            "FN": _value(metrics.get("FN")),
            "Précision": _value(metrics.get("precision"), True),
            "Rappel": _value(metrics.get("recall"), True),
            "F1-score": _value(metrics.get("f1"), True),
        })
    return pd.DataFrame(rows)


def main() -> None:
    masthead(st)
    header(st, "Mesure / vérité terrain", "Évaluation & Benchmarks", "Compare les résultats observés sur des jeux étiquetés. Les fichiers et leur provenance déterminent ce qui peut être affirmé.")
    pipeline(st)
    dataset = st.selectbox("Jeu d’évaluation", ["OWASP Benchmark", "Juliet Test Suite", "Mini-évaluation reproductible"], key="evaluation-dataset")
    provenance: dict = {}
    source = ""
    if dataset == "Mini-évaluation reproductible":
        origin = st.radio("Provenance", ["Fixtures simulées", "Exécution réelle archivée"], horizontal=True, key="mini-origin")
        try:
            comparison, provenance = mini_comparison(origin == "Exécution réelle archivée")
            source = "examples/reproducible-evaluation/results/" + ("real/" if origin == "Exécution réelle archivée" else "") + "fusion/metrics.json"
            metadata = {
                "language": "Python",
                "description": "Mini-corpus local de deux fichiers avec vérité terrain simplifiée, pour montrer le calcul des métriques.",
                "evaluated_subset": "2 fichiers seulement · cas positif CWE-89 et contrôle paramétré.",
                "configuration": "Semgrep local et CodeQL Python (mode sans compilation)" if origin == "Exécution réelle archivée" else "JSON Semgrep/SARIF écrits comme fixtures; aucun scanner n’a produit ces résultats.",
                "method": "Évaluation des rapports archivés sur expectedresults-mini.csv; les métriques ne sont pas généralisables.",
                "limitations": "Ne représente ni le corpus OWASP Benchmark complet ni Juliet; deux cas ne permettent pas d’estimer les performances générales.",
                "date": "10 décembre 2026 (consignée dans README mini-évaluation)" if origin == "Exécution réelle archivée" else "Non disponible dans le fichier de métriques.",
                "origin": "Exécution réelle archivée sur deux fixtures" if origin == "Exécution réelle archivée" else "Évaluation simulée à partir de fixtures synthétiques",
            }
        except (FileNotFoundError, ValueError) as exc:
            comparison = None
            metadata = {"language": "Python", "description": "Évaluation miniature locale.", "evaluated_subset": "Non disponible", "configuration": "Non disponible", "method": "Non disponible", "limitations": str(exc), "date": "Non disponible", "origin": "Fichiers d’évaluation absents"}
    else:
        definition = DATASETS[dataset]
        comparison, source = load_dataset_comparison(dataset)
        metadata = {
            "language": definition["language"],
            "description": definition["description"],
            "evaluated_subset": ("Corpus Benchmark Python consigné, 1 230 cas." if dataset == "OWASP Benchmark" else "Sous-ensemble explicite : 766 fichiers (750 positifs, 16 contrôles); le corpus complet n’a pas été évalué."),
            "configuration": definition["configuration"],
            "method": definition["method"],
            "limitations": definition["limitations"],
            "date": "Non disponible dans le fichier de mesures.",
            "origin": f"Mesures historiques locales; document de contexte : {definition['source_doc']}.",
        }
        if comparison:
            versions = _versions(definition["source_doc"])
            metadata["versions"] = versions
    upload = st.file_uploader("Importer un JSON de comparaison ou d’évaluation", type=["json"], key="evaluation-json-upload", help="Les fichiers compatibles 'configurations' ou avec des métriques TP/FP/FN/precision/recall/F1 sont acceptés.")
    if upload is not None:
        try:
            comparison = normalize_comparison(json.loads(upload.getvalue().decode("utf-8-sig")))
            source = f"Fichier importé : {upload.name}"
            metadata["origin"] = source
            metadata["date"] = comparison.get("evaluation_date", "Non disponible dans le fichier importé.")
            metadata["description"] = comparison.get("description", comparison.get("dataset", "Comparaison importée depuis un fichier JSON"))
            metadata["language"] = comparison.get("language", "Non disponible dans le fichier importé.")
            metadata["configuration"] = comparison.get("scanner_configuration", "Non disponible dans le fichier importé.")
            metadata["method"] = comparison.get("methodology", "Non disponible dans le fichier importé.")
            metadata["limitations"] = comparison.get("limitations", "Non documentées dans le fichier importé.")
            metadata["versions"] = comparison.get("scanner_versions", "Non disponibles dans le fichier importé.")
            metadata["evaluated_subset"] = comparison.get("evaluated_subset", "Périmètre non documenté dans le fichier importé.")
            provenance = comparison.get("provenance", {})
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            st.error(f"Fichier d’évaluation invalide : {exc}")
            comparison = None
    metric_source = source or "Fichier absent"
    st.markdown(f"<div class='surface-card'><div class='eyebrow'>{escape(dataset)} · {escape(metadata['origin'])}</div><h3>{escape(metadata['description'])}</h3><div class='detail-value'>Langage : {escape(metadata['language'])} · Mesure : {escape(metric_source)}</div><div class='detail-value'>Périmètre évalué : {escape(metadata['evaluated_subset'])}</div><div class='detail-value'>Configuration : {escape(metadata['configuration'])}</div><div class='detail-value'>Versions consignées : {escape(metadata.get('versions', 'Non disponible'))} · Date d’évaluation : {escape(metadata['date'])}</div><div class='detail-value'>Méthode : {escape(metadata['method'])}</div><div class='detail-value'>Limites : {escape(metadata['limitations'])}</div></div>", unsafe_allow_html=True)
    if dataset == "Mini-évaluation reproductible":
        if provenance.get("classification") == "SIMULATED_FIXTURE_EVALUATION":
            st.warning("Fixtures simulées : JSON/SARIF rédigés pour démontrer le pipeline, sans exécution réelle de Semgrep ou CodeQL.")
        elif provenance.get("classification") == "REAL_SCANNER_EXECUTION_ON_TWO_CASE_FIXTURE":
            st.success("Exécution réelle archivée sur deux fichiers locaux uniquement; ce résultat n’est pas une mesure de performance générale.")
        else:
            st.info("Provenance des métriques non précisée par le fichier importé.")
    if comparison is None:
        st.warning(f"Aucun fichier de mesures disponible à {metric_source}. Ajoute le JSON de comparaison correspondant pour afficher les métriques; aucune valeur n’est reconstituée.")
        return

    configurations = comparison.get("configurations", {})
    cases = next((metrics.get("cases") for metrics in configurations.values() if isinstance(metrics, dict) and isinstance(metrics.get("cases"), int)), None)
    left, right = st.columns(2)
    left.metric("Cas effectivement évalués", _value(cases))
    right.metric("Configurations disponibles", len(configurations))
    st.markdown("<div class='section-title'>Semgrep · CodeQL · Fusion</div><div class='section-copy'>VP = vrais positifs · FP = faux positifs · VN = vrais négatifs · FN = faux négatifs. Toute donnée absente reste indiquée comme telle.</div>", unsafe_allow_html=True)
    st.dataframe(_comparison_table(configurations), width="stretch", hide_index=True, alt="Comparaison des métriques de précision, rappel, F1 et matrice de confusion")
    chart_data = {}
    for name, values in configurations.items():
        chart_data[name] = {"Précision": values.get("precision"), "Rappel": values.get("recall"), "F1-score": values.get("f1")}
    if chart_data:
        st.markdown("<div class='section-title'>Comparaison visuelle</div>", unsafe_allow_html=True)
        rates = pd.DataFrame.from_dict(chart_data, orient="index").apply(pd.to_numeric, errors="coerce")
        counts = pd.DataFrame.from_dict({name: {"VP": values.get("TP"), "FP": values.get("FP"), "VN": values.get("TN"), "FN": values.get("FN")} for name, values in configurations.items()}, orient="index").apply(pd.to_numeric, errors="coerce")
        if rates.notna().any().any():
            st.bar_chart(rates, height=300)
        if counts.notna().any().any():
            st.bar_chart(counts, height=260)
    st.markdown("<div class='section-title'>Lecture des écarts</div>", unsafe_allow_html=True)
    for statement in interpretation(configurations):
        st.markdown(f"- {statement}")
    st.caption("La fusion peut améliorer le rappel tout en ajoutant des faux positifs. Les mesures décrivent uniquement le périmètre affiché; elles ne prouvent pas qu’une alerte est exploitable.")
    if comparison.get("note"):
        st.info(comparison["note"])
    exported = {"dataset": dataset, "source": source, "metadata": metadata, "provenance": provenance, "comparison": comparison}
    st.download_button("Télécharger les résultats d’évaluation  ↓", json.dumps(exported, indent=2, ensure_ascii=False), file_name="evaluation-sast.json", mime="application/json")


main()
