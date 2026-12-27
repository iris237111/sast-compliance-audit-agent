"""Comparaison des performances mesurées, distincte de l’audit de session."""
from __future__ import annotations

from html import escape
import json
import math
import re

import streamlit as st

from sast_audit.evaluation import precision_is_defined
from sast_audit.ui.components import fact_list, header, html, masthead, section
from sast_audit.ui.evaluation_data import (
    DATASETS, ROOT, load_dataset_comparison, mini_comparison, normalize_comparison,
)


def _versions(document: str) -> str:
    path = ROOT / document
    if not path.is_file():
        return "Versions non consignées"
    lines = path.read_text(encoding="utf-8").splitlines()
    return " · ".join(line.removeprefix("- ") for line in lines if re.search(r"Semgrep.*(?:Edition|CE|version)|CodeQL.*(?:CLI|version)", line, re.I)) or "Versions non consignées"


def _number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _score(metric, key):
    if key == "precision" and not precision_is_defined(metric):
        return None
    value = metric.get(key)
    return value if _number(value) else None


def _metrics(configs: dict) -> None:
    rows = []
    undefined = False
    for name, metric in configs.items():
        cells = []
        for key, label in (("precision", "Précision"), ("recall", "Rappel"), ("f1", "F1")):
            value = _score(metric, key)
            if value is None:
                no_predictions = key == "precision" and metric.get("TP") == metric.get("FP") == 0
                undefined |= no_predictions
                cells.append(f'<td data-label="{label}" class="absent">' + ("N/A" if no_predictions else "—") + "</td>")
            else:
                percent = f"{value * 100:.2f}".replace(".", ",") + " %"
                cells.append(f'<td data-label="{label}"><b>{percent}</b><div class="score-line"><i style="width:{value * 100:.4f}%"></i></div></td>')
        tone = {"Fusion": "merged", "Semgrep": "semgrep", "CodeQL": "codeql"}.get(name, "codeql")
        rows.append(f'<tr class="{tone}"><th scope="row">{escape(name)}</th>{"".join(cells)}</tr>')
    html(st, '<div class="score-box"><table aria-label="Performances des configurations"><thead><tr>'
             '<th>Configuration</th><th>Précision</th><th>Rappel</th><th>F1</th></tr></thead>'
             f'<tbody>{"".join(rows)}</tbody></table></div>')
    if undefined:
        st.caption("N/A indique une précision indéfinie. Aucun cas n’a été compté comme vrai positif ou faux positif.")
    counts = []
    for name, metric in configs.items():
        cells = "".join(f'<td data-label="{label}">{escape(str(metric.get(k) if _number(metric.get(k)) else "—"))}</td>'
                        for k, label in (("cases", "Cas"), ("TP", "Vrais positifs"), ("FP", "Faux positifs"),
                                         ("TN", "Vrais négatifs"), ("FN", "Faux négatifs")))
        counts.append(f'<tr><th scope="row">{escape(name)}</th>{cells}</tr>')
    section(st, "Cas évalués", "Un cas compte comme détecté quand le type de faiblesse attendu est retrouvé.")
    html(st, '<div class="score-box counts"><table aria-label="Matrice de confusion"><thead><tr><th>Configuration</th>'
             '<th>Cas</th><th>Vrais positifs</th><th>Faux positifs</th><th>Vrais négatifs</th><th>Faux négatifs</th>'
             f'</tr></thead><tbody>{"".join(counts)}</tbody></table></div>')


def _delta(configs: dict) -> None:
    fusion = configs.get("Fusion")
    if not fusion:
        return
    out = []
    for name in ("CodeQL", "Semgrep"):
        other = configs.get(name)
        if not other:
            continue
        if _number(other.get("cases")) and _number(fusion.get("cases")) and other["cases"] != fusion["cases"]:
            st.warning(f"Les effectifs de Fusion et {name} sont différents. Vérifiez le périmètre avant de comparer.")
            continue
        parts = []
        for key, label in (("TP", "vrais positifs"), ("FP", "faux positifs")):
            if _number(other.get(key)) and _number(fusion.get(key)):
                delta = fusion[key] - other[key]
                parts.append(f"<strong>{delta:+g}</strong> {label}" if delta else f"<strong>0</strong> écart de {label}")
        if _number(other.get("f1")) and _number(fusion.get("f1")):
            delta = round((fusion["f1"] - other["f1"]) * 100, 2)
            parts.append(f"<strong>{delta:+.2f}</strong> points de F1".replace(".", ",") if delta else "<strong>F1 identique</strong>")
        if parts:
            out.append(f'<div><span>Fusion face à {name}</span>{"".join(f"<span>{part}</span>" for part in parts)}</div>')
    if out:
        html(st, f'<div class="deltas">{"".join(out)}</div>')


def _source(dataset):
    if dataset == "Importer un JSON":
        if st.session_state["prisme_hosted"]:
            st.caption("Le fichier est transmis au serveur. Sélectionnez des mesures anonymisées.")
        upload = st.file_uploader("Comparaison ou évaluation au format JSON", type=["json"], key="evaluation-json-upload")
        if not upload:
            st.caption("Sélectionnez une comparaison des outils ou un fichier de mesures contenant les comptes et les scores.")
            return None
        data = json.loads(upload.getvalue().decode("utf-8-sig"))
        if isinstance(data, dict) and isinstance(data.get("comparison"), dict) and "configurations" in data["comparison"]:
            return normalize_comparison(data["comparison"]), upload.name, data.get("metadata") or {}, data.get("provenance") or {}
        comparison = normalize_comparison(data)
        return comparison, upload.name, {
            "origin": "Fichier importé", "description": data.get("description") or data.get("dataset", "Évaluation importée"),
            "evaluated_subset": data.get("evaluated_subset", "Périmètre fourni par le fichier"),
            "configuration": data.get("scanner_configuration"), "versions": data.get("scanner_versions"),
            "method": data.get("methodology"), "limitations": data.get("limitations"),
            "date": data.get("evaluation_date"), "language": data.get("language"),
        }, data.get("provenance", {})
    if dataset == "Mini-évaluation":
        real = st.radio("Provenance", ["Exemple simulé", "Exécution réelle archivée"], horizontal=True, key="mini-origin") == "Exécution réelle archivée"
        comparison, provenance = mini_comparison(real)
        path = "examples/reproducible-evaluation/results/" + ("real/" if real else "") + "fusion/metrics.json"
        return comparison, path, {
            "origin": "Exécution réelle archivée" if real else "Exemple simulé, sans scan",
            "description": "Mini-évaluation", "evaluated_subset": "Deux fichiers Python · Un cas positif et un contrôle",
            "configuration": "Règles Semgrep locales et CodeQL Python" if real else "Rapports JSON et SARIF écrits pour la démo",
            "method": "Comparaison aux deux étiquettes du fichier expectedresults-mini.csv.",
            "limitations": "Ces deux cas illustrent le calcul des scores. Ils ne mesurent pas la performance générale.",
            "language": "Python", "date": "10 décembre 2026" if real else None,
        }, provenance
    definition = DATASETS[dataset]
    comparison, source = load_dataset_comparison(dataset)
    if not comparison:
        raise ValueError(f"Fichier de mesures introuvable — {source}")
    juliet = dataset == "Juliet Test Suite"
    metadata = {
        "origin": "Mesures historiques", "description": definition["description"],
        "language": definition["language"], "configuration": definition["configuration"],
        "method": definition["method"], "limitations": definition["limitations"],
        "evaluated_subset": "766 fichiers Java · 750 positifs et 16 contrôles" if juliet else "1 230 cas Python · 452 positifs et 778 contrôles",
        "versions": _versions(definition["source_doc"]), "date": None,
    }
    return comparison, source, metadata, comparison.get("provenance", {})


def main() -> None:
    masthead(st)
    header(st, "Benchmarks", "Comparez Semgrep, CodeQL et leur fusion sur des cas dont le résultat attendu est connu.")
    dataset = st.radio("Jeu d’évaluation", [*DATASETS, "Mini-évaluation", "Importer un JSON"],
                       key="evaluation-dataset", horizontal=True, label_visibility="collapsed")
    try:
        result = _source(dataset)
        if result is None:
            return
        comparison, source, meta, provenance = result
        configurations = comparison["configurations"]
        if not isinstance(meta, dict):
            raise ValueError("Les métadonnées du rapport sont invalides.")
        for item in configurations.values():
            for key in ("precision", "recall", "f1"):
                if item.get(key) is not None and (not _number(item[key]) or not 0 <= item[key] <= 1):
                    raise ValueError(f"La valeur de {key} doit être comprise entre 0 et 1.")
    except (OSError, UnicodeError, ValueError, OverflowError) as exc:
        st.error(f"Évaluation indisponible. {exc}")
        return
    section(st, str(meta.get("origin", "Mesures importées")), str(meta.get("evaluated_subset", "Périmètre non précisé")))
    _delta(configurations)
    if dataset == "Juliet Test Suite":
        st.caption("Sous-ensemble uniquement. Les 17 alertes de CodeQL ne correspondaient pas à la catégorie attendue. La fusion et Semgrep ont le même F1.")
    if dataset == "OWASP Benchmark":
        st.caption("La fusion repère davantage de cas positifs et augmente le nombre de fausses alertes à vérifier.")
    _metrics(configurations)
    with st.expander("Comprendre les scores"):
        fact_list(st, [
            ("Précision", "Parmi les cas signalés, quelle proportion correspond à un cas positif attendu ?"),
            ("Rappel", "Parmi les cas positifs attendus, quelle proportion a été repérée ?"),
            ("F1", "Moyenne harmonique de la précision et du rappel. Elle permet de comparer leur équilibre."),
            ("Faux positif", "Un contrôle a été signalé à tort pour la faiblesse évaluée."),
            ("Faux négatif", "Un cas positif n’a pas été reconnu pour la faiblesse attendue."),
        ])
    with st.expander("Sources, méthode et limites"):
        fact_list(st, [("Source", source)] + [(label, meta.get(key) or "Non consigné") for key, label in (
            ("description", "Jeu de données"), ("language", "Langage"), ("configuration", "Configuration"),
            ("versions", "Versions"), ("date", "Date"), ("method", "Méthode"), ("limitations", "Limites"))])
        if comparison.get("note"):
            st.text(str(comparison["note"]))
        if provenance:
            st.json(provenance)
    exported = {"dataset": dataset, "source": source, "metadata": meta, "provenance": provenance, "comparison": comparison}
    st.download_button("Télécharger les résultats", json.dumps(exported, indent=2, ensure_ascii=False),
                       file_name="evaluation-sast.json", mime="application/json", icon=":material/download:")


main()
