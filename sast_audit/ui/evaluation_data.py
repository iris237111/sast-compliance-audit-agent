"""Chargement strict des mesures existantes et reproductibles."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..evaluation import evaluate, precision_is_defined

ROOT = Path(__file__).resolve().parents[2]
DATASETS = {
    "OWASP Benchmark": {
        "comparison": ROOT / "build" / "benchmark-comparison-final.json",
        "published": ROOT / "examples" / "published-results" / "owasp-python.json",
        "language": "Python",
        "description": "Jeu de cas OWASP Benchmark Python accompagné de sa vérité terrain CSV.",
        "configuration": "Semgrep p/security-audit; CodeQL CLI et requêtes Python intégrées; fusion des deux rapports.",
        "method": "Cas positif compté détecté si une alerte contient le CWE attendu; comparaison sur le même CSV de vérité terrain.",
        "limitations": "Les cas synthétiques ne représentent pas tous les flux de projets réels. Les métriques dépendent des versions et des règles.",
        "source_doc": "RESULTATS_BENCHMARK.md",
    },
    "Juliet Test Suite": {
        "comparison": ROOT / "build" / "juliet-comparison-corrected.json",
        "published": ROOT / "examples" / "published-results" / "juliet-java.json",
        "language": "Java",
        "description": "Suite Juliet Java; les résultats documentés portent sur le sous-ensemble étiqueté explicitement.",
        "configuration": "Semgrep p/security-audit; CodeQL CLI avec les requêtes Java intégrées; rapports individuels puis fusion.",
        "method": "Comparaison sur les fichiers _bad/_good explicitement marqués, avec CWE attendu. Les méthodes mixtes demandent un mode distinct.",
        "limitations": "Le résultat existant couvre 766 unités (750 positives, 16 négatives); la suite complète n’a pas été évaluée.",
        "source_doc": "RESULTATS_JULIET.md",
    },
}


def read_json_object(path: Path) -> dict[str, Any]:
    """Lit un JSON d’évaluation et rejette les racines incompatibles."""
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Impossible de lire {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{path} doit contenir un objet JSON.")
    return value


def normalize_comparison(data: dict[str, Any]) -> dict[str, Any]:
    """Normalise une comparaison à trois outils ou un fichier métrique simple."""
    if not isinstance(data, dict):
        raise ValueError("La racine du JSON doit être un objet.")
    configs = data.get("configurations")
    if isinstance(configs, dict) and configs:
        if any(not isinstance(metrics, dict) for metrics in configs.values()):
            raise ValueError("Chaque configuration doit contenir un objet de métriques JSON.")
        return data
    required = ("TP", "FP", "FN", "precision", "recall", "f1")
    if all(key in data for key in required):
        return {"dataset": data.get("dataset", "Fichier importé"), "unit": data.get("unit", "Non disponible"),
                "configurations": {"Fichier importé": data}, "note": data.get("note", "")}
    raise ValueError("JSON incompatible : attendu 'configurations' ou des métriques TP/FP/FN/précision/rappel/F1.")


def load_dataset_comparison(name: str) -> tuple[dict[str, Any] | None, str]:
    """Charge les métriques existantes sans en fabriquer si le fichier manque."""
    definition = DATASETS[name]
    path = definition["comparison"]
    if not path.is_file():
        path = definition["published"]
    if not path.is_file():
        try:
            display_path = str(path.relative_to(ROOT))
        except ValueError:
            display_path = str(path)
        return None, display_path
    return normalize_comparison(read_json_object(path)), str(path.relative_to(ROOT))


def mini_comparison(real_scanners: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    """Évalue les rapports archivés sur les deux seuls cas de démonstration."""
    base = ROOT / "examples" / "reproducible-evaluation" / "results"
    root = base / ("real" if real_scanners else "")
    expected = ROOT / "examples" / "reproducible-evaluation" / "expectedresults-mini.csv"
    reports = {
        label: root / folder / "report.json"
        for label, folder in (("Semgrep", "semgrep"), ("CodeQL", "codeql"), ("Fusion", "fusion"))
    }
    missing = [str(path.relative_to(ROOT)) for path in [*reports.values(), expected] if not path.is_file()]
    if missing:
        raise FileNotFoundError("Fichiers mini-évaluation absents : " + ", ".join(missing))
    configurations = {label: evaluate(path, "benchmark", expected_csv=expected) for label, path in reports.items()}
    provenance_path = root / "fusion" / "metrics.json"
    provenance = read_json_object(provenance_path).get("provenance", {}) if provenance_path.is_file() else {}
    comparison = {
        "dataset": "Mini-évaluation reproductible (2 cas)" if not real_scanners else "Mini-évaluation réelle (2 cas)",
        "unit": "deux fichiers Python de fixture locale",
        "configurations": configurations,
        "comparison": {},
        "note": "Résultat sur deux cas seulement; ne représente ni OWASP Benchmark complet ni Juliet.",
    }
    return comparison, provenance


def interpretation(configurations: dict[str, Any]) -> list[str]:
    """Produit des constats descriptifs à partir des métriques réellement chargées."""
    fusion = configurations.get("Fusion")
    if not isinstance(fusion, dict):
        return ["Les métriques de Fusion sont indisponibles; aucune conclusion comparative n’est calculée."]
    conclusions = []
    for tool in ("Semgrep", "CodeQL"):
        baseline = configurations.get(tool)
        if not isinstance(baseline, dict):
            continue
        deltas = {key: fusion.get(key) - baseline.get(key) for key in ("precision", "recall", "f1")
                  if isinstance(fusion.get(key), (int, float)) and isinstance(baseline.get(key), (int, float))
                  and (key != "precision" or (precision_is_defined(fusion) and precision_is_defined(baseline)))}
        fp_delta = fusion.get("FP") - baseline.get("FP") if isinstance(fusion.get("FP"), (int, float)) and isinstance(baseline.get("FP"), (int, float)) else None
        labels = {"precision": "précision", "recall": "rappel", "f1": "F1-score"}
        changes = [f"{labels[key]} {value:+.1%}" for key, value in deltas.items()]
        if fp_delta is not None:
            changes.append(f"{fp_delta:+g} faux positif(s)")
        if changes:
            conclusions.append(f"Face à {tool}, Fusion présente : " + "; ".join(changes) + ".")
        else:
            conclusions.append(f"Comparaison avec {tool} indisponible : les métriques communes manquent.")
    if len(conclusions) and "Fusion" in configurations:
        conclusions.append("La combinaison peut couvrir des alertes manquées par un outil seul, avec un volume de faux positifs qui peut aussi augmenter; les écarts ci-dessus décrivent le compromis observé sur ce jeu uniquement.")
    if not conclusions:
        conclusions.append("Les configurations disponibles ne permettent pas de comparaison complète.")
    return conclusions
