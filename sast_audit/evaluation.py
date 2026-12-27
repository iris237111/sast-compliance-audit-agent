"""Scoring de cas étiquetés OWASP Benchmark et Juliet (au niveau fichier/cas)."""
from __future__ import annotations

import csv
import json
import os
import re
from bisect import bisect_right
from pathlib import Path
from typing import Any


def _cwe_list(value: Any) -> set[str]:
    values = value if isinstance(value, (list, tuple, set)) else [value]
    result: set[str] = set()
    for item in values:
        text = str(item or "")
        matches = re.findall(r"CWE[-_ ]?(\d{1,5})", text, re.I)
        if not matches and text.strip().isdigit():
            matches = [text.strip()]
        result.update(f"CWE-{int(number)}" for number in matches)
    return result


def _juliet_cwe(value: str) -> str:
    match = re.match(r"CWE[-_ ]?(\d+)", value, re.I)
    return f"CWE-{int(match.group(1))}" if match else "unknown"


_JULIET_METHOD = re.compile(
    r"(?m)^[ \t]*(?:(?:@[\w.]+(?:\([^\n]*\))?)[ \t]*\n[ \t]*)*"
    r"(?:(?:public|protected|private|static|final|synchronized|native|abstract|strictfp|default)\s+)*"
    r"[\w.$<>\[\], ?]+\s+(?P<name>bad\d*|good(?:\d+|G2B|B2G)?)\s*"
    r"\([^;{}]*\)\s*(?:throws\s+[^\{]+)?\{", re.I)
_JULIET_FILE_VARIANT = re.compile(r"_(?P<label>bad\w*|good\w*)$", re.I)


def _method_end(source: str, open_brace: int) -> int | None:
    depth = 0
    state = "code"
    i = open_brace
    while i < len(source):
        char = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if state == "line":
            if char == "\n": state = "code"
        elif state == "block":
            if char == "*" and nxt == "/": state = "code"; i += 1
        elif state == "string":
            if char == "\\": i += 1
            elif char == '"': state = "code"
        elif state == "char":
            if char == "\\": i += 1
            elif char == "'": state = "code"
        elif state == "textblock":
            if source.startswith('"""', i): state = "code"; i += 2
        else:
            if char == "/" and nxt == "/": state = "line"; i += 1
            elif char == "/" and nxt == "*": state = "block"; i += 1
            elif source.startswith('"""', i): state = "textblock"; i += 2
            elif char == '"': state = "string"
            elif char == "'": state = "char"
            elif char == "{": depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0: return i
        i += 1
    return None


def _juliet_units(corpus_root: Path) -> tuple[list[dict[str, Any]], int]:
    """Inventory Juliet bad/good file variants and methods, excluding generated antbuild copies."""
    if not corpus_root.is_dir(): raise ValueError(f"Dossier Juliet introuvable : {corpus_root}")
    units: list[dict[str, Any]] = []
    java_files = 0
    for directory, child_dirs, filenames in os.walk(corpus_root):
        child_dirs[:] = [name for name in child_dirs if name.lower() not in {"antbuild", "build"}]
        for filename in filenames:
            if not filename.lower().endswith(".java"): continue
            cwe_match = re.match(r"CWE[-_ ]?(\d+)_", filename, re.I)
            if not cwe_match: continue
            path = Path(directory) / filename
            java_files += 1
            cwe = f"CWE-{int(cwe_match.group(1))}"
            relative = path.relative_to(corpus_root).as_posix().lower()
            stem_match = _JULIET_FILE_VARIANT.search(path.stem)
            if stem_match:
                label = stem_match.group("label").lower()
                units.append({"path": relative, "cwe": cwe, "positive": label.startswith("bad"),
                              "start": 1, "end": 10**9, "unit": "file"})
                continue
            try: source = path.read_text(encoding="utf-8", errors="replace")
            except OSError: continue
            line_starts = [0] + [index + 1 for index, char in enumerate(source) if char == "\n"]
            for match in _JULIET_METHOD.finditer(source):
                end = _method_end(source, match.end() - 1)
                if end is None: continue
                name = match.group("name").lower()
                units.append({"path": relative, "cwe": cwe, "positive": name.startswith("bad"),
                              "start": bisect_right(line_starts, match.start()),
                              "end": bisect_right(line_starts, end), "unit": name})
    return units, java_files


def _juliet_report_path(value: str) -> str:
    normalized = value.replace("\\", "/").lower().split("#", 1)[0]
    marker = "/testcases/"
    if marker in normalized: return normalized.rsplit(marker, 1)[1]
    if normalized.startswith("testcases/"): return normalized[len("testcases/"):]
    return Path(normalized).name


def _observed(report: dict[str, Any]) -> dict[str, set[str]]:
    cases: dict[str, set[str]] = {}
    for row in report.get("findings", []):
        finding = row.get("finding", {})
        path = str(finding.get("path", "")).replace("\\", "/")
        cwes = set(finding.get("cwes", []))
        bench = re.search(r"BenchmarkTest\d+", path, re.I)
        if bench:
            cases.setdefault(bench.group(0), set()).update(cwes)
        else:
            p = Path(path)
            juliet = re.search(r"(CWE\d+_[^/]+?__[^/]+?)(?:_bad\d*|_good\d*)?\.[^.]+$", p.name, re.I)
            if juliet:
                cases.setdefault(juliet.group(1), set()).update(cwes)
            elif re.search(r"_(?:bad|good)\d*\.[^.]+$", p.name, re.I):
                cases.setdefault(p.stem, set()).update(cwes)
    return cases


def evaluate_benchmark(report: dict[str, Any], expected_csv: str | Path) -> dict[str, Any]:
    observed = _observed(report)
    expected: dict[str, tuple[bool, tuple[str, ...]]] = {}
    with Path(expected_csv).open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        rows = [row for row in reader if row]
    header_index = next((index for index, row in enumerate(rows)
                         if row[0].lstrip("# ").strip().lower() == "test name"), None)
    if header_index is None:
        raise ValueError("Aucun cas OWASP Benchmark lu: en-tête 'test name' absent du CSV expectedresults.")
    header = [cell.lstrip("# ").strip().lower() for cell in rows[header_index]]
    required = {"test name", "real vulnerability", "cwe"}
    if not required.issubset(header):
        raise ValueError("Le CSV OWASP Benchmark doit contenir test name, real vulnerability et CWE.")
    required_length = max(header.index(field) for field in required) + 1
    for row in rows[header_index + 1:]:
        if len(row) < required_length:
            continue
        values = dict(zip(header, row))
        name = values.get("test name", "").strip()
        if not re.fullmatch(r"BenchmarkTest\d+", name, re.I):
            continue
        label = values.get("real vulnerability", "").strip().lower()
        if label not in {"true", "false", "1", "0", "yes", "no"}:
            continue
        positive = label in {"true", "1", "yes"}
        cwes = tuple(sorted(_cwe_list(values.get("cwe", ""))))
        record = (positive, cwes)
        if name in expected and expected[name] != record:
            raise ValueError(f"Vérité terrain contradictoire pour {name} dans le CSV.")
        expected[name] = record
    metric_rows = []
    for name, (positive, cwes) in expected.items():
        detected_cwes = observed.get(name, set())
        detected = bool(set(cwes).intersection(detected_cwes)) if cwes else bool(detected_cwes)
        cwe_label = ",".join(cwes) if cwes else "UNKNOWN"
        metric_rows.append((positive, detected, cwe_label))
    if not metric_rows:
        raise ValueError("Aucun cas OWASP Benchmark lu. Vérifie expectedresults-*.csv.")
    return _metrics(metric_rows, "OWASP Benchmark")


def evaluate_juliet(report: dict[str, Any], corpus_root: str | Path | None = None,
                    mode: str = "full") -> dict[str, Any]:
    if mode not in {"full", "explicit"}:
        raise ValueError("Le mode Juliet doit être 'full' ou 'explicit'.")
    if mode == "full" and corpus_root:
        root = Path(corpus_root)
        units, java_files = _juliet_units(root)
        by_path: dict[str, list[dict[str, Any]]] = {}
        by_name: dict[str, list[dict[str, Any]]] = {}
        for unit in units:
            by_path.setdefault(unit["path"], []).append(unit)
            by_name.setdefault(Path(unit["path"]).name, []).append(unit)
        observed: dict[str, list[tuple[int, set[str]]]] = {}
        for row in report.get("findings", []):
            f = row.get("finding", {})
            path = _juliet_report_path(str(f.get("path", "")))
            keys = [path, Path(path).name]
            matched = False
            for key in keys:
                targets = by_path.get(key) or (by_name.get(key) if "/" not in key else None)
                if targets:
                    canonical = targets[0]["path"]
                    observed.setdefault(canonical, []).append((int(f.get("line") or 0), set(f.get("cwes", []))))
                    matched = True
                    break
            if not matched:
                for candidate in by_path:
                    if path.endswith("/" + candidate) or candidate.endswith("/" + path):
                        observed.setdefault(candidate, []).append((int(f.get("line") or 0), set(f.get("cwes", []))))
                        break
        rows = []
        for unit in units:
            detected = any(unit["cwe"] in cwes and (unit["unit"] == "file" or unit["start"] <= line <= unit["end"])
                           for line, cwes in observed.get(unit["path"], []))
            rows.append((unit["positive"], detected, unit["cwe"]))
        if not rows: raise ValueError("Aucun scénario Juliet bad/good ou méthode bad()/good* identifié.")
        result = _metrics(rows, "Juliet (méthodes et fichiers bad/good)")
        result["unit"] = "méthode bad/good ou fichier explicitement suffixé"
        result["source_files"] = java_files
        result["positive_units"] = sum(pos for pos, _, _ in rows)
        result["negative_units"] = sum(not pos for pos, _, _ in rows)
        result["note"] = "Score au niveau des méthodes bad/good et des fichiers explicitement suffixés; antbuild exclu. Les résultats sans CWE attendu ne sont pas comptés comme détection."
        return result

    if mode == "full" and not corpus_root:
        raise ValueError("--juliet-root est requis pour le mode full; utilise --juliet-mode explicit pour le score des rapports seuls.")

    # Explicitly labelled file mode retained for the documented 766-file subset.
    observed: dict[str, set[str]] = {}
    for row in report.get("findings", []):
        f = row.get("finding", {})
        name = Path(str(f.get("path", "")).replace("\\", "/")).name.lower()
        observed.setdefault(name, set()).update(f.get("cwes", []))
    rows = []
    if corpus_root:
        root = Path(corpus_root)
        if not root.is_dir(): raise ValueError(f"Dossier Juliet introuvable : {root}")
        for directory, child_dirs, filenames in os.walk(root):
            child_dirs[:] = [name for name in child_dirs if name.lower() not in {"antbuild", "build"}]
            for filename in filenames:
                if not filename.lower().endswith(".java"):
                    continue
                match = re.search(r"(CWE\d+_[^/]+?__[^/]+?)_(bad\d*|good\d*)\.java$", filename, re.I)
                if not match:
                    continue
                positive = match.group(2).lower().startswith("bad")
                expected_cwe = _juliet_cwe(match.group(1))
                detected = observed.get(filename.lower(), set())
                rows.append((positive, expected_cwe in detected, expected_cwe))
    else:
        for name, cwes in observed.items():
            match = re.search(r"(CWE\d+_[^/]+?__[^/]+?)_(bad\d*|good\d*)\.[^.]+$", name, re.I)
            if not match: continue
            positive = match.group(2).lower().startswith("bad")
            expected = _juliet_cwe(match.group(1))
            rows.append((positive, expected in cwes, expected))
    if not rows:
        raise ValueError("Aucun fichier Juliet *_bad* / *_good* identifié pour le score.")
    scope = "variantes à suffixe explicite" if corpus_root else "variantes étiquetées présentes dans le rapport"
    return _metrics(rows, f"Juliet ({scope})")


def _metric_counts(rows: list[tuple[bool, bool, str]]) -> dict[str, Any]:
    tp = sum(pos and det for pos, det, _ in rows)
    fn = sum(pos and not det for pos, det, _ in rows)
    fp = sum((not pos) and det for pos, det, _ in rows)
    tn = sum((not pos) and not det for pos, det, _ in rows)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "precision": round(precision, 4),
            "precision_defined": bool(tp + fp),
            "recall": round(recall, 4), "detection_rate": round(recall, 4),
            "false_positive_rate": round(false_positive_rate, 4), "f1": round(f1, 4), "cases": len(rows)}


def _metrics(rows: list[tuple[bool, bool, str]], name: str) -> dict[str, Any]:
    by_cwe: dict[str, list[tuple[bool, bool, str]]] = {}
    for row in rows: by_cwe.setdefault(row[2], []).append(row)
    return {"dataset": name, "unit": "cas/fichier étiqueté", **_metric_counts(rows),
            "by_cwe": {cwe: _metric_counts(group) for cwe, group in sorted(by_cwe.items())},
            "note": "Mesure indicative au niveau fichier/cas; le périmètre dépend du corpus fourni et la correspondance CWE doit être correcte."}


def evaluate_comparison(semgrep_report: dict[str, Any], codeql_report: dict[str, Any],
                        fusion_report: dict[str, Any], dataset: str, *,
                        expected_csv: str | Path | None = None,
                        juliet_root: str | Path | None = None,
                        juliet_mode: str = "full") -> dict[str, Any]:
    """Score the three configurations against one supplied ground-truth scope."""
    def score(report: dict[str, Any]) -> dict[str, Any]:
        if dataset == "benchmark":
            if not expected_csv:
                raise ValueError("--expected-csv est requis pour OWASP Benchmark.")
            return evaluate_benchmark(report, expected_csv)
        if dataset == "juliet":
            return evaluate_juliet(report, juliet_root, juliet_mode)
        raise ValueError(f"Jeu de données non pris en charge: {dataset}")

    configurations = {
        "Semgrep": score(semgrep_report),
        "CodeQL": score(codeql_report),
        "Fusion": score(fusion_report),
    }
    semgrep_metrics, codeql_metrics, fusion_metrics = (configurations[name] for name in ("Semgrep", "CodeQL", "Fusion"))
    report_inputs = {"Semgrep": semgrep_report, "CodeQL": codeql_report, "Fusion": fusion_report}
    tool_metadata = {}
    for name, report in report_inputs.items():
        execution = report.get("execution")
        if isinstance(execution, dict):
            tool_metadata[name] = execution
        else:
            tool_metadata[name] = {"status": "not recorded in source report"}
    cwes = sorted(set().union(*(set(metrics.get("by_cwe", {})) for metrics in configurations.values())))
    by_cwe = {cwe: {name: configurations[name].get("by_cwe", {}).get(cwe, _metric_counts([]))
                    for name in configurations} for cwe in cwes}
    return {
        "dataset": dataset,
        "evaluation_scope": {"expected_csv": str(expected_csv) if expected_csv else None,
                             "juliet_root": str(juliet_root) if juliet_root else None,
                             "juliet_mode": juliet_mode if dataset == "juliet" else None},
        "unit": "cas étiqueté (détection si CWE attendu présent)",
        "configurations": configurations,
        "tool_metadata": tool_metadata,
        "by_cwe": by_cwe,
        "comparison": {
            "fusion_f1_delta_vs_semgrep": round(fusion_metrics["f1"] - semgrep_metrics["f1"], 4),
            "fusion_f1_delta_vs_codeql": round(fusion_metrics["f1"] - codeql_metrics["f1"], 4),
            "fusion_recall_delta_vs_semgrep": round(fusion_metrics["recall"] - semgrep_metrics["recall"], 4),
            "fusion_recall_delta_vs_codeql": round(fusion_metrics["recall"] - codeql_metrics["recall"], 4),
            "fusion_fp_delta_vs_semgrep": fusion_metrics["FP"] - semgrep_metrics["FP"],
            "fusion_fp_delta_vs_codeql": fusion_metrics["FP"] - codeql_metrics["FP"],
        },
        "note": "Les trois rapports doivent provenir de la même version et du même corpus; la fusion ne doit pas être interprétée comme une preuve de vulnérabilité.",
    }


def precision_is_defined(metrics: dict[str, Any]) -> bool:
    tp, fp = metrics.get("TP"), metrics.get("FP")
    if isinstance(tp, (int, float)) and isinstance(fp, (int, float)):
        return tp + fp > 0
    return isinstance(metrics.get("precision"), (int, float))


def format_precision(metrics: dict[str, Any]) -> str:
    """La valeur numérique reste compatible avec les anciens rapports."""
    if not precision_is_defined(metrics):
        return "N/A"
    return f"{metrics['precision']:.2%}"


def comparison_markdown(result: dict[str, Any]) -> str:
    """Render the three-run evaluation as a reviewable Markdown report."""
    configurations = result["configurations"]
    lines = [
        f"# Comparaison des analyseurs — {result['dataset']}", "",
        f"**Unité :** {result['unit']}", "",
        "> Comparer uniquement des rapports issus du même corpus, de la même version et des mêmes paramètres. Une alerte n'est pas une vulnérabilité confirmée.", "",
        "## Résultats globaux", "",
        "| Configuration | Cas | TP | FP | TN | FN | Précision | Rappel | F1 | Taux faux positifs |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in ("Semgrep", "CodeQL", "Fusion"):
        metrics = configurations[name]
        lines.append(
            f"| {name} | {metrics['cases']} | {metrics['TP']} | {metrics['FP']} | {metrics['TN']} | {metrics['FN']} | "
            f"{format_precision(metrics)} | {metrics['recall']:.2%} | {metrics['f1']:.2%} | {metrics['false_positive_rate']:.2%} |"
        )
    delta = result["comparison"]
    lines += [
        "", "## Écart de la fusion", "",
        f"- F1 vs Semgrep : {delta['fusion_f1_delta_vs_semgrep']:+.2%}; vs CodeQL : {delta['fusion_f1_delta_vs_codeql']:+.2%}.",
        f"- Rappel vs Semgrep : {delta['fusion_recall_delta_vs_semgrep']:+.2%}; vs CodeQL : {delta['fusion_recall_delta_vs_codeql']:+.2%}.",
        f"- Faux positifs supplémentaires : {delta['fusion_fp_delta_vs_semgrep']:+d} vs Semgrep; {delta['fusion_fp_delta_vs_codeql']:+d} vs CodeQL.",
        "", "## Résultats par CWE", "",
        "| CWE | Outil | Cas | TP | FP | TN | FN | Précision | Rappel | F1 |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cwe, tools in result.get("by_cwe", {}).items():
        for name in ("Semgrep", "CodeQL", "Fusion"):
            metrics = tools[name]
            lines.append(
                f"| {cwe} | {name} | {metrics['cases']} | {metrics['TP']} | {metrics['FP']} | {metrics['TN']} | {metrics['FN']} | "
                f"{format_precision(metrics)} | {metrics['recall']:.2%} | {metrics['f1']:.2%} |"
            )
    scope = result.get("evaluation_scope", {})
    lines += ["", "## Périmètre", ""]
    lines += ["### Métadonnées des outils", ""]
    for name, metadata in result.get("tool_metadata", {}).items():
        if metadata.get("status") == "not recorded in source report":
            lines.append(f"- **{name} :** version/statut absents du rapport source.")
            continue
        parts = []
        for tool, item in metadata.items():
            if isinstance(item, dict):
                parts.append(f"{tool}: {item.get('status', 'inconnu')}, {item.get('version', 'version inconnue')}")
        lines.append(f"- **{name} :** " + ("; ".join(parts) if parts else str(metadata)))
    for key, value in scope.items():
        if value:
            lines.append(f"- **{key} :** `{value}`")
    lines += ["", f"_{result['note']}_", ""]
    return "\n".join(lines)


def evaluate(report_path: str | Path, dataset: str, expected_csv: str | Path | None = None,
             juliet_root: str | Path | None = None, juliet_mode: str = "full") -> dict[str, Any]:
    try:
        report = json.loads(Path(report_path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Impossible de lire le rapport d'évaluation {report_path}: {exc}") from exc
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("Le rapport d'évaluation doit être un report.json normalisé contenant 'findings'.")
    if dataset == "benchmark":
        if not expected_csv: raise ValueError("--expected-csv est requis pour OWASP Benchmark.")
        return evaluate_benchmark(report, expected_csv)
    return evaluate_juliet(report, juliet_root, juliet_mode)
