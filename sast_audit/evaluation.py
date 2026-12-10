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
    return {f"CWE-{n}" for n in re.findall(r"(?:CWE[-_ ]?)?(\d{1,4})", str(value or ""), re.I)}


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
    rows = []
    with Path(expected_csv).open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        header = None
        for row in reader:
            if not row: continue
            if row[0].lstrip("# ").strip().lower() == "test name":
                header = [cell.lstrip("# ").strip().lower() for cell in row]
                continue
            if header and row[0].startswith("BenchmarkTest"):
                values = dict(zip(header, row))
                name = values.get("test name", "").strip()
                positive = values.get("real vulnerability", "").strip().lower() == "true"
                cwe = next(iter(_cwe_list(values.get("cwe", ""))), "")
                detected = cwe in observed.get(name, set()) if cwe else name in observed
                rows.append((positive, detected, cwe))
    if not rows:
        raise ValueError("Aucun cas OWASP Benchmark lu. Vérifie expectedresults-*.csv.")
    return _metrics(rows, "OWASP Benchmark")


def evaluate_juliet(report: dict[str, Any], corpus_root: str | Path | None = None,
                    mode: str = "full") -> dict[str, Any]:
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
        for path in root.rglob("*"):
            if not path.is_file(): continue
            match = re.search(r"(CWE\d+_[^/]+?__[^/]+?)_(bad\d*|good\d*)\.[^.]+$", path.name, re.I)
            if not match: continue
            positive = match.group(2).lower().startswith("bad")
            expected = {_juliet_cwe(match.group(1))}
            detected = observed.get(path.name.lower(), set())
            rows.append((positive, bool(detected & expected), _juliet_cwe(match.group(1))))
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
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4), "cases": len(rows)}


def _metrics(rows: list[tuple[bool, bool, str]], name: str) -> dict[str, Any]:
    by_cwe: dict[str, list[tuple[bool, bool, str]]] = {}
    for row in rows: by_cwe.setdefault(row[2], []).append(row)
    return {"dataset": name, "unit": "cas/fichier étiqueté", **_metric_counts(rows),
            "by_cwe": {cwe: _metric_counts(group) for cwe, group in sorted(by_cwe.items())},
            "note": "Mesure indicative au niveau fichier/cas; le périmètre dépend du corpus fourni et la correspondance CWE doit être correcte."}


def evaluate(report_path: str | Path, dataset: str, expected_csv: str | Path | None = None,
             juliet_root: str | Path | None = None, juliet_mode: str = "full") -> dict[str, Any]:
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    if dataset == "benchmark":
        if not expected_csv: raise ValueError("--expected-csv est requis pour OWASP Benchmark.")
        return evaluate_benchmark(report, expected_csv)
    return evaluate_juliet(report, juliet_root, juliet_mode)
