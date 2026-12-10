"""CLI de démonstration et connecteurs facultatifs Semgrep / CodeQL."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .core import Finding, arbitrate, load_findings, parse_sarif, parse_semgrep, report_json, report_markdown
from .evaluation import evaluate


def _write_reports(findings: list[Finding], output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    verdicts = arbitrate(findings)
    (output / "report.md").write_text(report_markdown(verdicts), encoding="utf-8")
    (output / "report.json").write_text(json.dumps(report_json(verdicts), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Rapports écrits dans : {output.resolve()}")
    print(f"Constats après déduplication : {len(verdicts)}")


def _demo() -> list[Finding]:
    semgrep = {"results": [
        {"check_id": "python.lang.security.audit.dangerous-subprocess-use", "path": "examples/vulnerable_app.py", "start": {"line": 12}, "extra": {"message": "Commande shell construite avec une entrée non fiable", "severity": "ERROR", "metadata": {"cwe": ["CWE-78"], "confidence": "HIGH"}}},
        {"check_id": "python.django.security.audit.raw-sql", "path": "examples/vulnerable_app.py", "start": {"line": 20}, "extra": {"message": "Requête SQL construite par concaténation", "severity": "WARNING", "metadata": {"cwe": ["CWE-89"]}}},
    ]}
    sarif = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/sql-injection", "properties": {"security-severity": "8.0", "tags": ["external/cwe/cwe-089"]}}]}}, "results": [{"ruleId": "py/sql-injection", "level": "error", "message": {"text": "User-controlled data reaches a SQL query"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "examples/vulnerable_app.py"}, "region": {"startLine": 20}}}]}]}]}
    return parse_semgrep(semgrep) + parse_sarif(sarif)


def _run_semgrep(source: Path, config: str) -> list[Finding]:
    if not shutil.which("semgrep"):
        raise RuntimeError("Semgrep absent. Installe-le, ou fournis --semgrep-json.")
    cmd = ["semgrep", "scan", "--json", "--config", config, str(source)]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Semgrep a échoué ({result.returncode}): {result.stderr[-1200:]}")
    return parse_semgrep(json.loads(result.stdout), source)


def _run_codeql(database: Path, output_file: Path, queries: str | None, codeql_cli: str = "codeql",
                source_root: Path | None = None) -> list[Finding]:
    executable = codeql_cli if Path(codeql_cli).is_file() else shutil.which(codeql_cli)
    if not executable:
        raise RuntimeError("CodeQL CLI absent. Installe-le, ou fournis --codeql-sarif.")
    cmd = [str(executable), "database", "analyze", str(database), "--format=sarif-latest", f"--output={output_file}"]
    if queries: cmd.append(queries)
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"CodeQL a échoué ({result.returncode}): {result.stderr[-1200:]}")
    return load_findings(output_file, "sarif", source_root)


def _create_codeql_database(source: Path, database: Path, language: str, build_mode: str,
                            codeql_cli: str = "codeql") -> None:
    executable = codeql_cli if Path(codeql_cli).is_file() else shutil.which(codeql_cli)
    if not executable:
        raise RuntimeError("CodeQL CLI absent. Installe-le, ou fournis --codeql-sarif.")
    cmd = [str(executable), "database", "create", str(database), f"--language={language}",
           f"--source-root={source}", f"--build-mode={build_mode}"]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"Création de base CodeQL échouée ({result.returncode}): {result.stderr[-1600:]}")


def _analyze_codeql(database: Path, queries: str | None, codeql_cli: str,
                    sarif_out: Path | None = None, source_root: Path | None = None) -> list[Finding]:
    if sarif_out:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        return _run_codeql(database, sarif_out, queries, codeql_cli, source_root)
    with tempfile.TemporaryDirectory(prefix="sast-audit-") as temp:
        return _run_codeql(database, Path(temp) / "codeql.sarif", queries, codeql_cli, source_root)


def main() -> None:
    parser = argparse.ArgumentParser(prog="sast-audit", description="Arbitre des résultats Semgrep et CodeQL, puis génère des rapports.")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="Générer un exemple autonome sans installer d'analyseurs")
    demo.add_argument("--out", type=Path, default=Path("build/demo"))
    analyze = sub.add_parser("analyze", help="Importer les rapports JSON/SARIF ou lancer Semgrep/CodeQL")
    analyze.add_argument("--semgrep-json", type=Path)
    analyze.add_argument("--codeql-sarif", type=Path)
    analyze.add_argument("--source", type=Path, help="Dépôt à analyser avec Semgrep")
    analyze.add_argument("--semgrep-config", default="auto")
    analyze.add_argument("--codeql-db", type=Path, help="Base CodeQL préalablement créée")
    analyze.add_argument("--codeql-cli", default="codeql", help="Nom de commande ou chemin vers codeql.exe")
    analyze.add_argument("--codeql-source-root", type=Path, help="Créer une base CodeQL depuis ce dépôt")
    analyze.add_argument("--codeql-language", help="Langage CodeQL, par exemple python ou java-kotlin")
    analyze.add_argument("--codeql-build-mode", choices=("none", "autobuild"), default="none")
    analyze.add_argument("--codeql-db-out", type=Path, default=Path("build/codeql-db"))
    analyze.add_argument("--codeql-sarif-out", type=Path, help="Conserver le SARIF CodeQL généré")
    analyze.add_argument("--codeql-queries", help="Suite ou pack de requêtes CodeQL facultatif")
    analyze.add_argument("--source-root", type=Path, help="Racine du dépôt pour unifier les chemins des analyseurs")
    analyze.add_argument("--out", type=Path, default=Path("build/audit"))
    score = sub.add_parser("evaluate", help="Calculer précision, rappel et F1 sur les cas étiquetés")
    score.add_argument("--report", type=Path, required=True, help="report.json produit par analyze")
    score.add_argument("--dataset", choices=("benchmark", "juliet"), required=True)
    score.add_argument("--expected-csv", type=Path, help="CSV expectedresults-*.csv de OWASP Benchmark")
    score.add_argument("--juliet-root", type=Path, help="Racine du corpus Juliet pour inclure les fichiers sans alerte")
    score.add_argument("--juliet-mode", choices=("full", "explicit"), default="full",
                       help="full score les méthodes bad/good et fichiers suffixés; explicit limite le score aux suffixes")
    score.add_argument("--out", type=Path, default=Path("build/evaluation.json"))
    args = parser.parse_args()
    try:
        if args.command == "demo":
            _write_reports(_demo(), args.out)
            return
        if args.command == "evaluate":
            result = evaluate(args.report, args.dataset, args.expected_csv, args.juliet_root, args.juliet_mode)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            print(f"Évaluation écrite dans : {args.out.resolve()}")
            return
        findings: list[Finding] = []
        source_root = args.source_root or args.source or args.codeql_source_root
        if args.semgrep_json: findings += load_findings(args.semgrep_json, "semgrep", source_root)
        if args.codeql_sarif: findings += load_findings(args.codeql_sarif, "sarif", source_root)
        if args.source: findings += _run_semgrep(args.source, args.semgrep_config)
        if args.codeql_db:
            findings += _analyze_codeql(args.codeql_db, args.codeql_queries, args.codeql_cli, args.codeql_sarif_out, source_root)
        if args.codeql_source_root:
            if not args.codeql_language:
                parser.error("--codeql-language est requis avec --codeql-source-root")
            _create_codeql_database(args.codeql_source_root, args.codeql_db_out, args.codeql_language, args.codeql_build_mode, args.codeql_cli)
            findings += _analyze_codeql(args.codeql_db_out, args.codeql_queries, args.codeql_cli, args.codeql_sarif_out, args.codeql_source_root)
        if not (args.semgrep_json or args.codeql_sarif or args.source or args.codeql_db or args.codeql_source_root):
            parser.error("Fournis au moins une entrée : --semgrep-json, --codeql-sarif, --source ou une option CodeQL")
        _write_reports(findings, args.out)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
