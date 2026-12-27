"""CLI du pipeline SAST, du lancement des analyseurs et de l'évaluation."""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

from .analyzers import AnalyzerExecution, AnalyzerLauncherAgent
from .core import Finding, parse_sarif, parse_semgrep
from .evaluation import comparison_markdown, evaluate, evaluate_comparison, format_precision
from .orchestrator import orchestrate


def _demo() -> list[Finding]:
    semgrep = {"results": [
        {"check_id": "python.lang.security.audit.dangerous-subprocess-use", "path": "examples/vulnerable_app.py", "start": {"line": 12}, "extra": {"message": "Commande shell construite avec une entrée non fiable", "severity": "ERROR", "metadata": {"cwe": ["CWE-78"], "confidence": "HIGH"}}},
        {"check_id": "python.django.security.audit.raw-sql", "path": "examples/vulnerable_app.py", "start": {"line": 20}, "extra": {"message": "Requête SQL construite par concaténation", "severity": "WARNING", "metadata": {"cwe": ["CWE-89"]}}},
    ]}
    sarif = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/sql-injection", "properties": {"security-severity": "8.0", "tags": ["external/cwe/cwe-089"]}}]}}, "results": [{"ruleId": "py/sql-injection", "level": "error", "message": {"text": "Requête SQL construite avec une entrée non fiable"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "examples/vulnerable_app.py"}, "region": {"startLine": 20}}}]}]}]}
    return parse_semgrep(semgrep) + parse_sarif(sarif)


def _write_reports(findings: list[Finding], output: Path,
                   executions: dict[str, AnalyzerExecution] | None = None, *, groq_agents: bool = False) -> bool:
    execution_data = {name: item.to_dict() for name, item in (executions or {}).items()}
    result = orchestrate(findings, execution=execution_data or None, groq_agents=groq_agents)
    if groq_agents:
        review = result.report.get("assisted_review")
        if review:
            print(f"Revue {review['case_id']} · {review['accepted']} décision(s) Groq sur {review['requests']} tentative(s).")
            if review["fallback"]:
                print(f"{review['fallback']} Poursuite locale.", file=sys.stderr)
        else:
            print("Aucun constat à soumettre à Groq.")
    output.mkdir(parents=True, exist_ok=True)
    (output / "report.md").write_text(result.markdown, encoding="utf-8")
    (output / "report.json").write_text(json.dumps(result.report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Rapports écrits dans : {output.resolve()}")
    print(f"Constats normalisés : {len(findings)}; groupes après déduplication : {len(result.verdicts)}")
    failed = False
    for name, execution in (executions or {}).items():
        print(f"{execution.tool}: {execution.status}, {execution.finding_count} constat(s), {execution.version}")
        if execution.error:
            print(f"  {execution.error}", file=sys.stderr)
        failed |= execution.status == "failed"
    return failed


def _read_report(path: Path, kind: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Impossible de lire {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"Le rapport {path} doit contenir un objet JSON.")
    if kind == "semgrep":
        if isinstance(value.get("results"), list):
            return value
        if isinstance(value.get("findings"), list):
            return value
        raise ValueError(f"Format Semgrep invalide dans {path}: attendu un export brut avec 'results' ou un rapport projet normalisé avec 'findings'.")
    if kind == "sarif":
        if isinstance(value.get("runs"), list):
            return value
        if isinstance(value.get("findings"), list):
            return value
        raise ValueError(f"Format CodeQL invalide dans {path}: attendu un SARIF avec 'runs' ou un rapport projet normalisé avec 'findings'.")
    if kind == "fusion":
        if isinstance(value.get("findings"), list):
            return value
        raise ValueError(f"Rapport fusion normalisé invalide dans {path}: le champ 'findings' doit être une liste.")
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sast-audit", description="Orchestre Semgrep et CodeQL, arbitre les alertes et produit des rapports explicables.")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="Générer un exemple sans lancer les outils")
    demo.add_argument("--out", type=Path, default=Path("build/demo"))

    analyze = sub.add_parser("analyze", help="Importer des rapports ou lancer Semgrep/CodeQL")
    analyze.add_argument("--semgrep-json", type=Path)
    analyze.add_argument("--codeql-sarif", type=Path, help="SARIF existant à importer")
    analyze.add_argument("--source", type=Path, help="Analyser ce dépôt avec Semgrep")
    analyze.add_argument("--semgrep-config", default="auto")
    analyze.add_argument("--codeql-db", type=Path, help="Base CodeQL déjà créée")
    analyze.add_argument("--codeql-cli", default="codeql")
    analyze.add_argument("--codeql-source-root", type=Path, help="Créer une base CodeQL depuis ce dépôt")
    analyze.add_argument("--codeql-language")
    analyze.add_argument("--codeql-build-mode", choices=("none", "autobuild"), default="none")
    analyze.add_argument("--codeql-db-out", type=Path,
                         help="Dossier de base CodeQL (par défaut, un dossier build/codeql-db-<id> unique)")
    analyze.add_argument("--rebuild-codeql-db", action="store_true",
                         help="Supprimer explicitement la base existante --codeql-db-out avant de la recréer")
    analyze.add_argument("--codeql-sarif-out", type=Path, help="Conserver le SARIF CodeQL généré")
    analyze.add_argument("--codeql-queries", help="Pack ou suite CodeQL facultatif")
    analyze.add_argument("--source-root", type=Path, help="Racine pour normaliser les chemins importés")
    analyze.add_argument("--timeout", type=int, default=900, help="Délai maximal par commande, en secondes")
    analyze.add_argument("--out", type=Path, default=Path("build/audit"))
    for command in (demo, analyze):
        command.add_argument("--groq-agents", action="store_true",
                             help="Autoriser les agents à envoyer les indicateurs d’un constat prioritaire à Groq (5 requêtes maximum).")

    score = sub.add_parser("evaluate", help="Évaluer un rapport sur la vérité terrain")
    score.add_argument("--report", type=Path, required=True)
    score.add_argument("--dataset", choices=("benchmark", "juliet"), required=True)
    score.add_argument("--expected-csv", type=Path)
    score.add_argument("--juliet-root", type=Path)
    score.add_argument("--juliet-mode", choices=("full", "explicit"), default="full")
    score.add_argument("--out", type=Path, default=Path("build/evaluation.json"))

    compare = sub.add_parser("compare", help="Comparer Semgrep seul, CodeQL seul et la fusion sur une vérité terrain commune")
    compare.add_argument("--semgrep-report", type=Path, required=True)
    compare.add_argument("--codeql-report", type=Path, required=True)
    compare.add_argument("--fusion-report", type=Path, required=True)
    compare.add_argument("--dataset", choices=("benchmark", "juliet"), required=True)
    compare.add_argument("--expected-csv", type=Path)
    compare.add_argument("--juliet-root", type=Path)
    compare.add_argument("--juliet-mode", choices=("full", "explicit"), default="full")
    compare.add_argument("--out", type=Path, default=Path("build/comparison.json"))
    return parser


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    try:
        if args.command == "demo":
            _write_reports(_demo(), args.out, groq_agents=args.groq_agents)
            return
        if args.command == "evaluate":
            result = evaluate(args.report, args.dataset, args.expected_csv, args.juliet_root, args.juliet_mode)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            print(f"Évaluation écrite dans : {args.out.resolve()}")
            return
        if args.command == "compare":
            reports = [_read_report(args.semgrep_report, "semgrep"),
                       _read_report(args.codeql_report, "sarif"),
                       _read_report(args.fusion_report, "fusion")]
            result = evaluate_comparison(*reports, args.dataset, expected_csv=args.expected_csv,
                                         juliet_root=args.juliet_root, juliet_mode=args.juliet_mode)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            args.out.with_suffix(".md").write_text(comparison_markdown(result), encoding="utf-8")
            print("Configuration | Cas | TP | FP | TN | FN | Précision | Rappel | F1")
            for name in ("Semgrep", "CodeQL", "Fusion"):
                metrics = result["configurations"][name]
                print(f"{name} | {metrics['cases']} | {metrics['TP']} | {metrics['FP']} | {metrics['TN']} | {metrics['FN']} | {format_precision(metrics)} | {metrics['recall']:.2%} | {metrics['f1']:.2%}")
            print(f"Comparaison JSON écrite dans : {args.out.resolve()}")
            print(f"Comparaison Markdown écrite dans : {args.out.with_suffix('.md').resolve()}")
            return

        source_root = args.source_root or args.source or args.codeql_source_root
        if args.rebuild_codeql_db and (not args.codeql_source_root or args.codeql_db):
            parser.error("--rebuild-codeql-db ne s'applique qu'à la création d'une nouvelle base avec --codeql-source-root, sans --codeql-db.")
        codeql_db_out = args.codeql_db_out or Path("build") / f"codeql-db-{uuid.uuid4().hex[:10]}"
        launcher = AnalyzerLauncherAgent(codeql_executable=args.codeql_cli, timeout=args.timeout)
        findings: list[Finding] = []
        executions: dict[str, AnalyzerExecution] = {}
        if args.semgrep_json:
            imported = launcher.import_semgrep(_read_report(args.semgrep_json, "semgrep"), source_root)
            executions["Semgrep import"] = imported
        if args.codeql_sarif:
            imported = launcher.import_codeql(_read_report(args.codeql_sarif, "sarif"), source_root)
            executions["CodeQL import"] = imported

        analyzer_failures = False
        if args.source and args.codeql_source_root and args.source.resolve() == args.codeql_source_root.resolve() and not args.codeql_db:
            if not args.codeql_language:
                parser.error("--codeql-language est requis avec --codeql-source-root")
            executions.update(launcher.run_parallel(
                args.source, semgrep_config=args.semgrep_config, codeql_database=codeql_db_out,
                codeql_language=args.codeql_language, codeql_build_mode=args.codeql_build_mode,
                codeql_queries=args.codeql_queries, semgrep=True, codeql=True,
                rebuild_codeql_database=args.rebuild_codeql_db,
                codeql_sarif_out=args.codeql_sarif_out))
        elif args.source and args.codeql_db:
            executions.update(launcher.run_parallel_with_database(
                args.source, args.codeql_db, semgrep_config=args.semgrep_config,
                codeql_queries=args.codeql_queries, source_root=source_root,
                codeql_sarif_out=args.codeql_sarif_out))
        else:
            if args.source:
                executions["Semgrep"] = launcher.run_semgrep(args.source, args.semgrep_config)
            if args.codeql_db:
                executions["CodeQL"] = launcher.run_codeql_database(
                    args.codeql_db, args.codeql_queries, args.codeql_sarif_out, source_root)
            elif args.codeql_source_root:
                if not args.codeql_language:
                    parser.error("--codeql-language est requis avec --codeql-source-root")
                executions["CodeQL"] = launcher.run_codeql_source(
                    args.codeql_source_root, codeql_db_out, args.codeql_language,
                    args.codeql_build_mode, args.codeql_queries, args.codeql_sarif_out,
                    rebuild=args.rebuild_codeql_db)
        if not any((args.semgrep_json, args.codeql_sarif, args.source, args.codeql_db, args.codeql_source_root)):
            parser.error("Fournis une entrée ou une option d'analyseur.")
        for execution in executions.values():
            findings.extend(execution.findings)
            analyzer_failures |= execution.status == "failed"
        import_failures = any(execution.status == "failed" for name, execution in executions.items()
                              if "import" in name)
        failed = _write_reports(findings, args.out, executions, groq_agents=args.groq_agents)
        if failed or analyzer_failures or import_failures:
            raise SystemExit(2)
    except SystemExit:
        raise
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
