"""Agent Lanceur-Analyseurs: imports et exécutions Semgrep / CodeQL sécurisés."""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .core import Finding, _confidence, _cwes, _location, _safe_int, _severity, parse_sarif, parse_semgrep


LOGGER = logging.getLogger(__name__)
MAX_DIAGNOSTIC_CHARS = 2000


@dataclass
class AnalyzerExecution:
    tool: str
    status: str
    command: list[str] = field(default_factory=list)
    commands: list[list[str]] = field(default_factory=list)
    version: str = "unknown"
    duration_seconds: float = 0.0
    exit_code: int | None = None
    findings: list[Finding] = field(default_factory=list)
    error: str = ""
    stdout: str = ""
    stderr: str = ""
    operation: str = "scan"

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Public execution metadata excludes scanner stdout and stderr."""
        result: dict[str, Any] = {
            "tool": self.tool,
            "status": self.status,
            "operation": self.operation,
            "command": self.command,
            "commands": self.commands or ([self.command] if self.command else []),
            "version": self.version,
            "duration_seconds": round(self.duration_seconds, 3),
            "exit_code": self.exit_code,
            "finding_count": self.finding_count,
        }
        if self.error:
            result["error"] = self.error[:MAX_DIAGNOSTIC_CHARS]
        return result


def _process_env() -> dict[str, str]:
    """Do not pass application credentials to scanner child processes."""
    return {key: value for key, value in os.environ.items()
            if key.upper() not in {"GEMINI_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY"}}


def _resolve_executable(name: str) -> str | None:
    candidate = Path(name)
    if candidate.is_file():
        return str(candidate.resolve())
    located = shutil.which(name)
    if located:
        return located
    executable_name = name if name.lower().endswith(".exe") else name + ".exe"
    local_candidate = Path(sys.executable).resolve().parent / executable_name
    return str(local_candidate) if local_candidate.is_file() else None


def _run_process(tool: str, command: list[str], *, timeout: int,
                 expected_codes: tuple[int, ...] = (0,), version: str = "unknown") -> AnalyzerExecution:
    start = time.monotonic()
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                                errors="replace", check=False, timeout=timeout,
                                env=_process_env(), shell=False)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return AnalyzerExecution(tool=tool, status="failed", command=command, version=version,
                                  duration_seconds=time.monotonic() - start,
                                  error=f"Délai dépassé après {timeout} s.", stdout=stdout, stderr=stderr)
    except OSError as exc:
        return AnalyzerExecution(tool=tool, status="failed", command=command, version=version,
                                  duration_seconds=time.monotonic() - start,
                                  error=f"Impossible de lancer l'analyseur: {exc}")
    status = "success" if result.returncode in expected_codes else "failed"
    error = "" if status == "success" else f"Code de sortie {result.returncode}: {result.stderr[-MAX_DIAGNOSTIC_CHARS:]}"
    return AnalyzerExecution(tool=tool, status=status, command=command, commands=[command],
                             version=version, duration_seconds=time.monotonic() - start,
                             exit_code=result.returncode, error=error,
                             stdout=result.stdout, stderr=result.stderr)


def _tool_version(executable: str, tool: str) -> str:
    args = [executable, "--version"] if tool == "Semgrep" else [executable, "version"]
    try:
        result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                                errors="replace", check=False, timeout=15,
                                env=_process_env(), shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    text = (result.stdout or result.stderr).strip().splitlines()
    return text[0][:250] if text else "unknown"


def _parse_normalized_findings(data: dict[str, Any], source_root: str | Path | None) -> list[Finding]:
    """Rehydrate project report evidence without collapsing it to the winning verdict."""
    entries = data.get("findings")
    if not isinstance(entries, list):
        raise ValueError("'findings' doit être une liste.")
    findings: list[Finding] = []
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ValueError(f"Constat normalisé #{index} doit être un objet.")
        primary = entry.get("finding", entry)
        if not isinstance(primary, dict):
            raise ValueError(f"Constat normalisé #{index}: 'finding' doit être un objet.")
        evidence = entry.get("evidence")
        if evidence is None:
            evidence = [primary]
        if not isinstance(evidence, list):
            raise ValueError(f"Constat normalisé #{index}: 'evidence' doit être une liste.")
        if not evidence:
            evidence = [primary]
        for evidence_index, item in enumerate(evidence, 1):
            if not isinstance(item, dict):
                raise ValueError(f"Preuve #{evidence_index} du constat #{index} doit être un objet.")
            tool = item.get("tool")
            rule_id = item.get("rule_id")
            path = item.get("path")
            if not all(isinstance(value, str) and value.strip() for value in (tool, rule_id, path)):
                raise ValueError(f"Preuve #{evidence_index} du constat #{index}: tool, rule_id et path sont requis.")
            cwes = item.get("cwes", [])
            fingerprints = item.get("fingerprints", {})
            raw_evidence = item.get("raw_evidence", {})
            source_locations = item.get("source_locations", [])
            sink_locations = item.get("sink_locations", [])
            if (not isinstance(cwes, list) or not isinstance(fingerprints, dict)
                    or not isinstance(raw_evidence, dict)
                    or not isinstance(source_locations, list) or not isinstance(sink_locations, list)
                    or not all(isinstance(location, dict) for location in source_locations + sink_locations)):
                raise ValueError(f"Preuve #{evidence_index} du constat #{index}: CWE, fingerprints ou raw_evidence invalides.")
            findings.append(Finding(
                tool=tool, rule_id=rule_id, message=str(item.get("message") or rule_id),
                severity=_severity(item.get("severity")), path=_location(path, source_root),
                line=_safe_int(item.get("line")), end_line=_safe_int(item.get("end_line")),
                cwes=_cwes(cwes), confidence=_confidence(item.get("confidence")),
                fingerprint=str(item.get("fingerprint") or ""),
                fingerprints={str(key): str(value) for key, value in fingerprints.items()},
                asvs_candidates=[str(value) for value in item.get("asvs_candidates", [])]
                if isinstance(item.get("asvs_candidates", []), list) else [],
                raw_evidence=raw_evidence,
                source_locations=source_locations, sink_locations=sink_locations,
            ))
    return findings


class AnalyzerLauncherAgent:
    """Structured adapter for Semgrep and CodeQL import/scan workflows."""
    name = "Lanceur-Analyseurs"

    def __init__(self, *, semgrep_executable: str = "semgrep", codeql_executable: str = "codeql",
                 timeout: int = 900, low_memory: bool = False) -> None:
        if timeout <= 0:
            raise ValueError("Le délai d'exécution doit être supérieur à zéro.")
        self.semgrep_executable = semgrep_executable
        self.codeql_executable = codeql_executable
        self.timeout = timeout
        self.low_memory = low_memory

    def import_semgrep(self, data: dict[str, Any], source_root: str | Path | None = None) -> AnalyzerExecution:
        try:
            if not isinstance(data, dict):
                raise ValueError("le document racine doit être un objet JSON.")
            if isinstance(data.get("results"), list):
                findings = parse_semgrep(data, source_root)
            elif isinstance(data.get("findings"), list):
                findings = _parse_normalized_findings(data, source_root)
            else:
                raise ValueError("attendu 'results' (Semgrep brut) ou 'findings' (rapport projet normalisé).")
            return AnalyzerExecution("Semgrep", "imported", findings=findings, operation="import")
        except (TypeError, ValueError) as exc:
            return AnalyzerExecution("Semgrep", "failed", error=f"Rapport invalide: {exc}", operation="import")

    def import_codeql(self, data: dict[str, Any], source_root: str | Path | None = None) -> AnalyzerExecution:
        try:
            if not isinstance(data, dict):
                raise ValueError("le document racine doit être un objet JSON.")
            if isinstance(data.get("runs"), list):
                findings = parse_sarif(data, source_root)
            elif isinstance(data.get("findings"), list):
                findings = _parse_normalized_findings(data, source_root)
            else:
                raise ValueError("attendu 'runs' (SARIF) ou 'findings' (rapport projet normalisé).")
            return AnalyzerExecution("CodeQL", "imported", findings=findings, operation="import")
        except (TypeError, ValueError) as exc:
            return AnalyzerExecution("CodeQL", "failed", error=f"Rapport SARIF invalide: {exc}", operation="import")

    def _version(self, tool: str, executable: str) -> str:
        return _tool_version(executable, tool)

    def run_semgrep(self, source: str | Path, config: str = "auto") -> AnalyzerExecution:
        root = Path(source)
        if not root.is_dir():
            return AnalyzerExecution("Semgrep", "failed", error=f"Dossier source introuvable: {root}")
        executable = _resolve_executable(self.semgrep_executable)
        if not executable:
            return AnalyzerExecution("Semgrep", "failed", error="Semgrep absent. Installe-le ou importe un rapport JSON.")
        if config not in {"auto"} and not config.startswith(("p/", "r/", "s/")) and not Path(config).exists():
            return AnalyzerExecution("Semgrep", "failed", error=f"Configuration Semgrep introuvable: {config}")
        command = [executable, "scan", "--json", "--config", config, str(root.resolve())]
        result = _run_process("Semgrep", command, timeout=self.timeout, expected_codes=(0, 1),
                              version=self._version("Semgrep", executable))
        if result.status != "success":
            return result
        try:
            parsed = json.loads(result.stdout)
            result.findings = parse_semgrep(parsed, root)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            result.status = "failed"
            result.error = f"Sortie Semgrep invalide: {exc}"
        return result

    def run_codeql_database(self, database: str | Path, queries: str | None = None,
                            sarif_out: str | Path | None = None,
                            source_root: str | Path | None = None) -> AnalyzerExecution:
        db = Path(database)
        if not db.is_dir():
            return AnalyzerExecution("CodeQL", "failed", error=f"Base CodeQL introuvable: {db}")
        executable = _resolve_executable(self.codeql_executable)
        if not executable:
            return AnalyzerExecution("CodeQL", "failed", error="CodeQL CLI absent. Installe-le ou importe un rapport SARIF.")
        version = self._version("CodeQL", executable)
        if sarif_out:
            destination = Path(sarif_out)
            destination.parent.mkdir(parents=True, exist_ok=True)
            return self._analyze_database(executable, version, db, destination, queries, source_root)
        with tempfile.TemporaryDirectory(prefix="sast-audit-") as temporary:
            return self._analyze_database(executable, version, db, Path(temporary) / "codeql.sarif", queries, source_root)

    def _analyze_database(self, executable: str, version: str, database: Path, output: Path,
                          queries: str | None, source_root: str | Path | None) -> AnalyzerExecution:
        command = [executable, "database", "analyze", str(database.resolve()), "--format=sarif-latest", f"--output={output.resolve()}"]
        # Keep the bundled classroom example usable alongside Semgrep on low-memory laptops.
        # Other repositories retain CodeQL's own resource settings.
        examples = Path(__file__).resolve().parents[1] / "examples"
        if self.low_memory or (source_root is not None and Path(source_root).resolve() == examples):
            command.extend(["--ram=2048", "--threads=1"])
        if queries:
            command.append(queries)
        result = _run_process("CodeQL", command, timeout=self.timeout, version=version)
        if result.status != "success":
            return result
        try:
            with output.open(encoding="utf-8-sig") as handle:
                result.findings = parse_sarif(json.load(handle), source_root)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            result.status = "failed"
            result.error = f"SARIF CodeQL absent ou invalide: {exc}"
        return result

    def run_codeql_source(self, source: str | Path, database: str | Path, language: str,
                          build_mode: str = "none", queries: str | None = None,
                          sarif_out: str | Path | None = None, *, rebuild: bool = False) -> AnalyzerExecution:
        root, db = Path(source), Path(database)
        if not root.is_dir():
            return AnalyzerExecution("CodeQL", "failed", error=f"Dossier source introuvable: {root}")
        if db.exists():
            if not rebuild:
                return AnalyzerExecution("CodeQL", "failed", error=(
                    f"La base CodeQL existe déjà: {db}. Choisis un autre --codeql-db-out ou passe explicitement "
                    "--rebuild-codeql-db pour la remplacer. Aucune base existante n'a été supprimée."
                ))
            db_abs, root_abs = db.resolve(), root.resolve()
            if (db.is_symlink() or db_abs == db_abs.parent or db_abs == root_abs
                    or db_abs in root_abs.parents or root_abs in db_abs.parents):
                return AnalyzerExecution("CodeQL", "failed", error=(
                    f"Refus de reconstruire {db}: le chemin est la racine du système, le dépôt source, "
                    "un dossier à l'intérieur du dépôt source, un lien symbolique ou un parent du dépôt. "
                    "Choisis un dossier de base dédié."
                ))
            try:
                if db.is_dir():
                    shutil.rmtree(db)
                else:
                    db.unlink()
            except OSError as exc:
                return AnalyzerExecution("CodeQL", "failed", error=f"Impossible de supprimer la base demandée pour reconstruction: {exc}")
        if build_mode not in {"none", "autobuild"}:
            return AnalyzerExecution("CodeQL", "failed", error=f"Mode de construction non pris en charge: {build_mode}")
        executable = _resolve_executable(self.codeql_executable)
        if not executable:
            return AnalyzerExecution("CodeQL", "failed", error="CodeQL CLI absent. Installe-le ou importe un rapport SARIF.")
        version = self._version("CodeQL", executable)
        create_command = [executable, "database", "create", str(db.resolve()), f"--language={language}",
                          f"--source-root={root.resolve()}", f"--build-mode={build_mode}"]
        created = _run_process("CodeQL", create_command, timeout=self.timeout, version=version)
        if created.status != "success":
            created.error = "Création de la base CodeQL échouée. " + created.error
            return created
        result = self.run_codeql_database(db, queries, sarif_out, root)
        result.duration_seconds += created.duration_seconds
        result.commands = [create_command, *result.commands]
        if created.stdout:
            result.stdout = created.stdout[-MAX_DIAGNOSTIC_CHARS:] + result.stdout
        if created.stderr:
            result.stderr = created.stderr[-MAX_DIAGNOSTIC_CHARS:] + result.stderr
        return result

    def run_parallel(self, source: str | Path, *, semgrep_config: str = "auto",
                     codeql_database: str | Path, codeql_language: str,
                     codeql_build_mode: str = "none", codeql_queries: str | None = None,
                     semgrep: bool = True, codeql: bool = True,
                     rebuild_codeql_database: bool = False,
                     codeql_sarif_out: str | Path | None = None) -> dict[str, AnalyzerExecution]:
        tasks: dict[str, Callable[[], AnalyzerExecution]] = {}
        if semgrep:
            tasks["semgrep"] = lambda: self.run_semgrep(source, semgrep_config)
        if codeql:
            tasks["codeql"] = lambda: self.run_codeql_source(
                source, codeql_database, codeql_language, codeql_build_mode, codeql_queries,
                codeql_sarif_out, rebuild=rebuild_codeql_database,
            )
        with ThreadPoolExecutor(max_workers=max(1, len(tasks))) as executor:
            futures = {name: executor.submit(task) for name, task in tasks.items()}
            results = {name: future.result() for name, future in futures.items()}
        for name, result in results.items():
            LOGGER.info("Analyseur %s: status=%s findings=%d duration=%.2fs", name, result.status,
                        result.finding_count, result.duration_seconds)
        return results

    def run_parallel_with_database(self, source: str | Path, database: str | Path, *,
                                   semgrep_config: str = "auto", codeql_queries: str | None = None,
                                   source_root: str | Path | None = None,
                                   codeql_sarif_out: str | Path | None = None) -> dict[str, AnalyzerExecution]:
        """Run Semgrep on a source tree alongside CodeQL analysis of an existing database."""
        tasks: dict[str, Callable[[], AnalyzerExecution]] = {
            "semgrep": lambda: self.run_semgrep(source, semgrep_config),
            "codeql": lambda: self.run_codeql_database(database, codeql_queries,
                                                        codeql_sarif_out, source_root),
        }
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = {name: executor.submit(task) for name, task in tasks.items()}
            results = {name: future.result() for name, future in futures.items()}
        for name, result in results.items():
            LOGGER.info("Analyseur %s: status=%s findings=%d duration=%.2fs", name, result.status,
                        result.finding_count, result.duration_seconds)
        return results
