"""Scans interactifs sur une sélection de sources, avec les règles livrées par Prisme."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile
from threading import BoundedSemaphore
import time

from .analyzers import AnalyzerExecution, AnalyzerLauncherAgent, _resolve_executable
from .core import parse_semgrep
from .orchestrator import SASTOrchestrator
from .sources import MIB, Project

_RULES = Path(__file__).resolve().parents[1] / "semgrep_rules.yml"
_SLOT = BoundedSemaphore(1)


@contextmanager
def scan_slot():
    if not _SLOT.acquire(blocking=False):
        raise ValueError("Une analyse est déjà en cours. Réessayez dans quelques instants.")
    try:
        yield
    finally:
        _SLOT.release()


def _semgrep(root: Path) -> tuple[AnalyzerExecution, list[str], int]:
    """Profil limité. Aucun argument ou fichier de configuration fourni par le projet."""
    executable = _resolve_executable("semgrep")
    if not executable:
        raise ValueError("Semgrep est indisponible sur cette installation. Vérifiez les dépendances de Prisme.")
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "PATHEXT", "LANG", "LC_ALL", "COMSPEC", "SYSTEMDRIVE"}
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    env.update({key: str(root.parent) for key in ("HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR")})
    env.update(PYTHONUTF8="1", PYTHONSAFEPATH="1", SEMGREP_SEND_METRICS="off")
    command = [executable, "scan", "--json", "--config", str(_RULES), "--jobs=1",
               "--max-memory=256", "--timeout=5", "--metrics=off", "--disable-version-check",
               "--no-git-ignore", "--no-rewrite-rule-ids", str(root)]
    start = time.monotonic()
    try:
        # Le répertoire de travail ne contient aucun module envoyé par le visiteur.
        with tempfile.TemporaryFile(dir=root.parent) as output:
            result = subprocess.run(command, cwd=root.parent, stdout=output, stderr=subprocess.DEVNULL,
                                    stdin=subprocess.DEVNULL, timeout=120, shell=False, env=env)
            if result.returncode not in (0, 1):
                raise ValueError(f"Échec de Semgrep (code {result.returncode}). Vérifiez l’installation et les règles.")
            output.seek(0)
            raw = output.read(6 * MIB + 1)
        if len(raw) > 6 * MIB:
            raise ValueError("Trop de résultats. Sélectionnez un sous-dossier.")
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("Rapport Semgrep incomplet.")
        if len(data["results"]) > 500:
            raise ValueError("Plus de 500 alertes. Réduisez la sélection pour obtenir un rapport complet.")
        count = len(data.get("paths", {}).get("scanned", []))
        if not count:
            raise ValueError("Semgrep n’a lu aucun fichier. Vérifiez le contenu du projet Python.")
        for item in data["results"]:
            item["path"] = Path(item["path"]).resolve().relative_to(root).as_posix()
        findings = parse_semgrep(data)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("Le délai de 120 s est dépassé. Essayez avec un dossier plus petit.") from exc
    except (OSError, TypeError, AttributeError, KeyError, json.JSONDecodeError) as exc:
        raise ValueError("Impossible de lire la sortie de Semgrep. Vérifiez l’installation.") from exc
    messages = []
    if data.get("errors"):
        messages.append("Semgrep a signalé des erreurs de lecture ou d’analyse. Vérifiez la couverture des fichiers.")
    return AnalyzerExecution("Semgrep", "success", version=str(data.get("version", "inconnue")),
                             duration_seconds=time.monotonic() - start, exit_code=result.returncode,
                             findings=findings), messages, count


def _codeql(root: Path) -> AnalyzerExecution:
    installed = _RULES.parent / "data/codeql/codeql/codeql.exe"
    launcher = AnalyzerLauncherAgent(codeql_executable=str(installed) if installed.is_file() else "codeql",
                                     low_memory=True)
    return launcher.run_codeql_source(root, root.parent / "database", "python", build_mode="none")


def scan_project(project: Project, *, hosted: bool, assisted: bool = False,
                 sarif: dict | None = None, progress=None):
    """CodeQL est local. Une session hébergée peut associer un SARIF du même projet."""
    if not project.files:
        raise ValueError("Choisissez des fichiers Python.")
    imported = None
    if sarif is not None:
        if not hosted or not isinstance(sarif, dict) or not isinstance(sarif.get("runs"), list):
            raise ValueError("Rapport CodeQL SARIF attendu.")
        imported = AnalyzerLauncherAgent().import_codeql(sarif)
        if imported.status != "imported" or not sarif["runs"] or any(
                str((run.get("tool") or {}).get("driver", {}).get("name", "")).lower() != "codeql"
                for run in sarif["runs"]):
            raise ValueError("Le fichier ne contient pas de rapport CodeQL valide.")
        if any(f.path not in project.files for f in imported.findings):
            raise ValueError("Les chemins du SARIF ne correspondent pas au dossier choisi. Utilisez la même racine.")
    with tempfile.TemporaryDirectory(prefix="prisme-") as temp:
        root = Path(temp).resolve() / "src"
        project.write_to(root)
        if progress:
            progress(f"{len(project.files)} fichier(s) Python retenu(s). Lancement de Semgrep"
                     + ("." if hosted else " et de CodeQL."))
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = None if hosted else pool.submit(_codeql, root)
            try:
                semgrep, warnings, count = _semgrep(root)
            except ValueError as exc:
                semgrep = AnalyzerExecution("Semgrep", "failed", error=str(exc))
                warnings, count = [], 0
            codeql = future.result() if future else imported
        if semgrep.status == "failed" and (not codeql or codeql.status == "failed"):
            raise ValueError(semgrep.error + (" CodeQL a également échoué." if codeql else ""))
        if semgrep.status == "success" and count != len(project.files):
            warnings.append(f"Semgrep a parcouru {count} fichier(s) sur {len(project.files)}.")
        results = [semgrep] + ([codeql] if codeql else [])
        records = {r.tool: r.to_dict() for r in results}
        for record in records.values():
            record.pop("command", None)
            record.pop("commands", None)
        records["Semgrep"]["source"] = f"{count} fichier(s) parcouru(s) · semgrep_rules.yml"
        if imported:
            records["CodeQL"]["source"] = "SARIF fourni pour ce projet"
        if progress:
            progress("Regroupement des alertes, arbitrage et rédaction des contrôles ASVS.")
        scan = SASTOrchestrator(groq_agents=assisted).run(
            [f for r in results for f in r.findings], execution=records)
    scope = {"origin": "github" if project.repository else "upload",
             "hosted": hosted, "python_files": len(project.files), "semgrep_files": count,
             "rules": "semgrep_rules.yml", "repository": project.repository,
             "ref": project.ref, "commit": project.commit, "folder": project.folder}
    scan.report["source_scope"] = scope
    origin = (f"{project.repository} ({project.commit or project.ref})" if project.repository
              else "Sélection de fichiers")
    if project.folder:
        origin += f" / {project.folder}"
    scan.markdown += (f"\n\n## Périmètre de l’analyse\n\n- Source : {origin}\n"
                      f"- Python : {len(project.files)} fichier(s) retenu(s), {count} parcouru(s) par Semgrep.\n"
                      "- Règles de Prisme : concaténation SQL et appels subprocess avec shell=True.\n")
    if hosted and not imported:
        scan.markdown += "- CodeQL non exécuté sur le serveur.\n"
    return scan, warnings
