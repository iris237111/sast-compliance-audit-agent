"""Helpers de compatibilité pour l’interface graphique Streamlit."""
from __future__ import annotations

import hashlib
import json
from html import escape
from typing import Any

from .core import Finding, Verdict, parse_sarif, parse_semgrep

MAX_REPORT_UPLOAD_BYTES = 20 * 1024 * 1024
SEVERITY_COLORS = {
    "CRITICAL": "#FF3B30", "HIGH": "#FF5A1F", "MEDIUM": "#FFB020",
    "LOW": "#3DDC97", "INFO": "#8B9399", "UNKNOWN": "#5F676D",
}


def _review_key(verdict: Verdict) -> str:
    """Clé stable d’un avis IA, calculée depuis le verdict déterministe."""
    finding = verdict.finding
    raw = json.dumps({
        "path": finding.path, "line": finding.line, "rule": finding.rule_id,
        "cwes": finding.cwes, "message": finding.message, "severity": verdict.severity,
        "sources": sorted(verdict.sources),
    }, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def _read_upload(upload: Any, kind: str) -> list[Finding]:
    """Valide puis normalise un rapport scanner chargé dans le navigateur."""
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


def _run_label(mode: str) -> str:
    """Libellé d’audit concis, maintenu pour les tests et anciennes pages."""
    labels = {"Démo": "DÉMO · EXEMPLE", "Importer des rapports": "IMPORT · JSON / SARIF", "Analyser un dépôt": "SCAN · SEMGREP / CODEQL"}
    try:
        return labels[mode]
    except KeyError as exc:
        raise ValueError(f"Mode d'interface inconnu : {mode}") from exc


def _findings_from_scan(scan: Any) -> list[Finding]:
    """Aplatit les groupes dédupliqués sans perdre les preuves d’origine."""
    return [finding for group in scan.groups for finding in group.findings]


def _distribution_panel(title: str, caption: str, rows: list[tuple[str, int, str]]) -> str:
    """Construit un fragment HTML sûr pour les petits graphiques de distribution."""
    maximum = max((count for _, count, _ in rows), default=0)
    bars = []
    for label, count, color in rows:
        width = round(count / maximum * 100) if maximum else 0
        bars.append(f"<div class='bar-row'><span class='bar-label'>{escape(label)}</span><div class='bar-track'><div class='bar-fill' style='width:{width}%;background:{escape(color)}'></div></div><span class='bar-value'>{count}</span></div>")
    content = "".join(bars) if maximum else "<div class='empty-chart'>Aucun résultat à répartir pour le moment.</div>"
    return f"<div class='chart-panel'><div class='chart-title'>{escape(title)}</div><div class='chart-caption'>{escape(caption)}</div>{content}</div>"


def main() -> None:
    """Compatibilité pour les anciens lanceurs; le point d’entrée est app.py."""
    from .ui.navigation import run
    run()
