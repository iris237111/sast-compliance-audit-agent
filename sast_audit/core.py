"""Normalisation, déduplication, arbitrage et rapport des constats SAST."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable


SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class Finding:
    tool: str
    rule_id: str
    message: str
    severity: str
    path: str = "unknown"
    line: int = 0
    cwes: list[str] = field(default_factory=list)
    confidence: str = "MEDIUM"
    fingerprint: str = ""
    asvs_candidates: list[str] = field(default_factory=list)


@dataclass
class Verdict:
    finding: Finding
    sources: list[str]
    severity: str
    confidence: str
    decision: str
    rationale: str


def _severity(value: Any) -> str:
    if isinstance(value, (float, int)):
        return "CRITICAL" if value >= 9 else "HIGH" if value >= 7 else "MEDIUM" if value >= 4 else "LOW"
    value = str(value or "WARNING").upper()
    if value in {"ERROR", "CRITICAL"}: return "CRITICAL" if value == "CRITICAL" else "HIGH"
    if value in {"WARNING", "MEDIUM", "MODERATE"}: return "MEDIUM"
    if value in {"INFO", "NOTE", "LOW"}: return "LOW" if value != "INFO" else "INFO"
    return "MEDIUM"


def _cwes(value: Any) -> list[str]:
    if value is None: return []
    raw = value if isinstance(value, list) else [value]
    result = []
    for item in raw:
        for match in re.findall(r"CWE[-_: ]?(\d+)", str(item), flags=re.I):
            result.append(f"CWE-{int(match)}")
    return sorted(set(result))


def _metadata_cwes(metadata: dict[str, Any]) -> list[str]:
    vals = []
    for key, value in metadata.items():
        if "cwe" in key.lower(): vals.extend(_cwes(value))
    return sorted(set(vals))


def _location(path: Any, source_root: str | Path | None = None) -> str:
    raw = str(path or "unknown").replace("\\", "/").removeprefix("file://")
    candidate = Path(raw)
    if source_root and raw != "unknown":
        root = Path(source_root).resolve()
        try:
            if candidate.is_absolute():
                resolved = candidate.resolve()
            else:
                from_cwd = candidate.resolve()
                resolved = from_cwd if from_cwd.is_relative_to(root) else (root / candidate).resolve()
            return resolved.relative_to(root).as_posix()
        except (OSError, ValueError):
            pass
    return candidate.as_posix()


def parse_semgrep(data: dict[str, Any], source_root: str | Path | None = None) -> list[Finding]:
    findings = []
    for result in data.get("results", []):
        extra = result.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        start = result.get("start", {}) or {}
        findings.append(Finding(
            tool="Semgrep", rule_id=str(result.get("check_id", "unknown")),
            message=str(extra.get("message") or result.get("check_id") or "Constat sans message"),
            severity=_severity(extra.get("severity")), path=_location(result.get("path"), source_root),
            line=int(start.get("line") or 0), cwes=_metadata_cwes(metadata),
            confidence=str(metadata.get("confidence", "MEDIUM")).upper(),
            fingerprint=str((result.get("extra", {}).get("fingerprint") or "")),
        ))
    return findings


def parse_sarif(data: dict[str, Any], source_root: str | Path | None = None) -> list[Finding]:
    findings = []
    for run in data.get("runs", []):
        tool = str((run.get("tool", {}).get("driver", {}) or {}).get("name", "CodeQL"))
        rules = {str(r.get("id")): r for r in (run.get("tool", {}).get("driver", {}) or {}).get("rules", [])}
        for result in run.get("results", []):
            rule_id = str(result.get("ruleId", "unknown"))
            rule = rules.get(rule_id, {})
            props = {**(rule.get("properties", {}) or {}), **(result.get("properties", {}) or {})}
            message = result.get("message", {}) or {}
            locs = result.get("locations", []) or [{}]
            physical = ((locs[0].get("physicalLocation", {}) or {}))
            artifact = physical.get("artifactLocation", {}) or {}
            region = physical.get("region", {}) or {}
            tags = props.get("tags", []) or []
            cwes = _metadata_cwes(props)
            cwes.extend(_cwes(tags))
            level = props.get("security-severity") or result.get("level", "warning")
            findings.append(Finding(
                tool=tool, rule_id=rule_id,
                message=str(message.get("text") or rule.get("shortDescription", {}).get("text") or rule_id),
                severity=_severity(level), path=_location(artifact.get("uri"), source_root),
                line=int(region.get("startLine") or 0), cwes=sorted(set(cwes)),
                confidence=str(props.get("precision", "MEDIUM")).upper(),
                fingerprint=str((result.get("fingerprints", {}) or {}).get("primaryLocationLineHash", "")),
            ))
    return findings


def load_findings(path: str | Path, kind: str, source_root: str | Path | None = None) -> list[Finding]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if kind == "semgrep": return parse_semgrep(data, source_root)
    if kind == "sarif": return parse_sarif(data, source_root)
    raise ValueError(f"Format non pris en charge: {kind}")


def asvs_for(finding: Finding) -> list[str]:
    """Correspondances précises et explicables; les autres restent à examiner."""
    table = {
        "CWE-89": ["ASVS 5.0.0 §V1.2.4 — requêtes paramétrées contre l'injection SQL"],
        "CWE-78": ["ASVS 5.0.0 §V1.2.5 — prévention de l'injection de commandes système"],
        "CWE-611": ["ASVS 5.0.0 §V1.5.1 — configuration restrictive des analyseurs XML (XXE)"],
    }
    refs = sorted({ref for cwe in finding.cwes for ref in table.get(cwe, [])})
    if refs: return refs
    combined = f"{finding.rule_id} {finding.message}".lower()
    if any(x in combined for x in ("xss", "cross-site scripting", "html injection")):
        return ["ASVS 5.0.0 §V1.2 — prévention des injections (exigence précise à confirmer)"]
    return ["Correspondance ASVS à confirmer manuellement (CWE ou contexte insuffisant)"]


def arbitrate(findings: Iterable[Finding]) -> list[Verdict]:
    by_location: dict[tuple[str, int], list[list[Finding]]] = defaultdict(list)
    for finding in findings:
        location = (_location(finding.path).lower(), finding.line)
        family = re.sub(r"[^a-z0-9]+", " ", finding.rule_id.lower()).strip()
        matching = []
        for index, group in enumerate(by_location[location]):
            group_cwes = {cwe for member in group for cwe in member.cwes}
            group_rules = {re.sub(r"[^a-z0-9]+", " ", member.rule_id.lower()).strip() for member in group}
            if finding.cwes and group_cwes.intersection(finding.cwes): matching.append(index)
            elif not finding.cwes and not group_cwes and family in group_rules: matching.append(index)
        if not matching:
            by_location[location].append([finding])
        else:
            base = matching[0]
            by_location[location][base].append(finding)
            for index in reversed(matching[1:]):
                by_location[location][base].extend(by_location[location].pop(index))
    groups = [group for location_groups in by_location.values() for group in location_groups]
    verdicts = []
    for group in groups:
        winner = max(group, key=lambda f: SEVERITY_RANK.get(f.severity, 0))
        sources = sorted({f.tool for f in group})
        severities = [f.severity for f in group]
        severity = max(severities, key=lambda x: SEVERITY_RANK.get(x, 0))
        agreement = len(sources)
        confidence = "HIGH" if agreement >= 2 else "MEDIUM"
        decision = "À examiner" if severity in {"HIGH", "CRITICAL"} else "À confirmer"
        rationale = f"Sévérité maximale conservée ({severity}); détecté par {agreement} analyseur(s). Un résultat SAST reste une alerte à valider, pas une preuve d'exploitabilité."
        merged = Finding(**asdict(winner))
        merged.cwes = sorted({cwe for f in group for cwe in f.cwes})
        merged.asvs_candidates = asvs_for(merged)
        verdicts.append(Verdict(merged, sources, severity, confidence, decision, rationale))
    return sorted(verdicts, key=lambda v: (-SEVERITY_RANK.get(v.severity, 0), v.finding.path, v.finding.line))


def report_json(verdicts: list[Verdict]) -> dict[str, Any]:
    return {"project": "SAST orchestré", "asvs_version": "5.0.0", "findings": [asdict(v) for v in verdicts],
            "summary": {s.lower(): sum(v.severity == s for v in verdicts) for s in SEVERITY_RANK}}


def report_markdown(verdicts: list[Verdict]) -> str:
    counts = {s: sum(v.severity == s for v in verdicts) for s in SEVERITY_RANK}
    lines = ["# Rapport d'audit SAST", "", "> Les constats sont des alertes statiques à vérifier manuellement. Le score ASVS indique une piste de vérification, pas une certification de conformité.", "",
             "## Synthèse", "", f"Constats après déduplication : **{len(verdicts)}**. " + " · ".join(f"{s}: {n}" for s, n in counts.items()), "", "## Constats", ""]
    if not verdicts: lines.append("Aucun constat dans les fichiers d'entrée fournis.")
    for i, v in enumerate(verdicts, 1):
        f = v.finding
        lines += [f"### {i}. [{v.severity}] {f.rule_id}", "", f"- **Fichier :** `{f.path}:{f.line}`", f"- **Outils :** {', '.join(v.sources)}", f"- **CWE :** {', '.join(f.cwes) if f.cwes else 'non fourni'}", f"- **Décision :** {v.decision} (confiance {v.confidence})", f"- **ASVS :** {'; '.join(f.asvs_candidates)}", f"- **Règle / message :** {f.message.replace(chr(10), ' ')}", f"- **Justification :** {v.rationale}", "", "**Action recommandée :** examiner le code autour de la ligne indiquée, confirmer si une entrée contrôlée par l'utilisateur atteint la fonction sensible, puis documenter le résultat.", ""]
    lines += ["## Limites", "", "- Semgrep et CodeQL peuvent produire des faux positifs et des faux négatifs.", "- Le regroupement s'appuie sur le chemin, la ligne et le CWE (ou la règle); il doit être vérifié sur les dépôts réels.", "- Les correspondances ASVS automatisées sont limitées aux cas explicitement documentés dans le projet.", "- Aucun résultat ne signifie pas qu'une application est sûre ou conforme à ASVS.", ""]
    return "\n".join(lines)
