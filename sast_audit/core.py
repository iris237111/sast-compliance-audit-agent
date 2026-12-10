"""Normalisation et contrats de données communs du pipeline SAST."""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, field, replace
from difflib import SequenceMatcher
from pathlib import Path, PurePosixPath
from typing import Any, Iterable
from urllib.parse import unquote

from .asvs import mappings_for


SEVERITY_RANK = {"UNKNOWN": -1, "INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
CONFIDENCE_RANK = {"UNKNOWN": -1, "LOW": 0, "MEDIUM": 1, "HIGH": 2}


@dataclass(frozen=True)
class SeverityPolicy:
    """CVSS 0–10 buckets plus explicit labels from common SAST formats."""
    low_max: float = 3.9
    medium_max: float = 6.9
    high_max: float = 8.9
    labels: tuple[tuple[str, str], ...] = (
        ("CRITICAL", "CRITICAL"), ("BLOCKER", "CRITICAL"), ("FATAL", "CRITICAL"),
        ("ERROR", "HIGH"), ("HIGH", "HIGH"),
        ("WARNING", "MEDIUM"), ("WARN", "MEDIUM"), ("MODERATE", "MEDIUM"), ("MEDIUM", "MEDIUM"),
        ("LOW", "LOW"), ("INFO", "INFO"), ("INFORMATIONAL", "INFO"), ("NOTE", "INFO"), ("NONE", "INFO"),
    )


DEFAULT_SEVERITY_POLICY = SeverityPolicy()


@dataclass
class Finding:
    tool: str
    rule_id: str
    message: str
    severity: str
    path: str = "unknown"
    line: int = 0
    cwes: list[str] = field(default_factory=list)
    confidence: str = "UNKNOWN"
    fingerprint: str = ""
    asvs_candidates: list[str] = field(default_factory=list)
    end_line: int = 0
    fingerprints: dict[str, str] = field(default_factory=dict)
    raw_evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class FindingGroup:
    identifier: str
    findings: list[Finding]
    match_reasons: list[str] = field(default_factory=list)


@dataclass
class Verdict:
    finding: Finding
    sources: list[str]
    severity: str
    confidence: str
    decision: str
    rationale: str
    dedup_id: str = ""
    dedup_reason: str = "Constat isolé; aucune fusion effectuée."
    original_severities: dict[str, list[str]] = field(default_factory=dict)
    unresolved_disagreement: bool = False
    confidence_rationale: str = ""
    evidence: list[Finding] = field(default_factory=list)
    asvs_mappings: list[dict[str, str]] = field(default_factory=list)
    remediation: list[str] = field(default_factory=list)


def _severity(value: Any, policy: SeverityPolicy = DEFAULT_SEVERITY_POLICY) -> str:
    """Normalize scanner labels and CVSS-like numeric values; unknown stays explicit."""
    if isinstance(value, bool) or value is None:
        return "UNKNOWN"
    number: float | None = None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return "UNKNOWN"
        try:
            number = float(raw)
        except ValueError:
            label = raw.upper().replace(" ", "_")
            return dict(policy.labels).get(label, "UNKNOWN")
    if number is None or not math.isfinite(number) or not 0 <= number <= 10:
        return "UNKNOWN"
    if number == 0:
        return "INFO"
    if number <= policy.low_max:
        return "LOW"
    if number <= policy.medium_max:
        return "MEDIUM"
    if number <= policy.high_max:
        return "HIGH"
    return "CRITICAL"


def _confidence(value: Any) -> str:
    if value is None:
        return "UNKNOWN"
    label = str(value).strip().upper().replace("_", "-")
    aliases = {"VERY-HIGH": "HIGH", "PRECISE": "HIGH", "REASONABLE": "MEDIUM", "LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH"}
    return aliases.get(label, "UNKNOWN")


def _safe_int(value: Any) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0
    return result if result >= 0 else 0


def _cwes(value: Any) -> list[str]:
    if value is None:
        return []
    values = value if isinstance(value, (list, tuple, set)) else [value]
    result: set[str] = set()
    for item in values:
        if isinstance(item, int) and not isinstance(item, bool):
            result.add(f"CWE-{item}")
        else:
            result.update(f"CWE-{int(number)}" for number in re.findall(r"CWE[-_: ]?(\d+)", str(item), flags=re.I))
    return sorted(result)


def _metadata_cwes(metadata: dict[str, Any]) -> list[str]:
    values = []
    for key, value in metadata.items():
        if "cwe" in str(key).lower():
            values.extend(_cwes(value))
    return sorted(set(values))


def _location(path: Any, source_root: str | Path | None = None) -> str:
    """Normalize slash direction, file URIs and optionally paths relative to a source root."""
    raw = unquote(str(path or "unknown")).replace("\\", "/")
    if raw.lower().startswith("file://"):
        raw = raw[7:]
        if re.match(r"^/[A-Za-z]:/", raw):
            raw = raw[1:]
    candidate = PurePosixPath(raw)
    if source_root and raw != "unknown":
        try:
            root = Path(source_root).resolve()
            path_obj = Path(raw)
            resolved = path_obj.resolve() if path_obj.is_absolute() else (root / path_obj).resolve()
            return resolved.relative_to(root).as_posix()
        except (OSError, ValueError):
            pass
    return candidate.as_posix()


def _normalized_path(path: str) -> str:
    value = PurePosixPath(_location(path)).as_posix()
    return value.casefold() if re.match(r"^[A-Za-z]:/", value) else value


def _fingerprint_values(finding: Finding) -> set[str]:
    values = {str(value).strip() for value in finding.fingerprints.values() if str(value).strip()}
    if finding.fingerprint.strip():
        values.add(finding.fingerprint.strip())
    return values


def _message_similarity(left: str, right: str) -> float:
    normalize = lambda text: " ".join(re.findall(r"[a-z0-9]+", text.casefold()))
    a, b = normalize(left), normalize(right)
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def _rule_key(rule: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", rule.casefold()).strip()


def _line_gap(left: Finding, right: Finding) -> int:
    a0, a1 = left.line, max(left.line, left.end_line or left.line)
    b0, b1 = right.line, max(right.line, right.end_line or right.line)
    if not a0 or not b0:
        return 10**9
    if a0 <= b1 and b0 <= a1:
        return 0
    return max(b0 - a1, a0 - b1, 0)


def _match_reason(left: Finding, right: Finding, *, line_radius: int, message_threshold: float) -> str | None:
    if _normalized_path(left.path) != _normalized_path(right.path) or _normalized_path(left.path) == "unknown":
        return None
    left_cwes, right_cwes = set(left.cwes), set(right.cwes)
    if left_cwes and right_cwes and not left_cwes.intersection(right_cwes):
        return None
    fingerprints = _fingerprint_values(left).intersection(_fingerprint_values(right))
    if fingerprints:
        return "Empreinte identique: " + sorted(fingerprints)[0]
    gap = _line_gap(left, right)
    if gap == 0 and left_cwes.intersection(right_cwes):
        return "Même fichier, emplacement et CWE"
    if gap == 0 and not left_cwes and not right_cwes and _rule_key(left.rule_id) == _rule_key(right.rule_id):
        return "Même fichier, emplacement et règle normalisée (CWE absent)"
    if gap <= line_radius and gap > 0 and left_cwes.intersection(right_cwes):
        similarity = _message_similarity(left.message, right.message)
        if similarity >= message_threshold:
            return f"Même fichier/CWE, lignes proches (écart {gap}) et messages similaires ({similarity:.2f})"
    return None


def _finding_sort_key(finding: Finding) -> tuple[Any, ...]:
    return (_normalized_path(finding.path), finding.line, finding.tool.casefold(), finding.rule_id.casefold(),
            tuple(finding.cwes), finding.fingerprint, finding.message.casefold())


def _group_id(findings: list[Finding]) -> str:
    identities = []
    for finding in findings:
        identities.append({
            "tool": finding.tool,
            "rule": finding.rule_id,
            "path": _normalized_path(finding.path),
            "line": finding.line,
            "end_line": finding.end_line,
            "cwes": sorted(finding.cwes),
            "fingerprints": sorted(_fingerprint_values(finding)),
        })
    encoded = json.dumps(sorted(identities, key=lambda item: json.dumps(item, sort_keys=True)), sort_keys=True)
    return "sast-" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def deduplicate_findings(findings: Iterable[Finding], *, line_radius: int = 2,
                         message_threshold: float = 0.78) -> list[FindingGroup]:
    """Conservative complete-link grouping; every merge carries its matching reason."""
    if line_radius < 0 or not 0 <= message_threshold <= 1:
        raise ValueError("line_radius doit être positif et message_threshold compris entre 0 et 1.")
    groups: list[FindingGroup] = []
    for finding in sorted(list(findings), key=_finding_sort_key):
        candidates: list[tuple[FindingGroup, list[str]]] = []
        for group in groups:
            reasons = [_match_reason(finding, member, line_radius=line_radius, message_threshold=message_threshold)
                       for member in group.findings]
            if reasons and all(reasons):
                candidates.append((group, [str(reason) for reason in reasons]))
        if candidates:
            group, reasons = candidates[0]
            group.findings.append(finding)
            group.match_reasons = sorted(set(group.match_reasons + reasons))
            group.identifier = _group_id(group.findings)
        else:
            groups.append(FindingGroup(_group_id([finding]), [finding]))
    return sorted(groups, key=lambda group: _finding_sort_key(group.findings[0]))


def _validate_object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} doit être un objet JSON.")
    return value


def parse_semgrep(data: dict[str, Any], source_root: str | Path | None = None) -> list[Finding]:
    data = _validate_object(data, "Rapport Semgrep")
    results = data.get("results", [])
    if not isinstance(results, list):
        raise ValueError("Le champ 'results' de Semgrep doit être une liste.")
    findings: list[Finding] = []
    for index, raw_result in enumerate(results):
        result = _validate_object(raw_result, f"Résultat Semgrep #{index + 1}")
        extra = result.get("extra", {})
        if extra is None:
            extra = {}
        extra = _validate_object(extra, f"extra Semgrep #{index + 1}")
        metadata = extra.get("metadata", {})
        if metadata is None:
            metadata = {}
        metadata = _validate_object(metadata, f"metadata Semgrep #{index + 1}")
        start = result.get("start", {})
        end = result.get("end", {})
        if start is None:
            start = {}
        if end is None:
            end = {}
        start = _validate_object(start, f"start Semgrep #{index + 1}")
        end = _validate_object(end, f"end Semgrep #{index + 1}")
        rule_id = str(result.get("check_id") or "unknown")
        fingerprint = str(extra.get("fingerprint") or result.get("fingerprint") or "")
        fingerprints = {"semgrep": fingerprint} if fingerprint else {}
        findings.append(Finding(
            tool="Semgrep", rule_id=rule_id,
            message=str(extra.get("message") or rule_id or "Constat sans message"),
            severity=_severity(extra.get("severity")), path=_location(result.get("path"), source_root),
            line=_safe_int(start.get("line")), end_line=_safe_int(end.get("line")),
            cwes=_metadata_cwes(metadata), confidence=_confidence(metadata.get("confidence")),
            fingerprint=fingerprint, fingerprints=fingerprints,
            raw_evidence={"check_id": rule_id, "path": result.get("path"), "start": start,
                          "end": end, "message": extra.get("message"), "severity": extra.get("severity"),
                          "metadata": metadata, "fingerprint": fingerprint},
        ))
    return findings


def parse_sarif(data: dict[str, Any], source_root: str | Path | None = None) -> list[Finding]:
    data = _validate_object(data, "Rapport SARIF")
    runs = data.get("runs", [])
    if not isinstance(runs, list):
        raise ValueError("Le champ 'runs' du rapport SARIF doit être une liste.")
    findings: list[Finding] = []
    for run_index, raw_run in enumerate(runs):
        run = _validate_object(raw_run, f"Run SARIF #{run_index + 1}")
        tool_obj = run.get("tool", {})
        if tool_obj is None:
            tool_obj = {}
        tool_obj = _validate_object(tool_obj, "tool SARIF")
        driver = tool_obj.get("driver", {})
        if driver is None:
            driver = {}
        driver = _validate_object(driver, "driver SARIF")
        tool = str(driver.get("name") or "CodeQL")
        raw_rules = driver.get("rules", [])
        if raw_rules is None:
            raw_rules = []
        if not isinstance(raw_rules, list):
            raise ValueError("Les règles du driver SARIF doivent être une liste.")
        rules = {}
        for rule in raw_rules:
            if isinstance(rule, dict) and rule.get("id"):
                rules[str(rule["id"])] = rule
        results = run.get("results", [])
        if results is None:
            results = []
        if not isinstance(results, list):
            raise ValueError("Les résultats d'un run SARIF doivent être une liste.")
        for result_index, raw_result in enumerate(results):
            result = _validate_object(raw_result, f"Résultat SARIF #{result_index + 1}")
            rule_id = str(result.get("ruleId") or "unknown")
            rule = rules.get(rule_id, {})
            properties = rule.get("properties", {})
            result_properties = result.get("properties", {})
            if properties is None:
                properties = {}
            if result_properties is None:
                result_properties = {}
            properties = _validate_object(properties, "properties de règle SARIF")
            result_properties = _validate_object(result_properties, "properties de résultat SARIF")
            props = {**properties, **result_properties}
            message = result.get("message", {})
            if message is None:
                message = {}
            message = _validate_object(message, "message SARIF")
            locations = result.get("locations", [])
            if locations is None:
                locations = []
            if not isinstance(locations, list):
                raise ValueError("locations SARIF doit être une liste.")
            first_location = locations[0] if locations else {}
            first_location = _validate_object(first_location, "location SARIF")
            physical = first_location.get("physicalLocation", {})
            if physical is None:
                physical = {}
            physical = _validate_object(physical, "physicalLocation SARIF")
            artifact = physical.get("artifactLocation", {})
            region = physical.get("region", {})
            if artifact is None:
                artifact = {}
            if region is None:
                region = {}
            artifact = _validate_object(artifact, "artifactLocation SARIF")
            region = _validate_object(region, "region SARIF")
            tags = props.get("tags", [])
            if tags is None:
                tags = []
            cwes = sorted(set(_metadata_cwes(props) + _cwes(tags)))
            level = props.get("security-severity")
            if level is None:
                level = result.get("level")
            short_description = rule.get("shortDescription", {}) or {}
            if not isinstance(short_description, dict):
                short_description = {}
            fingerprints = {}
            for source_key in ("fingerprints", "partialFingerprints"):
                values = result.get(source_key, {})
                if values is None:
                    values = {}
                if isinstance(values, dict):
                    fingerprints.update({f"sarif:{key}": str(value) for key, value in values.items() if value is not None})
            primary_hash = fingerprints.get("sarif:primaryLocationLineHash", "")
            findings.append(Finding(
                tool=tool, rule_id=rule_id,
                message=str(message.get("text") or short_description.get("text") or rule_id),
                severity=_severity(level), path=_location(artifact.get("uri"), source_root),
                line=_safe_int(region.get("startLine")), end_line=_safe_int(region.get("endLine")),
                cwes=cwes, confidence=_confidence(props.get("precision")), fingerprint=primary_hash,
                fingerprints=fingerprints,
                raw_evidence={"rule_id": rule_id, "message": message, "level": result.get("level"),
                              "properties": props, "locations": locations, "fingerprints": fingerprints},
            ))
    return findings


def load_findings(path: str | Path, kind: str, source_root: str | Path | None = None) -> list[Finding]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Impossible de lire le rapport {path}: {exc}") from exc
    if kind == "semgrep":
        return parse_semgrep(data, source_root)
    if kind == "sarif":
        return parse_sarif(data, source_root)
    raise ValueError(f"Format non pris en charge: {kind}")


def asvs_for(finding: Finding) -> list[str]:
    mappings = mappings_for(finding.cwes)
    if mappings:
        return [f"OWASP ASVS {mapping.reference} — {mapping.title} (candidat à vérifier)" for mapping in mappings]
    return ["Correspondance ASVS à confirmer manuellement (CWE ou contexte insuffisant)"]


def _confidence_for(group: FindingGroup) -> tuple[str, str]:
    sources = {finding.tool.casefold() for finding in group.findings}
    source_levels = [_confidence(finding.confidence) for finding in group.findings]
    if len(sources) >= 2:
        if "empreinte identique" in " ".join(group.match_reasons).casefold() and all(level != "LOW" for level in source_levels):
            return "HIGH", "Outils distincts et empreinte d'analyse identique; à confirmer manuellement."
        return "MEDIUM", "Plusieurs outils contribuent, mais l'emplacement seul ne prouve pas leur indépendance."
    level = source_levels[0] if source_levels else "UNKNOWN"
    if level == "HIGH":
        return "MEDIUM", "Un seul outil avec précision déclarée élevée; corroboration indépendante absente."
    if level == "MEDIUM":
        return "MEDIUM", "Un seul outil avec précision déclarée moyenne; corroboration indépendante absente."
    return "LOW", "Preuve limitée ou précision de l'analyseur inconnue; corroboration absente."


def evaluate_severity(group: FindingGroup) -> Verdict:
    """Select the most severe normalized input and retain every per-tool value."""
    if not group.findings:
        raise ValueError("Un groupe de constats ne peut pas être vide.")
    ordered = sorted(group.findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, -1), f.tool.casefold(), f.rule_id.casefold()))
    winner = ordered[0]
    severity_values = {finding.severity for finding in group.findings}
    final_severity = max(severity_values, key=lambda level: SEVERITY_RANK.get(level, -1))
    by_tool: dict[str, set[str]] = {}
    for finding in group.findings:
        by_tool.setdefault(finding.tool, set()).add(finding.severity)
    original = {tool: sorted(values, key=lambda s: SEVERITY_RANK.get(s, -1)) for tool, values in sorted(by_tool.items())}
    sources = sorted(by_tool, key=str.casefold)
    confidence, confidence_reason = _confidence_for(group)
    disagreement = len(severity_values) > 1
    decision = "À examiner" if final_severity in {"HIGH", "CRITICAL"} else "À confirmer"
    reasons = "; ".join(sorted(set(group.match_reasons))) or "Aucun autre constat associé; constat conservé séparément."
    rationale = f"Sévérité maximale conservée ({final_severity}); valeurs sources: {original}. Règle de fusion: {reasons}."
    merged = replace(winner, cwes=sorted({cwe for f in group.findings for cwe in f.cwes}),
                     asvs_candidates=[], fingerprints={key: value for f in group.findings for key, value in f.fingerprints.items()})
    return Verdict(
        finding=merged, sources=sources, severity=final_severity, confidence=confidence,
        decision=decision, rationale=rationale, dedup_id=group.identifier,
        dedup_reason=reasons, original_severities=original, unresolved_disagreement=disagreement,
        confidence_rationale=confidence_reason, evidence=list(group.findings),
    )


def arbitrate(findings: Iterable[Finding], *, line_radius: int = 2,
              message_threshold: float = 0.78) -> list[Verdict]:
    # Lazy import keeps this module as the shared data/format contract while the
    # orchestrator owns stage ordering and reporting.
    from .orchestrator import orchestrate
    return orchestrate(findings, line_radius=line_radius, message_threshold=message_threshold).verdicts


def report_json(verdicts: list[Verdict], execution: dict[str, Any] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "project": "SAST orchestré", "asvs_version": "5.0.0",
        "findings": [asdict(verdict) for verdict in verdicts],
        "summary": {severity.lower(): sum(v.severity == severity for v in verdicts) for severity in SEVERITY_RANK},
    }
    if execution is not None:
        result["execution"] = execution
    return result


def markdown_escape(value: Any) -> str:
    text = str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_{}\[\]()#+.!|>])", r"\\\1", text)


def report_markdown(verdicts: list[Verdict], execution: dict[str, Any] | None = None) -> str:
    counts = {severity: sum(v.severity == severity for v in verdicts) for severity in SEVERITY_RANK}
    lines = [
        "# Rapport d'audit SAST", "",
        "> Les constats sont des alertes statiques à vérifier manuellement. Les correspondances ASVS sont des pistes, pas une certification de conformité.", "",
        "## Synthèse", "", f"Constats après déduplication : **{len(verdicts)}**. " + " · ".join(f"{s}: {n}" for s, n in counts.items()), "",
    ]
    if execution:
        lines += ["## Exécution des analyseurs", ""]
        for name, item in execution.items():
            if isinstance(item, dict):
                lines.append(f"- **{markdown_escape(name)} :** {markdown_escape(item.get('status', 'inconnu'))}; version {markdown_escape(item.get('version', 'inconnue'))}; durée {markdown_escape(item.get('duration_seconds', 'n/a'))} s")
                if item.get("error"):
                    lines.append(f"  - Erreur : {markdown_escape(item['error'])}")
        lines.append("")
    lines += ["## Constats", ""]
    if not verdicts:
        lines.append("Aucun constat dans les fichiers d'entrée fournis. Un échec d'analyseur ne doit pas être interprété comme une absence de vulnérabilités.")
    for index, verdict in enumerate(verdicts, 1):
        finding = verdict.finding
        lines += [
            f"### {index}. [{markdown_escape(verdict.severity)}] {markdown_escape(finding.rule_id)}", "",
            f"- **Identifiant stable :** `{verdict.dedup_id}`",
            f"- **Fichier :** `{markdown_escape(finding.path)}:{finding.line}`",
            f"- **Outils :** {markdown_escape(', '.join(verdict.sources))}",
            f"- **CWE :** {markdown_escape(', '.join(finding.cwes) if finding.cwes else 'non fourni')}",
            f"- **Décision :** {markdown_escape(verdict.decision)}; confiance {markdown_escape(verdict.confidence)} — {markdown_escape(verdict.confidence_rationale)}",
            f"- **Arbitrage :** {markdown_escape(verdict.rationale)}",
            f"- **Désaccord non résolu :** {'oui' if verdict.unresolved_disagreement else 'non'}",
            f"- **ASVS :** {markdown_escape('; '.join(finding.asvs_candidates))}",
        ]
        for evidence in verdict.evidence:
            lines.append(f"- **Preuve { markdown_escape(evidence.tool) } / {markdown_escape(evidence.rule_id)} ({markdown_escape(evidence.severity)}) :** {markdown_escape(evidence.message)} — `{markdown_escape(evidence.path)}:{evidence.line}`")
        if verdict.remediation:
            lines.append("- **Piste de correction :** " + markdown_escape(" ".join(verdict.remediation)))
        else:
            lines.append("- **Piste de correction :** à déterminer lors de la revue manuelle.")
        lines.append("")
    lines += [
        "## Limites", "",
        "- Semgrep et CodeQL peuvent produire des faux positifs et faux négatifs.",
        "- Une empreinte, un emplacement ou un CWE contribue au rapprochement mais ne prouve pas à lui seul qu'il s'agit de la même vulnérabilité.",
        "- Toute correspondance ASVS doit être vérifiée dans la version 5.0.0 et dans le contexte de l'application.",
        "- Un résultat vide, une exécution échouée ou un outil absent ne constitue pas une preuve d'absence de vulnérabilité.", "",
    ]
    return "\n".join(lines)
