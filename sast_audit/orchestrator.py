"""Orchestration centrale des agents déterministes de l'audit SAST."""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Iterable

from .asvs import mapping_records, remediation_for
from .collaboration import GroqPolicy, review_case, review_markdown
from .core import (
    Finding, FindingGroup, Verdict, SEVERITY_RANK, deduplicate_findings, evaluate_severity,
    report_json, report_markdown,
)


LOGGER = logging.getLogger(__name__)


@dataclass
class AgentResult:
    """Structured output shared by an orchestration stage."""
    agent: str
    status: str
    item_count: int
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"agent": self.agent, "status": self.status, "item_count": self.item_count, **self.details}


@dataclass
class OrchestrationResult:
    groups: list[FindingGroup]
    verdicts: list[Verdict]
    report: dict[str, Any]
    markdown: str
    stages: list[AgentResult]


class DeduplicatorAgent:
    """Forms conservative finding groups and records why each match was made."""
    name = "Déduplicateur"

    def __init__(self, *, line_radius: int = 2, message_threshold: float = 0.78) -> None:
        self.line_radius = line_radius
        self.message_threshold = message_threshold

    def run(self, findings: Iterable[Finding]) -> list[FindingGroup]:
        return deduplicate_findings(findings, line_radius=self.line_radius,
                                    message_threshold=self.message_threshold)


class SeverityEvaluatorAgent:
    """Resolves scanner severity conflicts without silently lowering severity."""
    name = "Évaluateur-Sévérité"

    def run(self, groups: Iterable[FindingGroup]) -> list[Verdict]:
        return [evaluate_severity(group) for group in groups]


class ASVSReportAgent:
    """Adds versioned ASVS candidates and remediation hints to deterministic verdicts."""
    name = "Rédacteur-ASVS"

    def run(self, verdicts: Iterable[Verdict]) -> list[Verdict]:
        output = []
        for verdict in verdicts:
            verdict.finding.asvs_candidates = [
                f"OWASP ASVS {item['reference']} — {item['title']} "
                f"(candidat {'contextuel' if item['mapping_type'] == 'contextual_candidate' else 'direct'} à vérifier)"
                for item in mapping_records(verdict.finding.cwes)
            ] or ["Correspondance ASVS à confirmer manuellement (CWE ou contexte insuffisant)"]
            verdict.asvs_mappings = mapping_records(verdict.finding.cwes)
            verdict.remediation = remediation_for(verdict.finding.cwes)
            output.append(verdict)
        return output


class SASTOrchestrator:
    """Runs normalization outputs through deduplication, severity, ASVS and reporting."""
    name = "Orchestrateur-SAST"

    def __init__(self, *, line_radius: int = 2, message_threshold: float = 0.78,
                 groq_agents: bool = False) -> None:
        self.groq_agents = groq_agents
        self.deduplicator = DeduplicatorAgent(line_radius=line_radius, message_threshold=message_threshold)
        self.severity_evaluator = SeverityEvaluatorAgent()
        self.asvs_writer = ASVSReportAgent()

    def run(self, findings: Iterable[Finding], *, execution: dict[str, Any] | None = None) -> OrchestrationResult:
        inputs = list(findings)
        LOGGER.info("Orchestration SAST démarrée: %d constats normalisés", len(inputs))
        groups = self.deduplicator.run(inputs)
        LOGGER.info("Déduplication terminée: %d groupes", len(groups))
        verdicts = self.severity_evaluator.run(groups)
        verdicts = self.asvs_writer.run(verdicts)
        scanner_records = list((execution or {}).values())
        scanner_statuses = [str(record.get("status", "unknown")) for record in scanner_records if isinstance(record, dict)]
        operations = {str(record.get("operation", "scan")) for record in scanner_records if isinstance(record, dict)}
        if not scanner_records:
            launcher_status, launcher_operation = "not_recorded", "not_recorded"
        elif any(status == "failed" for status in scanner_statuses):
            launcher_status = "partial" if any(status in {"success", "imported"} for status in scanner_statuses) else "failed"
            launcher_operation = "mixed" if len(operations) > 1 else next(iter(operations), "scan")
        elif operations == {"import"}:
            launcher_status, launcher_operation = "imported", "import"
        elif operations == {"scan"}:
            launcher_status, launcher_operation = "success", "scan"
        else:
            launcher_status, launcher_operation = "partial", "mixed"
        launcher_details = []
        for record in scanner_records:
            if isinstance(record, dict):
                launcher_details.append({key: record.get(key) for key in
                                         ("tool", "operation", "status", "version", "duration_seconds", "finding_count", "error")})
        deduplication = {
            "input_findings": len(inputs),
            "unique_findings": len(groups),
            "merged_finding_count": max(len(inputs) - len(groups), 0),
            "uncertain_match_count": sum(len(group.uncertain_matches) for group in groups),
            "groups": [{"dedup_id": group.identifier, "finding_count": len(group.findings),
                        "match_reasons": group.match_reasons, "uncertain_matches": group.uncertain_matches}
                       for group in groups],
        }
        stages = [
            AgentResult("Lanceur-Analyseurs", launcher_status, len(inputs), {
                "operation": launcher_operation, "analyzers": launcher_details,
                "description": "Les exécutions de scanners et les imports de rapports sont différenciés."}),
            AgentResult(self.deduplicator.name, "success", len(groups), deduplication),
            AgentResult(self.severity_evaluator.name, "success", len(verdicts), {
                "policy": "sévérité maximale conservée; confiance établie séparément à partir des preuves, CWE et désaccords",
                "severity_disagreements": sum(v.scanner_agreement.get("severity") == "disagreement" for v in verdicts),
                "cwe_disagreements": sum(v.scanner_agreement.get("cwe") == "disagreement" for v in verdicts),
                "manual_review_recommended": sum(v.manual_review_recommended for v in verdicts)}),
            AgentResult(self.asvs_writer.name, "success", len(verdicts), {
                "asvs_version": "5.0.0", "mapped_findings": sum(bool(v.asvs_mappings) for v in verdicts),
                "unmapped_findings_require_manual_review": sum(not v.asvs_mappings for v in verdicts)}),
        ]
        stage_records = [stage.to_dict() for stage in stages]
        # Each case gets a local plan. With permission the team can revisit one
        # priority case using its local observations as working memory.
        reviews = [review_case(v, execution or {}) for v in verdicts]
        assisted = None
        if self.groq_agents and verdicts:
            index = max(range(len(verdicts)), key=lambda i: (
                verdicts[i].unresolved_disagreement, bool(verdicts[i].potential_duplicates),
                SEVERITY_RANK.get(verdicts[i].severity, -1), verdicts[i].confidence == "LOW"))
            assisted = review_case(verdicts[index], execution or {}, policy=GroqPolicy(), previous=reviews[index])
        report = report_json(verdicts, execution=execution, orchestration=stage_records,
                             deduplication=deduplication)
        markdown = report_markdown(verdicts, execution=execution, orchestration=stage_records,
                                   deduplication=deduplication)
        # Keep the four stable stage records for existing consumers. A variable-length
        # exchange belongs to the case, not to the list of scanner invocations.
        report["collaboration"] = reviews
        if reviews:
            markdown += "\n\n## Revue locale des agents par constat\n\n"
            markdown += "\n".join(review_markdown(r) for r in reviews)
        if assisted:
            report["assisted_review"] = assisted
            markdown += "\n\n## Revue collective sur demande\n\n" + review_markdown(assisted)
        LOGGER.info("Orchestration SAST terminée: %d verdicts", len(verdicts))
        return OrchestrationResult(groups, verdicts, report, markdown, stages)

    def run_source(self, source: str, *, codeql_database: str, codeql_language: str,
                   semgrep_config: str = "auto", codeql_build_mode: str = "none",
                   codeql_queries: str | None = None, semgrep_executable: str = "semgrep",
                   codeql_executable: str = "codeql", timeout: int = 900,
                   rebuild_codeql_database: bool = False,
                   codeql_sarif_out: str | None = None) -> OrchestrationResult:
        """Launch both scanners in parallel and run all downstream agents."""
        from .analyzers import AnalyzerLauncherAgent
        launcher = AnalyzerLauncherAgent(semgrep_executable=semgrep_executable,
                                         codeql_executable=codeql_executable, timeout=timeout)
        results = launcher.run_parallel(source, semgrep_config=semgrep_config,
                                        codeql_database=codeql_database,
                                        codeql_language=codeql_language,
                                        codeql_build_mode=codeql_build_mode,
                                        codeql_queries=codeql_queries,
                                        rebuild_codeql_database=rebuild_codeql_database,
                                        codeql_sarif_out=codeql_sarif_out)
        findings = [finding for result in results.values() for finding in result.findings]
        execution = {result.tool: result.to_dict() for result in results.values()}
        return self.run(findings, execution=execution)


def orchestrate(findings: Iterable[Finding], *, execution: dict[str, Any] | None = None,
                line_radius: int = 2, message_threshold: float = 0.78,
                groq_agents: bool = False) -> OrchestrationResult:
    return SASTOrchestrator(line_radius=line_radius, message_threshold=message_threshold, groq_agents=groq_agents).run(
        findings, execution=execution)
