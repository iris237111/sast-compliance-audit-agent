"""Orchestration centrale des agents déterministes de l'audit SAST."""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Iterable

from .asvs import mapping_records, remediation_for
from .core import (
    Finding, FindingGroup, Verdict, deduplicate_findings, evaluate_severity,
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

    def __init__(self, *, line_radius: int = 2, message_threshold: float = 0.78) -> None:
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
        report = report_json(verdicts, execution=execution)
        markdown = report_markdown(verdicts, execution=execution)
        stages = [
            AgentResult("Lanceur-Analyseurs", "imported", len(inputs), {"description": "Les rapports ont été exécutés ou importés et normalisés en Finding."}),
            AgentResult(self.deduplicator.name, "success", len(groups), {"input_count": len(inputs), "match_policy": "empreinte; chemin/emplacement/CWE; proximité avec similarité de message"}),
            AgentResult(self.severity_evaluator.name, "success", len(verdicts), {"policy": "sévérité maximale; désaccord conservé et signalé"}),
            AgentResult(self.asvs_writer.name, "success", len(verdicts), {"asvs_version": "5.0.0", "unmapped_findings_require_manual_review": True}),
        ]
        report["orchestration"] = [stage.to_dict() for stage in stages]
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
                line_radius: int = 2, message_threshold: float = 0.78) -> OrchestrationResult:
    return SASTOrchestrator(line_radius=line_radius, message_threshold=message_threshold).run(
        findings, execution=execution)
