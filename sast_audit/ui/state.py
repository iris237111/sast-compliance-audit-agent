"""État d’audit de référence partagé par les pages Streamlit."""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import json
from typing import Any
import uuid

from ..core import Finding
from ..collaboration import GroqPolicy, review_case, review_markdown
from ..orchestrator import OrchestrationResult, SASTOrchestrator


def audit_status(mode: str, execution: dict[str, Any]) -> str:
    """Classifie l’issue d’un audit à partir du mode et des statuts réels."""
    if mode == "demo":
        return "demonstration"
    values = [v for v in execution.values() if isinstance(v, dict)]
    statuses = [str(v.get("status", "unknown")) for v in values]
    if not statuses:
        return "completed" if mode == "import" else "failed"
    good = sum(status in {"success", "imported"} for status in statuses)
    if good and good < len(statuses):
        return "partial"
    if not good:
        return "failed"
    return "completed"


def build_audit(
    findings: list[Finding], *, mode: str, label: str,
    execution: dict[str, Any] | None = None,
    raw_reports: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
    orchestration: OrchestrationResult | None = None,
) -> dict[str, Any]:
    """Crée une seule fois la fusion, l’arbitrage, les agents et leurs rapports."""
    execution = execution or {}
    result = orchestration or SASTOrchestrator().run(findings, execution=execution)
    status = audit_status(mode, execution)
    if warnings and status == "completed" and mode == "scan":
        status = "partial"
    if status == "completed" and not result.verdicts:
        status = "completed_no_findings"
    raw_count_values = [record.get("finding_count") for record in execution.values()
                        if isinstance(record, dict) and isinstance(record.get("finding_count"), int)]
    meta = {
        "audit_id": uuid.uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "label": label,
        "status": status,
        "raw_findings_count": sum(raw_count_values) if raw_count_values else len(findings),
        "normalized_findings_count": len(findings),
    }
    report = dict(result.report)
    report["audit"] = meta.copy()
    report["warnings"] = list(warnings or [])
    stage_records = [stage.to_dict() for stage in result.stages]
    report["agent_execution"] = stage_records
    # Scanner evidence is already retained per finding; raw_reports preserves the original imports locally.
    raw_findings = [asdict(item) for item in findings]
    markdown = result.markdown + (
        f"\n\n## Session d’audit\n\n- Identifiant : `{meta['audit_id']}`\n"
        f"- Mode : {label}\n- Horodatage UTC : {meta['timestamp']}\n"
        f"- Statut : {meta['status']}\n- Constat(s) bruts : {meta['raw_findings_count']}\n"
        f"- Constat(s) normalisés : {meta['normalized_findings_count']}\n"
    )
    if warnings:
        markdown += "\n## Avertissements et erreurs\n\n" + "\n".join(f"- {item}" for item in warnings) + "\n"
    return {
        **meta,
        "raw_findings": raw_findings,
        "raw_reports": raw_reports or {},
        "normalized_findings": findings,
        "groups": result.groups,
        "verdicts": result.verdicts,
        "deduplication": report.get("deduplication", {}),
        "stages": stage_records,
        "execution": execution,
        "warnings": list(warnings or []),
        "errors": [item.get("error") for item in execution.values() if isinstance(item, dict) and item.get("error")],
        "orchestration_result": result,
        "report_json": report,
        "report_markdown": markdown,
        "ai_reviews": {},
        "agent_reviews": {r["case_id"]: r for r in report["collaboration"]},
        "assisted_review": report.get("assisted_review"),
    }


def run_assisted_review(audit: dict[str, Any], case_id: str, *, consent: bool,
                        progress=None) -> dict:
    """One explicit assisted case. Navigation and repeated submissions reuse the result."""
    if not consent:
        raise ValueError("L’accord est nécessaire pour contacter Groq.")
    saved = audit.get("assisted_review")
    if saved:
        if saved["case_id"] != case_id:
            raise ValueError("Le budget collectif de cet audit est déjà utilisé.")
        return saved
    verdict = next((v for v in audit["verdicts"] if v.dedup_id == case_id), None)
    if verdict is None:
        raise ValueError("Ce constat ne fait pas partie de l’audit actif.")
    if audit.get("assistance_started"):
        raise ValueError("Cette revue a déjà été lancée. La revue locale reste disponible.")
    # Reserve before the first call, even if a Streamlit rerun interrupts the worker.
    audit["assistance_started"] = True
    result = review_case(verdict, audit["execution"], policy=GroqPolicy(progress=progress),
                         previous=audit["agent_reviews"][case_id])
    audit["assisted_review"] = result
    return result


def reports_for(audit: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Expose les rapports stockés, enrichis des avis IA de cette session."""
    result = json.loads(json.dumps(audit["report_json"], ensure_ascii=False))
    reviews = audit.get("ai_reviews", {})
    if reviews:
        result["ai_reviews"] = list(reviews.values())
    markdown = audit["report_markdown"]
    if audit.get("assisted_review") and "assisted_review" not in result:
        result["assisted_review"] = audit["assisted_review"]
        markdown += "\n\n## Revue collective sur demande\n\n" + review_markdown(audit["assisted_review"])
    for review in reviews.values():
        markdown += (
            f"\n### Avis consultatif · {review.get('rule_id', 'constat')} — "
            f"{review.get('path', '')}:{review.get('line', '')}\n\n"
            f"{review.get('summary', '')}\n\n"
            f"Niveau de preuve déclaré : {review.get('evidence_level', 'inconnu')} · "
            f"modèle : {review.get('model', 'inconnu')}\n\n"
        )
    return result, markdown
