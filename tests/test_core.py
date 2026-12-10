from __future__ import annotations

import json

import pytest

from sast_audit.asvs import ASVS_MAPPINGS, mappings_for
from sast_audit.core import (
    Finding, SeverityPolicy, _severity, arbitrate, deduplicate_findings,
    load_findings, parse_sarif, parse_semgrep, report_json, report_markdown,
)


def finding(tool="Semgrep", rule="rule.sql", message="SQL query from untrusted input",
            severity="HIGH", path="src/app.py", line=10, cwes=None, fingerprint="", confidence="MEDIUM"):
    return Finding(tool, rule, message, severity, path, line, cwes or [], confidence,
                   fingerprint=fingerprint)


@pytest.mark.parametrize("value,expected", [
    ("CRITICAL", "CRITICAL"), ("HIGH", "HIGH"), ("ERROR", "HIGH"),
    ("MEDIUM", "MEDIUM"), ("WARNING", "MEDIUM"), ("LOW", "LOW"),
    ("INFO", "INFO"), ("NOTE", "INFO"), ("unknown", "UNKNOWN"),
    (None, "UNKNOWN"), ("8.0", "HIGH"), (8.0, "HIGH"), (9, "CRITICAL"),
    (7.0, "HIGH"), (4.0, "MEDIUM"), (3.9, "LOW"), (0, "INFO"), (-1, "UNKNOWN"),
])
def test_severity_normalization(value, expected):
    assert _severity(value) == expected


def test_severity_policy_is_configurable():
    policy = SeverityPolicy(low_max=2, medium_max=5, high_max=8)
    assert _severity(3, policy) == "MEDIUM"
    assert _severity(8.5, policy) == "CRITICAL"


def test_parse_semgrep_valid_and_evidence_preserved():
    report = {"results": [{
        "check_id": "python.sql", "path": "src\\app.py", "start": {"line": 4}, "end": {"line": 5},
        "extra": {"message": "unsafe query", "severity": "ERROR", "fingerprint": "fp-1",
                  "metadata": {"cwe": ["CWE-89"], "confidence": "HIGH"}, "lines": "secret snippet"},
    }]}
    [item] = parse_semgrep(report)
    assert item.path == "src/app.py"
    assert (item.line, item.end_line, item.severity, item.cwes, item.confidence) == (4, 5, "HIGH", ["CWE-89"], "HIGH")
    assert item.fingerprints == {"semgrep": "fp-1"}
    assert "secret snippet" not in json.dumps(item.raw_evidence)


def test_parse_empty_semgrep():
    assert parse_semgrep({"results": []}) == []


@pytest.mark.parametrize("report", [None, [], {"results": {}}, {"results": [None]}, {"results": [{"extra": []}]}])
def test_malformed_semgrep_is_rejected(report):
    with pytest.raises(ValueError):
        parse_semgrep(report)


def test_load_malformed_json_has_useful_error(tmp_path):
    source = tmp_path / "bad.json"
    source.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="Impossible de lire"):
        load_findings(source, "semgrep")


def test_parse_sarif_multiple_runs_numeric_string_severity_and_fingerprints():
    report = {"runs": [
        {"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "sql", "properties": {"security-severity": "8.0", "tags": ["external/cwe/cwe-089"], "precision": "high"}}]}},
         "results": [{"ruleId": "sql", "message": {"text": "tainted value"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/one.py"}, "region": {"startLine": 11}}}], "fingerprints": {"primaryLocationLineHash": "hash-1"}}]},
        {"tool": {"driver": {"name": "CodeQL", "rules": []}}, "results": [{"ruleId": "other", "level": "note"}]},
    ]}
    first, second = parse_sarif(report)
    assert first.severity == "HIGH"
    assert first.cwes == ["CWE-89"]
    assert first.fingerprint == "hash-1"
    assert second.severity == "INFO"
    assert second.path == "unknown"


def test_missing_cwe_and_missing_sarif_fields_are_safe():
    [item] = parse_sarif({"runs": [{"results": [{"ruleId": "missing"}]}]})
    assert item.tool == "CodeQL"
    assert item.cwes == []
    assert item.line == 0
    assert item.severity == "UNKNOWN"


@pytest.mark.parametrize("path,expected", [
    (r"C:\\repo\\src\\main.py", "C:/repo/src/main.py"),
    ("src/main.py", "src/main.py"),
    ("file:///C:/repo/a.py", "C:/repo/a.py"),
])
def test_path_normalization(path, expected):
    [item] = parse_semgrep({"results": [{"path": path, "extra": {}}]})
    assert item.path == expected


def test_same_location_and_cwe_merge_but_confidence_is_not_high_without_shared_fingerprint():
    one = finding("Semgrep", "py.sql", "tainted SQL input", "HIGH", cwes=["CWE-89"])
    two = finding("CodeQL", "py/sql-injection", "query uses tainted input", "CRITICAL", cwes=["CWE-89"])
    [verdict] = arbitrate([one, two])
    assert verdict.severity == "CRITICAL"
    assert verdict.sources == ["CodeQL", "Semgrep"]
    assert verdict.confidence == "MEDIUM"
    assert verdict.unresolved_disagreement is True
    assert verdict.original_severities == {"CodeQL": ["CRITICAL"], "Semgrep": ["HIGH"]}
    assert len(verdict.evidence) == 2
    assert verdict.dedup_reason == "Même fichier, emplacement et CWE"


def test_same_fingerprint_matches_nearby_lines_and_is_stable():
    one = finding("Semgrep", path="src/app.py", line=10, cwes=["CWE-89"], fingerprint="shared")
    two = finding("CodeQL", path="src/app.py", line=35, cwes=["CWE-89"], fingerprint="shared")
    [first] = arbitrate([one, two])
    [second] = arbitrate([two, one])
    assert len(first.evidence) == 2
    assert first.confidence == "HIGH"
    assert first.dedup_id == second.dedup_id


def test_similar_messages_can_match_slightly_different_lines():
    one = finding(message="User controlled value reaches SQL query", line=20, cwes=["CWE-89"])
    two = finding("CodeQL", message="User controlled value reaches SQL query sink", line=21, cwes=["CWE-89"])
    [group] = deduplicate_findings([one, two])
    assert len(group.findings) == 2
    assert "messages similaires" in group.match_reasons[0]


def test_same_cwe_on_different_lines_does_not_merge_without_matching_messages():
    one = finding(message="SQL injection from request A", line=10, cwes=["CWE-89"])
    two = finding("CodeQL", message="SQL injection in another query", line=14, cwes=["CWE-89"])
    assert len(deduplicate_findings([one, two])) == 2


def test_different_cwes_and_rules_do_not_merge():
    one = finding(cwes=["CWE-89"])
    two = finding("CodeQL", cwes=["CWE-78"])
    assert len(deduplicate_findings([one, two])) == 2


def test_missing_cwe_requires_same_rule_and_position():
    one = finding(rule="rule-a", cwes=[])
    same = finding("CodeQL", rule="rule a", cwes=[])
    other = finding("CodeQL", rule="rule-b", cwes=[])
    assert len(deduplicate_findings([one, same])) == 1
    assert len(deduplicate_findings([one, other])) == 2


def test_asvs_mappings_are_versioned_and_unknown_cwe_needs_manual_review():
    assert ASVS_MAPPINGS["CWE-89"].requirement == "V1.2.4"
    assert ASVS_MAPPINGS["CWE-78"].requirement == "V1.2.5"
    assert ASVS_MAPPINGS["CWE-611"].requirement == "V1.5.1"
    assert ASVS_MAPPINGS["CWE-79"].requirement == "V1.2.1"
    assert mappings_for(["CWE-89", "CWE-79"])[0].reference.startswith("v5.0.0-")
    [unknown] = arbitrate([finding(cwes=["CWE-9999"])])
    assert "manuellement" in unknown.finding.asvs_candidates[0]


def test_report_has_conflicts_evidence_remediation_and_no_false_compliance_claim():
    verdicts = arbitrate([finding(cwes=["CWE-89"]), finding("CodeQL", severity="CRITICAL", cwes=["CWE-89"])])
    report = report_json(verdicts)
    markdown = report_markdown(verdicts)
    assert report["findings"][0]["unresolved_disagreement"]
    assert report["findings"][0]["asvs_mappings"][0]["reference"] == "v5.0.0-V1.2.4"
    assert "Piste de correction" in markdown
    assert "pas une certification" in markdown


def test_report_escapes_untrusted_html():
    markdown = report_markdown(arbitrate([finding(message="<script>alert(1)</script>")]))
    assert "&lt;script&gt;" in markdown
    assert "<script>" not in markdown
