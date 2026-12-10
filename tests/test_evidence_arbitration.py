from sast_audit.core import Finding, FindingGroup, deduplicate_findings, evaluate_severity, parse_sarif, parse_semgrep


def _finding(tool="Semgrep", *, source=None, sink=None, **kwargs):
    values = {"rule_id": "sql.rule", "message": "Untrusted input reaches a SQL query",
              "severity": "HIGH", "path": "src/app.py", "line": 10,
              "cwes": ["CWE-89"], "confidence": "MEDIUM"}
    values.update(kwargs)
    return Finding(tool, source_locations=source or [], sink_locations=sink or [], **values)


def test_semgrep_taint_trace_extracts_source_and_sink_and_preserves_raw_evidence():
    report = {"results": [{"check_id": "sql.rule", "path": "src/app.py",
                           "start": {"line": 10}, "extra": {
                               "message": "tainted query", "severity": "ERROR",
                               "dataflow_trace": {
                                   "taint_source": [{"location": {"path": "src/input.py", "start": {"line": 3}}}],
                                   "taint_sink": [{"location": {"path": "src/db.py", "start": {"line": 18}}}],
                               }}}]}
    [finding] = parse_semgrep(report, source_root="src")
    assert finding.source_locations == [{"kind": "source", "path": "src/input.py", "line": 3}]
    assert finding.sink_locations == [{"kind": "sink", "path": "src/db.py", "line": 18}]
    assert finding.raw_evidence["dataflow_trace"] == report["results"][0]["extra"]["dataflow_trace"]


def test_sarif_codeflow_extracts_source_and_sink():
    report = {"runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": [{
        "ruleId": "py/sql", "message": {"text": "tainted query"},
        "codeFlows": [{"threadFlows": [{"locations": [
            {"kinds": ["source"], "location": {"physicalLocation": {
                "artifactLocation": {"uri": "src/input.py"}, "region": {"startLine": 4}}}},
            {"kinds": ["sink"], "location": {"physicalLocation": {
                "artifactLocation": {"uri": "src/db.py"}, "region": {"startLine": 20}}}},
        ]}]}],
    }]}]}
    [finding] = parse_sarif(report, source_root="src")
    assert finding.source_locations[0]["path"] == "src/input.py"
    assert finding.source_locations[0]["line"] == 4
    assert finding.sink_locations[0]["path"] == "src/db.py"
    assert finding.sink_locations[0]["line"] == 20
    assert finding.raw_evidence["codeFlows"] == report["runs"][0]["results"][0]["codeFlows"]


def test_high_severity_is_never_lowered_when_evidence_is_incomplete():
    finding = _finding(severity="CRITICAL", rule_id="unknown", message="", path="unknown", line=0)
    verdict = evaluate_severity(deduplicate_findings([finding])[0])
    assert verdict.severity == "CRITICAL"
    assert verdict.confidence == "LOW"
    assert verdict.evidence_quality == "incomplete"
    assert verdict.manual_review_recommended
    assert verdict.original_verdicts[0]["severity"] == "CRITICAL"


def test_agreement_is_reported_separately_from_severity_and_requires_human_review():
    flow_source = [{"path": "src/input.py", "line": 2}]
    flow_sink = [{"path": "src/db.py", "line": 20}]
    left = _finding(fingerprint="shared", fingerprints={"scanner": "shared"},
                    confidence="HIGH", source=flow_source, sink=flow_sink)
    right = _finding("CodeQL", fingerprint="shared", fingerprints={"scanner": "shared"},
                     confidence="HIGH", source=flow_source, sink=flow_sink)
    verdict = evaluate_severity(deduplicate_findings([left, right])[0])
    assert verdict.scanner_agreement == {"severity": "agreement", "cwe": "agreement"}
    assert verdict.confidence == "HIGH"
    assert "pas preuve d'exploitabilité" in verdict.confidence_rationale
    assert verdict.manual_review_recommended


def test_high_vs_medium_severity_reduces_confidence_and_keeps_highest_severity():
    left = _finding(severity="HIGH", confidence="HIGH", fingerprint="same")
    right = _finding("CodeQL", severity="MEDIUM", confidence="HIGH", fingerprint="same")
    verdict = evaluate_severity(deduplicate_findings([left, right])[0])
    assert verdict.severity == "HIGH"
    assert verdict.confidence == "MEDIUM"
    assert verdict.scanner_agreement["severity"] == "disagreement"
    assert "niveau maximal reste retenu" in verdict.confidence_rationale
    assert {item["severity"] for item in verdict.original_verdicts} == {"HIGH", "MEDIUM"}
    assert verdict.manual_review_recommended


def test_critical_vs_low_severity_reduces_confidence_without_lowering_verdict():
    left = _finding(severity="CRITICAL", confidence="HIGH", fingerprint="same")
    right = _finding("CodeQL", severity="LOW", confidence="HIGH", fingerprint="same")
    verdict = evaluate_severity(deduplicate_findings([left, right])[0])
    assert verdict.severity == "CRITICAL"
    assert verdict.confidence == "MEDIUM"
    assert verdict.scanner_agreement["severity"] == "disagreement"
    assert verdict.manual_review_recommended


def test_same_severity_with_conflicting_cwes_has_low_confidence():
    left = _finding(severity="HIGH", cwes=["CWE-89"], fingerprint="same")
    right = _finding("CodeQL", severity="HIGH", cwes=["CWE-78"], fingerprint="same")
    verdict = evaluate_severity(FindingGroup("test-group", [left, right], ["shared fingerprint"]))
    assert verdict.severity == "HIGH"
    assert verdict.confidence == "LOW"
    assert verdict.scanner_agreement == {"severity": "agreement", "cwe": "disagreement"}
    assert verdict.manual_review_recommended


def test_one_scanner_low_confidence_caps_final_confidence():
    left = _finding(severity="HIGH", confidence="HIGH", fingerprint="same")
    right = _finding("CodeQL", severity="HIGH", confidence="LOW", fingerprint="same")
    verdict = evaluate_severity(deduplicate_findings([left, right])[0])
    assert verdict.severity == "HIGH"
    assert verdict.confidence == "LOW"
    assert verdict.manual_review_recommended


def test_missing_evidence_preserves_maximum_severity_and_reduces_confidence():
    left = _finding(severity="CRITICAL", confidence="HIGH", fingerprint="same",
                    rule_id="unknown", message="", path="unknown", line=0)
    right = _finding("CodeQL", severity="HIGH", confidence="HIGH", fingerprint="same")
    verdict = evaluate_severity(FindingGroup("test-group", [left, right], ["shared fingerprint"]))
    assert verdict.severity == "CRITICAL"
    assert verdict.confidence == "LOW"
    assert verdict.evidence_quality == "incomplete"
    assert verdict.manual_review_recommended


def test_shared_fingerprint_does_not_hide_severity_conflict():
    left = _finding(severity="HIGH", confidence="HIGH", fingerprint="same")
    right = _finding("CodeQL", severity="MEDIUM", confidence="HIGH", fingerprint="same")
    verdict = evaluate_severity(deduplicate_findings([left, right])[0])
    assert verdict.severity == "HIGH"
    assert verdict.confidence != "HIGH"
    assert "ne s'accordent pas sur la sévérité" in verdict.confidence_rationale


def test_source_sink_conflicts_prevent_merge_even_with_same_fingerprint():
    left = _finding(source=[{"path": "src/a.py", "line": 1}], fingerprint="same")
    right = _finding("CodeQL", source=[{"path": "src/b.py", "line": 2}], fingerprint="same")
    groups = deduplicate_findings([left, right])
    assert len(groups) == 2
    assert any("flux source incompatible" in item for group in groups for item in group.uncertain_matches)


def test_same_location_cwe_disagreement_is_kept_separate_and_flagged():
    left = _finding(cwes=["CWE-89"])
    right = _finding("CodeQL", cwes=["CWE-78"])
    groups = deduplicate_findings([left, right])
    assert len(groups) == 2
    verdicts = [evaluate_severity(group) for group in groups]
    assert all(item.potential_duplicates for item in verdicts)
    assert any("Désaccord CWE" in match for item in verdicts for match in item.potential_duplicates)
